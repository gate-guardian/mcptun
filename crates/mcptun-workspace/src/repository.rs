//! Bounded Git subprocesses for worktree management and shared-workspace preflight.

use std::os::fd::AsFd;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

use super::WorkspaceRoot;
use crate::error::WorkspaceError;
use std::ffi::OsStr;

const GIT_TIMEOUT: Duration = Duration::from_secs(30);

pub fn require_repo(root: &WorkspaceRoot) -> Result<(), WorkspaceError> {
    if root.metadata(&root.root().join(".git")).is_ok() {
        Ok(())
    } else {
        Err(WorkspaceError::InvalidInput(
            "workspace is not a git repository (no .git); use find_files to browse".into(),
        ))
    }
}

pub(crate) fn git_cmd(path: &OsStr, root: &WorkspaceRoot) -> Result<Command, WorkspaceError> {
    let mut cmd = Command::new("git");
    let cwd = root.as_fd().try_clone_to_owned()?;
    // fchdir is async-signal-safe. The descriptor is closed on exec.
    unsafe {
        cmd.pre_exec(move || rustix::process::fchdir(&cwd).map_err(Into::into));
    }
    cmd.kill_on_drop(true)
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-c")
        .arg("diff.external=")
        .arg("-c")
        .arg("credential.helper=")
        .env_clear()
        .env("PATH", path)
        .env("HOME", "/nonexistent")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Ok(cmd)
}

pub(crate) struct Capture {
    pub bytes: Vec<u8>,
    pub truncated: bool,
}
async fn capture(mut stream: impl AsyncRead + Unpin, cap: usize) -> std::io::Result<Capture> {
    let mut buf = Capture {
        bytes: Vec::new(),
        truncated: false,
    };
    let mut chunk = [0; 8192];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(buf);
        }
        let take = n.min(cap - buf.bytes.len());
        buf.bytes.extend_from_slice(&chunk[..take]);
        buf.truncated |= take < n;
    }
}

pub(crate) async fn run_git(
    cmd: &mut Command,
    label: &str,
    cap: usize,
) -> Result<Capture, WorkspaceError> {
    let mut child = cmd.spawn().map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => WorkspaceError::Internal(
            "'git' not found on the sanitized PATH; install git or check the agent's sandbox"
                .into(),
        ),
        _ => WorkspaceError::Io(std::io::Error::other(format!("failed to spawn git: {err}"))),
    })?;
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let (status, output, errors) = tokio::time::timeout(GIT_TIMEOUT, async {
        tokio::try_join!(child.wait(), capture(stdout, cap), capture(stderr, 8192))
    })
    .await
    .map_err(|_| {
        WorkspaceError::Internal(format!(
            "git {label} exceeded 30s; check repository state before retrying"
        ))
    })??;
    if !status.success() {
        return Err(WorkspaceError::Internal(format!(
            "git {label} failed: {}",
            String::from_utf8_lossy(&errors.bytes).trim()
        )));
    }
    Ok(output)
}

// Machine-readable records cannot be parsed across a head/tail truncation.
pub(crate) async fn records(cmd: &mut Command, label: &str) -> Result<String, WorkspaceError> {
    let buf = run_git(cmd, label, 256 * 1024).await?;
    if buf.truncated {
        return Err(WorkspaceError::InvalidInput(format!(
            "git {label} exceeded the 256 KiB record budget; narrow the query or reduce the repository changes"
        )));
    }
    String::from_utf8(buf.bytes).map_err(|_| {
        WorkspaceError::InvalidInput(format!(
            "git {label} contains a non-UTF-8 record; rename unsupported paths first"
        ))
    })
}

pub async fn git(
    path: &OsStr,
    root: &WorkspaceRoot,
    args: &[&str],
) -> Result<String, WorkspaceError> {
    records(git_cmd(path, root)?.args(args), args[0]).await
}
