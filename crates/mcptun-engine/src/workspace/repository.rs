//! Bounded Git subprocesses for worktree management and shared-workspace preflight.

use std::os::fd::AsFd;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

use super::WorkspaceRoot;
use crate::error::ToolError;
use crate::runtime::capbuf::CappedBuffer;
use crate::sandbox::exec::build_sanitized_path;

const GIT_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) fn require_repo(root: &WorkspaceRoot) -> Result<(), ToolError> {
    if root.metadata(&root.root().join(".git")).is_ok() {
        Ok(())
    } else {
        Err(ToolError::InvalidInput(
            "workspace is not a git repository (no .git); use list_dirs/find_files to browse"
                .into(),
        ))
    }
}

pub(crate) fn git_cmd(root: &WorkspaceRoot) -> Result<Command, ToolError> {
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
        .env("PATH", build_sanitized_path())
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

async fn capture(mut stream: impl AsyncRead + Unpin, cap: usize) -> std::io::Result<CappedBuffer> {
    let mut buf = CappedBuffer::new(cap);
    let mut chunk = [0; 8192];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(buf);
        }
        buf.push(&chunk[..n]);
    }
}

pub(crate) async fn run_git(
    cmd: &mut Command,
    label: &str,
    cap: usize,
) -> Result<CappedBuffer, ToolError> {
    let mut child = cmd.spawn().map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => ToolError::Internal(
            "'git' not found on the sanitized PATH; install git or check the agent's sandbox"
                .into(),
        ),
        _ => ToolError::Io(std::io::Error::other(format!("failed to spawn git: {err}"))),
    })?;
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let (status, output, errors) = tokio::time::timeout(GIT_TIMEOUT, async {
        tokio::try_join!(child.wait(), capture(stdout, cap), capture(stderr, 8192))
    })
    .await
    .map_err(|_| {
        ToolError::Internal(format!(
            "git {label} exceeded 30s; check repository state before retrying"
        ))
    })??;
    if !status.success() {
        return Err(ToolError::Internal(format!(
            "git {label} failed: {}",
            errors.render_string().trim()
        )));
    }
    Ok(output)
}

// Machine-readable records cannot be parsed across a head/tail truncation.
pub(crate) async fn records(cmd: &mut Command, label: &str) -> Result<String, ToolError> {
    let buf = run_git(cmd, label, 256 * 1024).await?;
    if buf.is_truncated() {
        return Err(ToolError::InvalidInput(format!(
            "git {label} exceeded the 256 KiB record budget; narrow the query or reduce the repository changes"
        )));
    }
    String::from_utf8(buf.render_plain()).map_err(|_| {
        ToolError::InvalidInput(format!(
            "git {label} contains a non-UTF-8 record; rename unsupported paths first"
        ))
    })
}

pub(crate) async fn git(root: &WorkspaceRoot, args: &[&str]) -> Result<String, ToolError> {
    records(git_cmd(root)?.args(args), args[0]).await
}
