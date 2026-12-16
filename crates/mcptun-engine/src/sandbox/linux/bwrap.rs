use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use mcptun_protocol::Capabilities;
use tokio::process::Command;

use crate::boundary::{ToolError, WorkspaceRoot};
use crate::sandbox::scan::{FileIdentity, verify_regular_mask_target};

use super::{
    READ_ONLY_SYSTEM_DIRS, SHELL_PROGRAM, build_sanitized_path, build_sanitized_pkg_config_path,
    is_executable_file,
};

pub(crate) fn find_bwrap_binary() -> Option<PathBuf> {
    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            let candidate = dir.join("bwrap");
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }

    let mut fallbacks = Vec::new();
    if let Ok(user) = std::env::var("USER")
        && !user.is_empty()
    {
        fallbacks.push(PathBuf::from(format!(
            "/etc/profiles/per-user/{user}/bin/bwrap"
        )));
    }
    fallbacks.push(PathBuf::from("/run/current-system/sw/bin/bwrap"));
    fallbacks.push(PathBuf::from("/usr/bin/bwrap"));
    fallbacks.push(PathBuf::from("/bin/bwrap"));

    fallbacks.into_iter().find(|p| is_executable_file(p))
}

fn resolve_probe_shell() -> PathBuf {
    let bin_sh = PathBuf::from("/bin/sh");
    if is_executable_file(&bin_sh) {
        return bin_sh;
    }
    let sanitized = build_sanitized_path();
    for dir in std::env::split_paths(&sanitized) {
        let candidate = dir.join(SHELL_PROGRAM);
        if is_executable_file(&candidate) {
            return candidate;
        }
    }
    bin_sh
}

fn run_bwrap_probe(bwrap_bin: &Path, unshare_net: bool) -> Result<(), String> {
    let mask = EmptyFileGuard::new().map_err(|e| format!("failed to create bwrap mask: {e}"))?;
    let probe_sh = resolve_probe_shell();

    let mut cmd = std::process::Command::new(bwrap_bin);
    cmd.args([
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
        "--die-with-parent",
        "--new-session",
        "--tmpfs",
        "/",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
    ]);
    if unshare_net {
        cmd.arg("--unshare-net");
    }
    for sys_dir in READ_ONLY_SYSTEM_DIRS {
        cmd.arg("--ro-bind-try").arg(sys_dir).arg(sys_dir);
    }
    cmd.arg("--ro-bind")
        .arg(mask.path())
        .arg("/tmp/mcptun-probe-mask");
    cmd.arg("--").arg(&probe_sh).args(["-c", ":"]);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    match cmd.status() {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!(
            "bwrap smoke probe{} exited with code {}",
            if unshare_net { " (--unshare-net)" } else { "" },
            status.code().unwrap_or(-1)
        )),
        Err(err) => Err(format!("failed to execute bwrap probe: {err}")),
    }
}

/// Probes Bubblewrap with namespace + mount + mask isolation.
/// Returns `Ok(net_isolated)` on success or `Err(reason)` when unusable.
pub(crate) fn probe_bwrap(bwrap_bin: &Path) -> Result<bool, String> {
    match run_bwrap_probe(bwrap_bin, true) {
        Ok(()) => Ok(true),
        Err(net_err) => {
            if run_bwrap_probe(bwrap_bin, false).is_ok() {
                Ok(false)
            } else {
                Err(net_err)
            }
        }
    }
}

/// Checks whether `.git` inside `ws` can be safely read-only locked for writable Bubblewrap exec.
pub(crate) fn check_git_lockable(ws: &Path, edit: bool) -> Result<(), String> {
    if !edit {
        return Ok(());
    }
    let dot_git = ws.join(".git");
    match fs::symlink_metadata(&dot_git) {
        Ok(meta) if meta.file_type().is_symlink() => Err(
            "cannot lock symlinked .git read-only in writable Bubblewrap exec; replace symlink or disable --allow-edit"
                .into(),
        ),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot inspect .git metadata: {e}")),
    }
}

/// Build the fully-configured `bwrap … --chdir <cwd>` command up to (but not
/// including) `-- <program> <args>`. Callers append the payload argv, set
/// stdio, then spawn; the returned `EmptyFileGuard` must stay alive until the
/// child is spawned (bwrap mounts the mask file path at startup).
pub(crate) fn bwrap_command(
    bwrap_bin: &Path,
    net_isolated: bool,
    root: &WorkspaceRoot,
    caps: &Capabilities,
    cwd: &Path,
    masked_entries: &BTreeMap<PathBuf, FileIdentity>,
) -> Result<(Command, Option<EmptyFileGuard>), ToolError> {
    if !caps.exec {
        return Err(ToolError::PermissionDenied(
            "exec capability is disabled".into(),
        ));
    }
    if !caps.net && !net_isolated {
        return Err(ToolError::PermissionDenied(
            "default no-network isolation (--unshare-net) is unavailable in Bubblewrap on this host"
                .into(),
        ));
    }

    let ws = root.root();
    check_git_lockable(ws, caps.edit).map_err(ToolError::PermissionDenied)?;

    let sanitized_path = build_sanitized_path();
    let pkg_config_path = build_sanitized_pkg_config_path();

    let mut cmd = Command::new(bwrap_bin);
    cmd.args([
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
    ]);
    if !caps.net {
        cmd.arg("--unshare-net");
    }
    cmd.args([
        "--die-with-parent",
        "--new-session",
        "--tmpfs",
        "/",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--dir",
        "/tmp/mcptun-home",
        "--dir",
        "/tmp/mcptun-cargo",
    ]);

    for sys_dir in READ_ONLY_SYSTEM_DIRS {
        cmd.arg("--ro-bind-try").arg(sys_dir).arg(sys_dir);
    }

    if caps.net {
        for net_file in ["/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"] {
            cmd.arg("--ro-bind-try").arg(net_file).arg(net_file);
        }
    }

    if let Some(cargo_home) = resolve_host_cargo_home() {
        let reg = cargo_home.join("registry");
        if reg.is_dir() {
            cmd.arg("--ro-bind-try")
                .arg(&reg)
                .arg("/tmp/mcptun-cargo/registry");
        }
        let git_db = cargo_home.join("git").join("db");
        if git_db.is_dir() {
            cmd.arg("--dir").arg("/tmp/mcptun-cargo/git");
            cmd.arg("--ro-bind-try")
                .arg(&git_db)
                .arg("/tmp/mcptun-cargo/git/db");
        }
    }

    if caps.edit {
        cmd.arg("--bind").arg(ws).arg(ws);
    } else {
        cmd.arg("--ro-bind").arg(ws).arg(ws);
    }

    // Lock down existing .git metadata in read-write mode (never create a new .git on host).
    let dot_git = ws.join(".git");
    if caps.edit && fs::symlink_metadata(&dot_git).is_ok() {
        cmd.arg("--ro-bind").arg(&dot_git).arg(&dot_git);
    }

    // Bind-mount an empty 0-byte regular file (not /dev/null, which bwrap mounts with MS_NODEV -> EACCES)
    // so reads return 0 bytes cleanly while writes hit EROFS and unlink/rename hit EBUSY.
    let mask_file_guard = if !masked_entries.is_empty() {
        Some(EmptyFileGuard::new()?)
    } else {
        None
    };
    if let Some(ref mask) = mask_file_guard {
        for (secret_path, expected_id) in masked_entries {
            verify_regular_mask_target(secret_path, *expected_id).map_err(|e| {
                ToolError::PermissionDenied(format!(
                    "sensitive file masking verification failed for '{}': {e}",
                    secret_path.display()
                ))
            })?;
            cmd.arg("--ro-bind").arg(mask.path()).arg(secret_path);
        }
    }

    cmd.arg("--clearenv");
    cmd.arg("--setenv").arg("PATH").arg(&sanitized_path);
    cmd.args(["--setenv", "HOME", "/tmp/mcptun-home"]);
    cmd.args(["--setenv", "CARGO_HOME", "/tmp/mcptun-cargo"]);
    if !caps.net {
        cmd.args(["--setenv", "CARGO_NET_OFFLINE", "true"]);
    }
    cmd.args(["--setenv", "TMPDIR", "/tmp"]);
    cmd.args(["--setenv", "GIT_OPTIONAL_LOCKS", "0"]);
    cmd.args(["--setenv", "GIT_CONFIG_GLOBAL", "/dev/null"]);
    cmd.args(["--setenv", "GIT_CONFIG_NOSYSTEM", "1"]);
    if let Some(ref pcp) = pkg_config_path {
        cmd.arg("--setenv").arg("PKG_CONFIG_PATH").arg(pcp);
    }
    cmd.arg("--chdir").arg(cwd);
    Ok((cmd, mask_file_guard))
}

pub(crate) struct EmptyFileGuard(PathBuf);

impl EmptyFileGuard {
    fn new() -> Result<Self, ToolError> {
        let p = std::env::temp_dir().join(format!("mcptun-mask-{}", uuid::Uuid::new_v4()));
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&p)?;
        Ok(Self(p))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for EmptyFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn resolve_host_cargo_home() -> Option<PathBuf> {
    if let Some(ch) = std::env::var_os("CARGO_HOME") {
        let p = PathBuf::from(ch);
        if p.is_dir() {
            return Some(p);
        }
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo"))
}
