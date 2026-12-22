use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use tempfile::NamedTempFile;

use super::{READ_ONLY_SYSTEM_DIRS, is_executable_file};
use crate::scan::verify_regular_mask_target;
use crate::{MaskedEntries, SandboxError, WORKSPACE};

/// Host-provisioned private HOME and explicitly selected process variables.
#[derive(Debug)]
pub struct LaunchEnvironment {
    pub home: PathBuf,
    pub variables: Vec<(&'static str, OsString)>,
}

pub struct PreparedCommand {
    pub cmd: Command,
    /// Keep the mask and registry listener alive until the child exits.
    pub resources: LaunchResources,
    pub masked_entries: MaskedEntries,
}

pub struct LaunchResources {
    _mask: Option<NamedTempFile>,
    _proxy: Option<crate::network::RegistryProxy>,
}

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

fn base_command(bwrap_bin: &Path) -> Command {
    let mut cmd = std::process::Command::new(bwrap_bin);
    cmd.args([
        "--unshare-net",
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
    for sys_dir in READ_ONLY_SYSTEM_DIRS {
        cmd.arg("--ro-bind-try").arg(sys_dir).arg(sys_dir);
    }
    cmd
}

pub(crate) fn probe_bwrap(bwrap_bin: &Path) -> Result<(), String> {
    let mask = NamedTempFile::new().map_err(|e| format!("failed to create bwrap mask: {e}"))?;
    let probe_sh = ["/bin/sh", "/run/current-system/sw/bin/sh", "/usr/bin/sh"]
        .into_iter()
        .find(|path| is_executable_file(Path::new(path)))
        .ok_or("no system shell for Bubblewrap probe")?;
    let mut cmd = base_command(bwrap_bin);
    cmd.arg("--ro-bind")
        .arg(mask.path())
        .arg("/tmp/mcptun-probe-mask");
    cmd.arg("--").arg(probe_sh).args(["-c", ":"]);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    match cmd.status() {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!(
            "bwrap --unshare-net probe exited with code {}",
            status.code().unwrap_or(-1)
        )),
        Err(err) => Err(format!("failed to execute bwrap probe: {err}")),
    }
}

/// Checks whether `.git` inside `ws` can be safely read-only locked for writable Bubblewrap exec.
pub(crate) fn check_git_lockable(ws: &Path, edit: bool) -> Result<bool, String> {
    if !edit {
        return Ok(false);
    }
    let dot_git = ws.join(".git");
    match fs::symlink_metadata(&dot_git) {
        Ok(meta) if meta.file_type().is_symlink() => Err(
            "cannot lock symlinked .git read-only in writable Bubblewrap exec; replace symlink or disable --allow-edit"
                .into(),
        ),
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot inspect .git metadata: {e}")),
    }
}

// Match ordinary host dependency paths without exposing the host HOME contents.
// Restrict destinations to standalone homes outside system and workspace mounts.
fn visible_home() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    if home == Path::new("/root")
        || (home.parent() == Some(Path::new("/home")) && home.file_name().is_some())
    {
        home
    } else {
        PathBuf::from("/home/mcptun")
    }
}

impl crate::SandboxPlan {
    pub fn prepare(
        self,

        cwd: &Path,
        program: &str,
        argv: &[String],
    ) -> Result<PreparedCommand, SandboxError> {
        let environment = self.environment;
        let ws = &self.filesystem.root;
        let masked_entries = &self.filesystem.masked;
        let lock_git = check_git_lockable(ws, self.filesystem.policy.writable)
            .map_err(SandboxError::Denied)?;
        let mut cmd = base_command(&self.filesystem.bwrap_bin);
        let home = visible_home();
        cmd.arg("--bind").arg(environment.home).arg(&home);
        let translate = |host: &Path| {
            let relative = host.strip_prefix(ws).map_err(|_| {
                SandboxError::Denied("execution path is outside the selected workspace".into())
            })?;
            if relative
                .components()
                .any(|part| !matches!(part, std::path::Component::Normal(_)))
            {
                return Err(SandboxError::Denied(
                    "invalid workspace-relative path".into(),
                ));
            }
            if relative.as_os_str().is_empty() {
                return Ok(PathBuf::from(WORKSPACE));
            }
            Ok(Path::new(WORKSPACE).join(relative))
        };
        let bind = if self.filesystem.policy.writable {
            "--bind"
        } else {
            "--ro-bind"
        };
        cmd.arg(bind).arg(ws).arg(WORKSPACE);

        // Lock down existing .git metadata in read-write mode (never create a new .git on host).
        let dot_git = ws.join(".git");
        if lock_git {
            cmd.arg("--ro-bind").arg(&dot_git).arg(translate(&dot_git)?);
        }

        // Bind-mount an empty 0-byte regular file (not /dev/null, which bwrap mounts with MS_NODEV -> EACCES)
        // so reads return 0 bytes cleanly while writes hit EROFS and unlink/rename hit EBUSY.
        let mask_file_guard = if !masked_entries.is_empty() {
            Some(NamedTempFile::new()?)
        } else {
            None
        };
        if let Some(ref mask) = mask_file_guard {
            for (secret_path, expected_id) in masked_entries {
                verify_regular_mask_target(secret_path, *expected_id).map_err(|e| {
                    SandboxError::Denied(format!(
                        "sensitive file masking verification failed for '{}': {e}",
                        secret_path.display()
                    ))
                })?;
                cmd.arg("--ro-bind")
                    .arg(mask.path())
                    .arg(translate(secret_path)?);
            }
        }

        cmd.args(["--clearenv", "--setenv", "HOME"])
            .arg(home)
            .args(["--setenv", "TMPDIR", "/tmp"]);
        for (key, value) in environment.variables {
            cmd.arg("--setenv").arg(key).arg(value);
        }
        cmd.arg("--chdir").arg(translate(cwd)?);
        let proxy = if let crate::NetworkPolicy::RegistryProxy(registries) = self.network {
            Some(crate::network::RegistryProxy::attach(
                &mut cmd, registries, ws,
            )?)
        } else {
            cmd.arg("--");
            None
        };
        if Path::new(program).is_absolute() {
            cmd.arg(translate(Path::new(program))?);
        } else {
            cmd.arg(program);
        }
        cmd.args(argv);
        Ok(PreparedCommand {
            cmd,
            resources: LaunchResources {
                _mask: mask_file_guard,
                _proxy: proxy,
            },
            masked_entries: self.filesystem.masked,
        })
    }
}
