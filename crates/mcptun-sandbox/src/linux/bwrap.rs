use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use tempfile::NamedTempFile;

use super::{READ_ONLY_SYSTEM_DIRS, is_executable_file};
use crate::{HomeView, SandboxError};

/// Filtered account HOME and explicitly selected process variables.
#[derive(Debug)]
pub struct LaunchEnvironment {
    pub home: HomeView,
    pub variables: Vec<(&'static str, OsString)>,
}

pub struct PreparedCommand {
    pub cmd: Command,
    /// Keep the mask and registry listener alive until the child exits.
    pub resources: LaunchResources,
    pub git: Option<(u64, u64)>,
    pub home_masks: crate::HomeMasks,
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
    use std::os::fd::AsRawFd;
    let source = mask.reopen().map_err(|e| e.to_string())?;
    cmd.arg("--ro-bind-fd")
        .arg(source.as_raw_fd().to_string())
        .arg("/tmp/mcptun-probe-mask");
    super::home::inherit_sources(&mut cmd, vec![source]);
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
pub(crate) fn check_git_lockable(ws: &Path, edit: bool) -> Result<Option<(u64, u64)>, String> {
    if !edit {
        return Ok(None);
    }
    let dot_git = ws.join(".git");
    match fs::symlink_metadata(&dot_git) {
        Ok(meta) if meta.file_type().is_symlink() => Err(
            "cannot lock symlinked .git read-only in writable Bubblewrap exec; replace symlink or disable --allow-edit"
                .into(),
        ),
        Ok(meta) => Ok(Some((meta.dev(), meta.ino()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot inspect .git metadata: {e}")),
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
        let git = self.filesystem.git;
        let mut cmd = base_command(&self.filesystem.bwrap_bin);
        let (home, home_masks) = environment.home.mount(&mut cmd, ws)?;
        let checked = |host: &Path| -> Result<PathBuf, SandboxError> {
            let rel = host
                .strip_prefix(ws)
                .map_err(|_| SandboxError::Denied("execution path is outside workspace".into()))?;
            if rel
                .components()
                .any(|part| !matches!(part, std::path::Component::Normal(_)))
            {
                return Err(SandboxError::Denied(
                    "invalid workspace-relative path".into(),
                ));
            }
            Ok(host.to_owned())
        };
        let bind = if self.filesystem.policy.writable {
            "--bind"
        } else {
            "--ro-bind"
        };
        cmd.arg(bind).arg(ws).arg(ws);
        cmd.arg("--remount-ro").arg(&home);

        // Lock down existing .git metadata in read-write mode (never create a new .git on host).
        let dot_git = ws.join(".git");
        if git.is_some() {
            cmd.arg("--ro-bind").arg(&dot_git).arg(checked(&dot_git)?);
        }

        // Bind-mount an empty 0-byte regular file (not /dev/null, which bwrap mounts with MS_NODEV -> EACCES)
        // so reads return 0 bytes cleanly while writes hit EROFS and unlink/rename hit EBUSY.
        let mask_file_guard = if !home_masks.files.is_empty() {
            Some(NamedTempFile::new()?)
        } else {
            None
        };
        if let Some(ref mask) = mask_file_guard {
            for (secret_path, _) in &home_masks.files {
                cmd.arg("--ro-bind").arg(mask.path()).arg(secret_path);
            }
        }

        cmd.args(["--clearenv", "--setenv", "HOME"])
            .arg(home)
            .args(["--setenv", "TMPDIR", "/tmp"]);
        for (key, value) in environment.variables {
            cmd.arg("--setenv").arg(key).arg(value);
        }
        cmd.arg("--chdir").arg(checked(cwd)?);
        let proxy = if let crate::NetworkPolicy::RegistryProxy(registries) = self.network {
            Some(crate::network::RegistryProxy::attach(&mut cmd, registries)?)
        } else {
            cmd.arg("--");
            None
        };
        if Path::new(program).is_absolute() {
            cmd.arg(checked(Path::new(program))?);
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
            home_masks,
            git,
        })
    }
}
