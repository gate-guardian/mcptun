use std::path::{Path, PathBuf};

use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
use std::process::Command;

use crate::ToolError;
use crate::sandbox::exec::{CommandSandbox, PreparedCommand};
use crate::workspace::WorkspaceRoot;

#[cfg(target_os = "linux")]
use super::{build_sanitized_path, build_sanitized_pkg_config_path, is_executable_file};

#[cfg(target_os = "linux")]
use landlock_sys::build_landlock_ruleset;

/// Build a Landlock-confined `program argv` at `cwd` without spawning it.
/// The caller has verified the execution policy and a clean workspace scan.
#[cfg(target_os = "linux")]
pub(crate) fn landlock_command(
    abi: i32,
    root: &WorkspaceRoot,
    program: &str,
    args: &[String],
    cwd: &Path,
) -> Result<PreparedCommand, ToolError> {
    let sanitized_path = build_sanitized_path();
    let pkg_config_path = build_sanitized_pkg_config_path();

    let program_is_bare = !program.contains('/') && !program.contains('\\');
    let resolved_program = if program_is_bare {
        resolve_program_in_path(program, &sanitized_path).ok_or_else(|| {
            ToolError::InvalidInput(format!("program '{program}' not found in sanitized PATH"))
        })?
    } else {
        PathBuf::from(program)
    };

    let tmp_guard = tempfile::Builder::new()
        .prefix("mcptun-ll-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let ruleset = build_landlock_ruleset(abi, root, tmp_guard.path())?;

    let mut cmd = Command::new(&resolved_program);
    cmd.args(args);
    cmd.current_dir(cwd);
    cmd.env_clear();
    cmd.env("PATH", &sanitized_path);
    cmd.env("HOME", tmp_guard.path());
    cmd.env("TMPDIR", tmp_guard.path());
    cmd.env("GIT_OPTIONAL_LOCKS", "0");
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    if let Some(ref pcp) = pkg_config_path {
        cmd.env("PKG_CONFIG_PATH", pcp);
    }

    let parent_pid = unsafe { libc::getpid() };
    unsafe {
        cmd.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != parent_pid {
                libc::_exit(127);
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::syscall(
                libc::SYS_landlock_restrict_self,
                ruleset.as_raw_fd(),
                0usize,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    Ok(PreparedCommand {
        cmd,
        sandbox: CommandSandbox::Landlock {
            _scratch: tmp_guard,
        },
        masked_entries: Default::default(),
    })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn landlock_command(
    _abi: i32,
    _root: &WorkspaceRoot,
    _program: &str,
    _args: &[String],
    _cwd: &Path,
) -> Result<PreparedCommand, ToolError> {
    Err(ToolError::PermissionDenied(
        "Landlock sandbox is only supported on Linux".into(),
    ))
}

#[cfg(target_os = "linux")]
pub(super) fn resolve_program_in_path(
    program: &str,
    sanitized_path: &std::ffi::OsStr,
) -> Option<PathBuf> {
    for dir in std::env::split_paths(sanitized_path) {
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(target_os = "linux")]
mod landlock_sys {
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
    use std::path::Path;

    use rustix::fs::{Mode, OFlags, open};
    use rustix::io::Errno;

    use super::WorkspaceRoot;
    use crate::ToolError;
    use crate::sandbox::linux::READ_ONLY_SYSTEM_DIRS;

    const LANDLOCK_RULE_PATH_BENEATH: libc::c_uint = 1;

    const FS_EXECUTE: u64 = 1 << 0;
    const FS_WRITE_FILE: u64 = 1 << 1;
    const FS_READ_FILE: u64 = 1 << 2;
    const FS_READ_DIR: u64 = 1 << 3;
    const FS_REMOVE_DIR: u64 = 1 << 4;
    const FS_REMOVE_FILE: u64 = 1 << 5;
    const FS_MAKE_CHAR: u64 = 1 << 6;
    const FS_MAKE_DIR: u64 = 1 << 7;
    const FS_MAKE_REG: u64 = 1 << 8;
    const FS_MAKE_SOCK: u64 = 1 << 9;
    const FS_MAKE_FIFO: u64 = 1 << 10;
    const FS_MAKE_BLOCK: u64 = 1 << 11;
    const FS_MAKE_SYM: u64 = 1 << 12;
    const FS_REFER: u64 = 1 << 13;
    const FS_TRUNCATE: u64 = 1 << 14;
    const FS_IOCTL_DEV: u64 = 1 << 15;

    const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
    const SCOPE_SIGNAL: u64 = 1 << 1;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    pub fn build_landlock_ruleset(
        abi: i32,
        workspace: &WorkspaceRoot,
        tmp_dir: &Path,
    ) -> Result<OwnedFd, ToolError> {
        let mut handled_fs: u64 = FS_EXECUTE
            | FS_WRITE_FILE
            | FS_READ_FILE
            | FS_READ_DIR
            | FS_REMOVE_DIR
            | FS_REMOVE_FILE
            | FS_MAKE_CHAR
            | FS_MAKE_DIR
            | FS_MAKE_REG
            | FS_MAKE_SOCK
            | FS_MAKE_FIFO
            | FS_MAKE_BLOCK
            | FS_MAKE_SYM
            | FS_REFER
            | FS_TRUNCATE;
        if abi >= 5 {
            handled_fs |= FS_IOCTL_DEV;
        }

        let scoped = if abi >= 6 {
            SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
        } else {
            0
        };

        let attr = LandlockRulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: 0,
            scoped,
        };
        let attr_size = if abi < 4 {
            8usize
        } else if abi < 6 {
            16usize
        } else {
            24usize
        };

        let raw_fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const LandlockRulesetAttr,
                attr_size,
                0usize,
            )
        };
        if raw_fd < 0 {
            return Err(ToolError::Io(std::io::Error::last_os_error()));
        }
        // A successful create_ruleset returns a new close-on-exec descriptor.
        let ruleset = unsafe { OwnedFd::from_raw_fd(raw_fd as libc::c_int) };

        let dir_rx = FS_READ_FILE | FS_READ_DIR | FS_EXECUTE;
        for p in READ_ONLY_SYSTEM_DIRS {
            add_system_rule(&ruleset, Path::new(p), dir_rx)?;
        }

        for p in [
            "/etc/ld.so.cache",
            "/dev/zero",
            "/dev/urandom",
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/nsswitch.conf",
        ] {
            add_system_rule(&ruleset, Path::new(p), FS_READ_FILE)?;
        }

        let dev_null_access =
            (FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE | FS_IOCTL_DEV) & handled_fs;
        add_system_rule(&ruleset, Path::new("/dev/null"), dev_null_access)?;
        add_rule(&ruleset, workspace, dir_rx)?;

        let tmp_access = handled_fs & !(FS_MAKE_CHAR | FS_MAKE_BLOCK | FS_IOCTL_DEV);
        let tmp = open(
            tmp_dir,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
        add_rule(&ruleset, tmp, tmp_access)?;

        Ok(ruleset)
    }

    fn add_system_rule(ruleset: &OwnedFd, path: &Path, access: u64) -> Result<(), ToolError> {
        match open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()) {
            Ok(fd) => add_rule(ruleset, fd, access),
            Err(Errno::NOENT) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    fn add_rule(ruleset: &OwnedFd, path: impl AsFd, allowed_access: u64) -> Result<(), ToolError> {
        let attr = LandlockPathBeneathAttr {
            allowed_access,
            parent_fd: path.as_fd().as_raw_fd(),
        };
        let res = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset.as_raw_fd(),
                LANDLOCK_RULE_PATH_BENEATH,
                &attr as *const LandlockPathBeneathAttr,
                0usize,
            )
        };
        if res != 0 {
            return Err(ToolError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }
}
