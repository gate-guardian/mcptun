use std::path::{Path, PathBuf};

use mcptun_protocol::Capabilities;
use tokio::process::Command;

use crate::boundary::{ToolError, WorkspaceRoot};
use crate::exec::PreparedCommand;

#[cfg(target_os = "linux")]
use super::{build_sanitized_path, build_sanitized_pkg_config_path, is_executable_file};

#[cfg(target_os = "linux")]
use landlock_sys::{TempDirGuard, build_landlock_ruleset};

#[cfg(target_os = "linux")]
fn validate_landlock_preconditions(abi: i32, caps: &Capabilities) -> Result<(), ToolError> {
    if !caps.exec {
        return Err(ToolError::PermissionDenied(
            "exec capability is disabled".into(),
        ));
    }
    if abi < 3 {
        return Err(ToolError::PermissionDenied(format!(
            "Landlock ABI v{abi} does not support FS_TRUNCATE (requires ABI v3+); install bubblewrap for exec isolation"
        )));
    }
    if caps.edit {
        return Err(ToolError::PermissionDenied(
            "writable exec requires bubblewrap (bwrap); Landlock only supports read-only exec"
                .into(),
        ));
    }
    if !caps.net {
        return Err(ToolError::PermissionDenied(
            "default no-network isolation requires blocking both TCP and UDP; Landlock cannot isolate UDP — install bubblewrap for no-network exec"
                .into(),
        ));
    }
    Ok(())
}

/// Build a Landlock-confined `program argv` at `cwd` without spawning it.
/// Bare program names resolve against the sanitized PATH. The returned
/// `PreparedCommand` guards (ruleset fd via the pre_exec closure arg, tmp dir)
/// must outlive `cmd.spawn()`.
///
/// Callers must have already verified `SensitiveScanMode::FailOnFirst` is clean.
#[cfg(target_os = "linux")]
pub(crate) fn landlock_command(
    abi: i32,
    root: &WorkspaceRoot,
    caps: &Capabilities,
    program: &str,
    args: &[String],
    cwd: &Path,
) -> Result<PreparedCommand, ToolError> {
    validate_landlock_preconditions(abi, caps)?;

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

    let tmp_guard = TempDirGuard::new()?;
    let ruleset_fd = build_landlock_ruleset(abi, root.root(), tmp_guard.path(), caps.net)?;
    let raw_ruleset_fd = ruleset_fd.raw_fd();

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
    cmd.kill_on_drop(true);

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
            if libc::syscall(libc::SYS_landlock_restrict_self, raw_ruleset_fd, 0usize) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    Ok(PreparedCommand {
        cmd,
        backend: "landlock",
        guards: vec![
            Box::new(tmp_guard) as Box<dyn std::any::Any + Send>,
            Box::new(ruleset_fd),
        ],
        masked_entries: Default::default(),
    })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn landlock_command(
    _abi: i32,
    _root: &WorkspaceRoot,
    _caps: &Capabilities,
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
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use uuid::Uuid;

    use crate::boundary::ToolError;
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

    const FILE_ACCESS_MASK: u64 =
        FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV;

    const NET_BIND_TCP: u64 = 1 << 0;
    const NET_CONNECT_TCP: u64 = 1 << 1;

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

    pub struct OwnedFdGuard(libc::c_int);

    impl OwnedFdGuard {
        pub fn raw_fd(&self) -> libc::c_int {
            self.0
        }
    }

    impl Drop for OwnedFdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    pub struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        pub fn new() -> Result<Self, ToolError> {
            let dir = std::env::temp_dir().join(format!("mcptun-ll-{}", Uuid::new_v4()));
            fs::create_dir_all(&dir)?;
            Ok(Self(dir))
        }

        pub fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub fn build_landlock_ruleset(
        abi: i32,
        workspace: &Path,
        tmp_dir: &Path,
        allow_net: bool,
    ) -> Result<OwnedFdGuard, ToolError> {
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
            | FS_MAKE_SYM;
        if abi >= 2 {
            handled_fs |= FS_REFER;
        }
        if abi >= 3 {
            handled_fs |= FS_TRUNCATE;
        }
        if abi >= 5 {
            handled_fs |= FS_IOCTL_DEV;
        }

        let handled_net = if !allow_net && abi >= 4 {
            NET_BIND_TCP | NET_CONNECT_TCP
        } else {
            0
        };

        let scoped = if abi >= 6 {
            SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
        } else {
            0
        };

        let attr = LandlockRulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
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
        let ruleset = OwnedFdGuard(raw_fd as libc::c_int);
        unsafe {
            libc::fcntl(ruleset.raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        }

        let dir_rx = (FS_READ_FILE | FS_READ_DIR | FS_EXECUTE) & handled_fs;
        for p in READ_ONLY_SYSTEM_DIRS {
            add_path_rule_if_exists(ruleset.raw_fd(), Path::new(p), dir_rx)?;
        }

        let file_ro = FS_READ_FILE & handled_fs;
        for p in ["/etc/ld.so.cache", "/dev/zero", "/dev/urandom"] {
            add_path_rule_if_exists(ruleset.raw_fd(), Path::new(p), file_ro)?;
        }
        if allow_net {
            for p in ["/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"] {
                add_path_rule_if_exists(ruleset.raw_fd(), Path::new(p), file_ro)?;
            }
        }

        // /proc read-only allows binaries (such as NixOS wrapped-sh) to inspect /proc/self/exe
        add_path_rule_if_exists(
            ruleset.raw_fd(),
            Path::new("/proc"),
            (FS_READ_FILE | FS_READ_DIR) & handled_fs,
        )?;

        let dev_null_access =
            (FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE | FS_IOCTL_DEV) & handled_fs;
        add_path_rule_if_exists(ruleset.raw_fd(), Path::new("/dev/null"), dev_null_access)?;

        // Workspace is strictly read-only under Landlock
        add_path_rule(
            ruleset.raw_fd(),
            workspace,
            (FS_READ_FILE | FS_READ_DIR) & handled_fs,
        )?;

        // Private scratch directory for TMPDIR / HOME
        let tmp_access = handled_fs & !(FS_MAKE_CHAR | FS_MAKE_BLOCK | FS_IOCTL_DEV);
        add_path_rule(ruleset.raw_fd(), tmp_dir, tmp_access)?;

        Ok(ruleset)
    }

    fn add_path_rule_if_exists(
        ruleset_fd: libc::c_int,
        path: &Path,
        access: u64,
    ) -> Result<(), ToolError> {
        if !path.exists() {
            return Ok(());
        }
        add_path_rule(ruleset_fd, path, access)
    }

    fn add_path_rule(ruleset_fd: libc::c_int, path: &Path, access: u64) -> Result<(), ToolError> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| ToolError::InvalidInput("path contains NUL byte".into()))?;
        let raw_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                return Ok(());
            }
            return Err(ToolError::Io(err));
        }
        let path_fd = OwnedFdGuard(raw_fd);

        let is_dir = fs::metadata(path).is_ok_and(|m| m.is_dir());
        let allowed_access = if is_dir {
            access
        } else {
            access & FILE_ACCESS_MASK
        };
        if allowed_access == 0 {
            return Ok(());
        }

        let attr = LandlockPathBeneathAttr {
            allowed_access,
            parent_fd: path_fd.raw_fd(),
        };
        let res = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset_fd,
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
