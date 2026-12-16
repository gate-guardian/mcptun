pub(crate) mod bwrap;
pub(crate) mod landlock;

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use crate::sandbox::SandboxBackend;

pub(crate) const SHELL_PROGRAM: &str = "sh";

const ALLOWED_PATH_PREFIXES: &[&str] = &[
    "/nix/store/",
    "/run/current-system/sw/bin",
    "/etc/profiles/per-user/",
    "/nix/var/nix/profiles/",
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
];

const FALLBACK_PATH_DIRS: &[&str] = &["/run/current-system/sw/bin", "/usr/bin", "/bin"];

pub(super) const READ_ONLY_SYSTEM_DIRS: &[&str] = &[
    "/usr",
    "/bin",
    "/lib",
    "/lib64",
    "/nix/store",
    "/run/current-system",
    "/etc/static",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/profiles",
    "/nix/var/nix/profiles",
];

#[derive(Debug, Clone)]
pub(crate) struct HostKernelProbe {
    pub kernel_release: Option<String>,
    pub is_wsl2: bool,
    pub landlock_abi: Option<i64>,
    pub landlock_status: String,
    pub landlock_capabilities: Vec<String>,
    pub unprivileged_userns_clone: Option<String>,
    pub apparmor_restrict_userns: Option<String>,
}

pub(crate) fn probe_host_kernel() -> HostKernelProbe {
    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string());

    let is_wsl2 = kernel_release
        .as_deref()
        .is_some_and(|k| k.to_ascii_lowercase().contains("microsoft"));

    let (landlock_abi, landlock_status, landlock_capabilities) = probe_landlock_detail();

    let unprivileged_userns_clone =
        fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
            .ok()
            .map(|s| s.trim().to_string());

    let apparmor_restrict_userns =
        fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .ok()
            .map(|s| s.trim().to_string());

    HostKernelProbe {
        kernel_release,
        is_wsl2,
        landlock_abi,
        landlock_status,
        landlock_capabilities,
        unprivileged_userns_clone,
        apparmor_restrict_userns,
    }
}

pub(crate) fn kill_process_group(pgid: Option<i32>) {
    #[cfg(target_os = "linux")]
    if let Some(pgid) = pgid {
        unsafe {
            libc::killpg(pgid, libc::SIGKILL);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = pgid;
}

pub(crate) fn detect_sandbox_uncached() -> SandboxBackend {
    let mut bwrap_probe_err: Option<String> = None;
    if let Some(bwrap_bin) = bwrap::find_bwrap_binary() {
        match bwrap::probe_bwrap(&bwrap_bin) {
            Ok(net_isolated) => {
                return SandboxBackend::Bubblewrap {
                    bwrap_bin,
                    net_isolated,
                };
            }
            Err(err) => {
                bwrap_probe_err = Some(err);
            }
        }
    }

    if let Some(abi) = probe_landlock_abi() {
        return SandboxBackend::Landlock {
            abi,
            tcp_isolated: abi >= 4,
            scoped_ipc: abi >= 6,
        };
    }

    let reason = match bwrap_probe_err {
        Some(err) => format!("{err}; Landlock LSM unavailable"),
        None => "neither bubblewrap (bwrap) nor Landlock LSM is available".to_string(),
    };
    SandboxBackend::Unavailable { reason }
}

pub(crate) fn build_sanitized_path() -> OsString {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    if let Some(host_path) = std::env::var_os("PATH") {
        for entry in std::env::split_paths(&host_path) {
            let s = entry.to_string_lossy();
            if ALLOWED_PATH_PREFIXES.iter().any(|p| s.starts_with(p))
                && entry.exists()
                && seen.insert(entry.clone())
            {
                dirs.push(entry);
            }
        }
    }

    for fallback in FALLBACK_PATH_DIRS {
        let p = PathBuf::from(fallback);
        if p.exists() && seen.insert(p.clone()) {
            dirs.push(p);
        }
    }

    std::env::join_paths(dirs).unwrap_or_else(|_| OsString::from("/usr/bin:/bin"))
}

pub(super) fn build_sanitized_pkg_config_path() -> Option<OsString> {
    let host = std::env::var_os("PKG_CONFIG_PATH")?;
    let dirs: Vec<PathBuf> = std::env::split_paths(&host)
        .filter(|entry| {
            let s = entry.to_string_lossy();
            (s.starts_with("/nix/store/") || s.starts_with("/usr/") || s.starts_with("/lib/"))
                && entry.exists()
        })
        .collect();
    if dirs.is_empty() {
        None
    } else {
        std::env::join_paths(dirs).ok()
    }
}

pub(super) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(target_os = "linux")]
#[must_use]
pub fn probe_landlock_abi() -> Option<i32> {
    // LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi > 0 {
        i32::try_from(abi).ok()
    } else {
        None
    }
}

#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn probe_landlock_abi() -> Option<i32> {
    None
}

#[cfg(target_os = "linux")]
pub(crate) fn probe_landlock_detail() -> (Option<i64>, String, Vec<String>) {
    // LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };

    if abi < 0 {
        let err = std::io::Error::last_os_error();
        let status = match err.raw_os_error() {
            Some(libc::ENOSYS) => "unsupported by kernel (ENOSYS)".to_string(),
            Some(libc::EOPNOTSUPP) => "disabled in kernel LSM config (EOPNOTSUPP)".to_string(),
            _ => format!("unavailable ({err})"),
        };
        return (None, status, Vec::new());
    }

    let mut caps = Vec::new();
    if abi >= 1 {
        caps.push("v1: filesystem read/write/exec".into());
    }
    if abi >= 2 {
        caps.push("v2: fs_refer (cross-dir rename/link)".into());
    }
    if abi >= 3 {
        caps.push("v3: fs_truncate".into());
    }
    if abi >= 4 {
        caps.push("v4: tcp bind/connect".into());
    }
    if abi >= 5 {
        caps.push("v5: device ioctl_dev".into());
    }
    if abi >= 6 {
        caps.push("v6: abstract unix socket & signal scoping".into());
    }
    if abi >= 7 {
        caps.push("v7+: audit / tsync / unix / udp (kernel dependent)".into());
    }

    (Some(abi as i64), format!("enabled (ABI v{abi})"), caps)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn probe_landlock_detail() -> (Option<i64>, String, Vec<String>) {
    (None, "non-linux platform (Landlock N/A)".into(), Vec::new())
}
