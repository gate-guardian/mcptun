use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::exec::SandboxBackend;

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub os: String,
    pub arch: String,
    pub kernel_release: Option<String>,
    pub is_wsl2: bool,
    pub landlock_abi: Option<i64>,
    pub landlock_status: String,
    pub landlock_capabilities: Vec<String>,
    pub sandbox: SandboxBackend,
    pub unprivileged_userns_clone: Option<String>,
    pub apparmor_restrict_userns: Option<String>,
    pub workspace_check: Option<WorkspaceCheck>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceCheck {
    pub input_path: String,
    pub canonical_path: Option<String>,
    pub readable: bool,
    pub error: Option<String>,
}

#[must_use]
pub fn run_doctor(check_dir: Option<&Path>) -> DoctorReport {
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();

    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string());

    let is_wsl2 = kernel_release
        .as_deref()
        .is_some_and(|k| k.to_ascii_lowercase().contains("microsoft"));

    let (landlock_abi, landlock_status, landlock_capabilities) = probe_landlock();
    let sandbox = SandboxBackend::detect();

    let unprivileged_userns_clone = fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
        .ok()
        .map(|s| s.trim().to_string());

    let apparmor_restrict_userns =
        fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .ok()
            .map(|s| s.trim().to_string());

    let workspace_check = check_dir.map(|dir| match fs::canonicalize(dir) {
        Ok(canon) => {
            let readable = fs::read_dir(&canon).is_ok();
            WorkspaceCheck {
                input_path: dir.display().to_string(),
                canonical_path: Some(canon.display().to_string()),
                readable,
                error: if readable {
                    None
                } else {
                    Some("directory is not readable".into())
                },
            }
        }
        Err(e) => WorkspaceCheck {
            input_path: dir.display().to_string(),
            canonical_path: None,
            readable: false,
            error: Some(e.to_string()),
        },
    });

    DoctorReport {
        os,
        arch,
        kernel_release,
        is_wsl2,
        landlock_abi,
        landlock_status,
        landlock_capabilities,
        sandbox,
        unprivileged_userns_clone,
        apparmor_restrict_userns,
        workspace_check,
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn probe_landlock_abi() -> Option<i32> {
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
pub(crate) fn probe_landlock_abi() -> Option<i32> {
    None
}

#[cfg(target_os = "linux")]
fn probe_landlock() -> (Option<i64>, String, Vec<String>) {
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

    (
        Some(abi as i64),
        format!("enabled (ABI v{abi})"),
        caps,
    )
}

#[cfg(not(target_os = "linux"))]
fn probe_landlock() -> (Option<i64>, String, Vec<String>) {
    (None, "non-linux platform (Landlock N/A)".into(), Vec::new())
}
