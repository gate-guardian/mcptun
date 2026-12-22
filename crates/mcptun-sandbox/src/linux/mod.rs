pub(crate) mod bwrap;
pub(crate) mod home;

use std::fs;
use std::path::Path;

use crate::SandboxBackend;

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
pub struct HostKernelProbe {
    pub kernel_release: Option<String>,
    pub is_wsl2: bool,
    pub unprivileged_userns_clone: Option<String>,
    pub apparmor_restrict_userns: Option<String>,
}

pub fn probe_host_kernel() -> HostKernelProbe {
    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string());

    let is_wsl2 = kernel_release
        .as_deref()
        .is_some_and(|k| k.to_ascii_lowercase().contains("microsoft"));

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
        unprivileged_userns_clone,
        apparmor_restrict_userns,
    }
}

pub(crate) fn detect_sandbox_uncached() -> SandboxBackend {
    let Some(bwrap_bin) = bwrap::find_bwrap_binary() else {
        return SandboxBackend::Unavailable {
            reason: "install bubblewrap (bwrap) to enable command execution".into(),
        };
    };
    match bwrap::probe_bwrap(&bwrap_bin) {
        Ok(()) => SandboxBackend::Bubblewrap { bwrap_bin },
        Err(reason) => SandboxBackend::Unavailable { reason },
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
