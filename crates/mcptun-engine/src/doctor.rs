use std::fs;
use std::path::Path;

use mcptun_protocol::Capabilities;
use serde::Serialize;

use crate::sandbox::linux::probe_host_kernel;
pub use crate::sandbox::linux::probe_landlock_abi;
use crate::sandbox::scan::{
    SensitiveScanBudget, SensitiveScanError, SensitiveScanMode, SensitiveScanReport,
    scan_sensitive_files,
};
use crate::sandbox::{
    CapabilityResolution, SandboxBackend, StartupIsolationProbe, resolve_capabilities_pure,
};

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
    pub recommendation: Option<String>,
    pub workspace_check: Option<WorkspaceCheck>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SensitiveScanSummary {
    pub status: String,
    pub sensitive_file_count: usize,
    pub dirs_visited: usize,
    pub entries_visited: usize,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCapabilityScenario {
    pub label: String,
    pub resolution: CapabilityResolution,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceCheck {
    pub input_path: String,
    pub canonical_path: Option<String>,
    pub readable: bool,
    pub error: Option<String>,
    pub sensitive_scan: Option<SensitiveScanSummary>,
    pub capability_resolutions: Vec<DoctorCapabilityScenario>,
}

#[must_use]
pub fn run_doctor(check_dir: Option<&Path>) -> DoctorReport {
    run_doctor_with_sandbox(
        check_dir,
        SandboxBackend::detect(),
        &SensitiveScanBudget::default(),
    )
}

pub(crate) fn run_doctor_with_sandbox(
    check_dir: Option<&Path>,
    sandbox: SandboxBackend,
    budget: &SensitiveScanBudget,
) -> DoctorReport {
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();

    let host = probe_host_kernel();
    let recommendation = build_recommendation(
        &sandbox,
        host.unprivileged_userns_clone.as_deref(),
        host.apparmor_restrict_userns.as_deref(),
    );

    let workspace_check = check_dir.map(|dir| inspect_workspace(dir, &sandbox, budget));

    DoctorReport {
        os,
        arch,
        kernel_release: host.kernel_release,
        is_wsl2: host.is_wsl2,
        landlock_abi: host.landlock_abi,
        landlock_status: host.landlock_status,
        landlock_capabilities: host.landlock_capabilities,
        sandbox,
        unprivileged_userns_clone: host.unprivileged_userns_clone,
        apparmor_restrict_userns: host.apparmor_restrict_userns,
        recommendation,
        workspace_check,
    }
}

fn inspect_workspace(
    dir: &Path,
    sandbox: &SandboxBackend,
    budget: &SensitiveScanBudget,
) -> WorkspaceCheck {
    match fs::canonicalize(dir) {
        Ok(canon) => {
            let readable = fs::read_dir(&canon).is_ok();
            let (sensitive_scan, capability_resolutions) = if readable {
                let scan =
                    scan_sensitive_files(&canon, SensitiveScanMode::CollectForMasking, budget);
                let probe = StartupIsolationProbe::from_scan(sandbox, &canon, true, &scan);
                (
                    Some(summarize_sensitive_scan(&scan)),
                    evaluate_doctor_scenarios(sandbox, &probe),
                )
            } else {
                (None, Vec::new())
            };
            WorkspaceCheck {
                input_path: dir.display().to_string(),
                canonical_path: Some(canon.display().to_string()),
                readable,
                error: if readable {
                    None
                } else {
                    Some("directory is not readable".into())
                },
                sensitive_scan,
                capability_resolutions,
            }
        }
        Err(e) => WorkspaceCheck {
            input_path: dir.display().to_string(),
            canonical_path: None,
            readable: false,
            error: Some(e.to_string()),
            sensitive_scan: None,
            capability_resolutions: Vec::new(),
        },
    }
}

fn summarize_sensitive_scan(
    scan: &Result<SensitiveScanReport, SensitiveScanError>,
) -> SensitiveScanSummary {
    match scan {
        Ok(report) => SensitiveScanSummary {
            status: if report.sensitive_files.is_empty() {
                "clean".into()
            } else {
                "sensitive_files_present".into()
            },
            sensitive_file_count: report.sensitive_files.len(),
            dirs_visited: report.dirs_visited,
            entries_visited: report.entries_visited,
            detail: None,
        },
        Err(err) => SensitiveScanSummary {
            status: "error".into(),
            sensitive_file_count: 0,
            dirs_visited: 0,
            entries_visited: 0,
            detail: Some(err.to_string()),
        },
    }
}

fn evaluate_doctor_scenarios(
    sandbox: &SandboxBackend,
    probe: &StartupIsolationProbe,
) -> Vec<DoctorCapabilityScenario> {
    let scenarios = [
        ("read+exec (default no-net)", Capabilities::read_exec()),
        (
            "read+edit+exec (default no-net)",
            Capabilities::read_edit_exec(),
        ),
        (
            "read+exec+net",
            Capabilities {
                net: true,
                ..Capabilities::read_exec()
            },
        ),
    ];

    scenarios
        .into_iter()
        .map(|(label, req)| DoctorCapabilityScenario {
            label: label.into(),
            resolution: resolve_capabilities_pure(req, sandbox, probe),
        })
        .collect()
}

fn build_recommendation(
    sandbox: &SandboxBackend,
    unprivileged_userns_clone: Option<&str>,
    apparmor_restrict_userns: Option<&str>,
) -> Option<String> {
    let userns_blocked =
        unprivileged_userns_clone == Some("0") || apparmor_restrict_userns == Some("1");
    let userns_hint = if userns_blocked {
        " Ensure unprivileged user namespaces are enabled for bwrap (check kernel.unprivileged_userns_clone / kernel.apparmor_restrict_unprivileged_userns)."
    } else {
        ""
    };

    match sandbox {
        SandboxBackend::Bubblewrap {
            net_isolated: true, ..
        } => None,
        SandboxBackend::Bubblewrap {
            net_isolated: false,
            ..
        } => Some(format!(
            "Bubblewrap failed --unshare-net probing on this host; default no-network exec is disabled.{userns_hint}"
        )),
        SandboxBackend::Landlock { abi, .. } => Some(format!(
            "Install bubblewrap (bwrap) for default no-network isolation, writable exec, and sensitive-file masking (current Landlock ABI v{abi} enforces strict read-only no-sensitive-file isolation and disables no-network exec).{userns_hint}"
        )),
        SandboxBackend::Unavailable { .. } => Some(format!(
            "Install bubblewrap (bwrap) to enable isolated exec capabilities.{userns_hint}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use uuid::Uuid;

    use super::run_doctor_with_sandbox;
    use crate::sandbox::SandboxBackend;
    use crate::sandbox::scan::SensitiveScanBudget;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-doc-{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn doctor_reports_resolutions_and_prioritizes_bubblewrap_without_suggesting_allow_net() {
        let ws = TempDir::new("ws");
        fs::write(ws.0.join(".env"), "SECRET=1\n").unwrap();

        let bwrap = SandboxBackend::Bubblewrap {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            net_isolated: true,
        };
        let bwrap_rep =
            run_doctor_with_sandbox(Some(&ws.0), bwrap, &SensitiveScanBudget::default());
        assert!(bwrap_rep.recommendation.is_none());
        let bwrap_ws = bwrap_rep.workspace_check.unwrap();
        assert_eq!(
            bwrap_ws
                .sensitive_scan
                .as_ref()
                .unwrap()
                .sensitive_file_count,
            1
        );
        assert!(
            bwrap_ws
                .capability_resolutions
                .iter()
                .all(|s| s.resolution.effective.exec)
        );

        let ll7 = SandboxBackend::Landlock {
            abi: 7,
            tcp_isolated: true,
            scoped_ipc: true,
        };
        let ll7_rep = run_doctor_with_sandbox(Some(&ws.0), ll7, &SensitiveScanBudget::default());
        let ll7_rec = ll7_rep.recommendation.unwrap();
        assert!(ll7_rec.contains("bubblewrap"), "{ll7_rec}");
        assert!(!ll7_rec.contains("--allow-net"), "{ll7_rec}");
        let ll7_ws = ll7_rep.workspace_check.unwrap();
        assert!(
            ll7_ws
                .capability_resolutions
                .iter()
                .all(|s| !s.resolution.effective.exec)
        );

        let ll2 = SandboxBackend::Landlock {
            abi: 2,
            tcp_isolated: false,
            scoped_ipc: false,
        };
        let ll2_rep = run_doctor_with_sandbox(Some(&ws.0), ll2, &SensitiveScanBudget::default());
        let ll2_rec = ll2_rep.recommendation.unwrap();
        assert!(ll2_rec.contains("bubblewrap"), "{ll2_rec}");
        assert!(!ll2_rec.contains("--allow-net"), "{ll2_rec}");

        let unavail = SandboxBackend::Unavailable {
            reason: "none".into(),
        };
        let unavail_rep =
            run_doctor_with_sandbox(Some(&ws.0), unavail, &SensitiveScanBudget::default());
        let unavail_rec = unavail_rep.recommendation.unwrap();
        assert!(unavail_rec.contains("bubblewrap"), "{unavail_rec}");
        assert!(!unavail_rec.contains("--allow-net"), "{unavail_rec}");
    }
}
