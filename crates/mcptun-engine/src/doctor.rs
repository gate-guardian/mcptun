use std::path::Path;

use mcptun_protocol::Capabilities;
use serde::Serialize;

use crate::isolation::{CapabilityResolution, resolve_capabilities_pure};
use mcptun_sandbox::{IsolationProbe, SandboxBackend, probe_host_kernel};
use mcptun_workspace::WorkspaceRoot;

fn serialize_sandbox<S: serde::Serializer>(
    backend: &SandboxBackend,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let (binary, isolated, reason) = match backend {
        SandboxBackend::Bubblewrap { bwrap_bin } => (Some(bwrap_bin), true, None),
        SandboxBackend::Unavailable { reason } => (None, false, Some(reason)),
    };
    serde_json::json!({
        "available": isolated, "binary": binary, "network_isolation": isolated, "reason": reason,
        "https_registries": mcptun_sandbox::network::REGISTRIES
    })
    .serialize(serializer)
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub os: String,
    pub arch: String,
    pub kernel_release: Option<String>,
    pub is_wsl2: bool,
    #[serde(serialize_with = "serialize_sandbox")]
    pub sandbox: SandboxBackend,
    pub unprivileged_userns_clone: Option<String>,
    pub apparmor_restrict_userns: Option<String>,
    pub recommendation: Option<String>,
    pub workspace_check: Option<WorkspaceCheck>,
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
    pub capability_resolutions: Vec<DoctorCapabilityScenario>,
}

#[must_use]
pub fn run_doctor(check_dir: Option<&Path>) -> DoctorReport {
    run_doctor_with_sandbox(check_dir, SandboxBackend::detect())
}

pub(crate) fn run_doctor_with_sandbox(
    check_dir: Option<&Path>,
    sandbox: SandboxBackend,
) -> DoctorReport {
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();

    let host = probe_host_kernel();
    let recommendation = build_recommendation(
        &sandbox,
        host.unprivileged_userns_clone.as_deref(),
        host.apparmor_restrict_userns.as_deref(),
    );

    let workspace_check = check_dir.map(|dir| inspect_workspace(dir, &sandbox));

    DoctorReport {
        os,
        arch,
        kernel_release: host.kernel_release,
        is_wsl2: host.is_wsl2,
        sandbox,
        unprivileged_userns_clone: host.unprivileged_userns_clone,
        apparmor_restrict_userns: host.apparmor_restrict_userns,
        recommendation,
        workspace_check,
    }
}

fn inspect_workspace(dir: &Path, sandbox: &SandboxBackend) -> WorkspaceCheck {
    match WorkspaceRoot::open(dir) {
        Ok(root) => {
            let canon = root.root();
            let probe = IsolationProbe::inspect(canon, true);
            WorkspaceCheck {
                input_path: dir.display().to_string(),
                canonical_path: Some(canon.display().to_string()),
                readable: true,
                error: None,
                capability_resolutions: evaluate_doctor_scenarios(sandbox, &probe),
            }
        }
        Err(e) => WorkspaceCheck {
            input_path: dir.display().to_string(),
            canonical_path: None,
            readable: false,
            error: Some(e.to_string()),
            capability_resolutions: Vec::new(),
        },
    }
}

fn evaluate_doctor_scenarios(
    sandbox: &SandboxBackend,
    probe: &IsolationProbe,
) -> Vec<DoctorCapabilityScenario> {
    let scenarios = [
        ("read+exec (default no-net)", Capabilities::read_exec()),
        (
            "read+edit+exec (default no-net)",
            Capabilities::read_edit_exec(),
        ),
        (
            "read+exec+registry HTTPS",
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
        SandboxBackend::Bubblewrap { .. } => None,
        SandboxBackend::Unavailable { .. } => Some(format!(
            "Check bubblewrap (bwrap) installation and network namespace support.{userns_hint}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::run_doctor_with_sandbox;
    use mcptun_sandbox::SandboxBackend;

    use crate::test_support::TempDir;

    #[test]
    fn doctor_reports_bubblewrap_availability_without_suggesting_allow_net() {
        let ws = TempDir::new("ws");
        fs::write(ws.0.join(".env"), "SECRET=1\n").unwrap();

        let bwrap = SandboxBackend::Bubblewrap {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
        };
        let bwrap_rep = run_doctor_with_sandbox(Some(&ws.0), bwrap);
        assert!(bwrap_rep.recommendation.is_none());
        let bwrap_ws = bwrap_rep.workspace_check.unwrap();
        assert!(
            bwrap_ws
                .capability_resolutions
                .iter()
                .all(|s| s.resolution.effective.exec)
        );

        let unavail = SandboxBackend::Unavailable {
            reason: "none".into(),
        };
        let unavail_rep = run_doctor_with_sandbox(Some(&ws.0), unavail);
        let unavail_rec = unavail_rep.recommendation.unwrap();
        assert!(unavail_rec.contains("bubblewrap"), "{unavail_rec}");
        assert!(!unavail_rec.contains("--allow-net"), "{unavail_rec}");
    }
}
