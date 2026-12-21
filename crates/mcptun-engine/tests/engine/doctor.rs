use std::path::Path;

use mcptun_engine::{SandboxBackend, run_doctor};

#[test]
fn doctor_smoke_test() {
    let report = run_doctor(Some(Path::new(".")));
    assert!(!report.os.is_empty());
    let ws = report.workspace_check.as_ref().unwrap();
    assert!(ws.readable);
    assert!(ws.sensitive_scan.is_some());
    assert_eq!(ws.capability_resolutions.len(), 3);
    if matches!(report.sandbox, SandboxBackend::Unavailable { .. }) {
        assert!(
            ws.capability_resolutions
                .iter()
                .all(|scenario| !scenario.resolution.effective.exec)
        );
        assert!(report.recommendation.is_some());
    }
    if matches!(
        report.sandbox,
        SandboxBackend::Bubblewrap {
            net_isolated: true,
            ..
        }
    ) {
        assert!(report.recommendation.is_none());
    }
}
