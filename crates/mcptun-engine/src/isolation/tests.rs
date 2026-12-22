use std::path::PathBuf;

use mcptun_protocol::Capabilities;

use super::{IsolationProbe, Restriction, SandboxBackend, resolve_capabilities_pure};

fn bwrap() -> SandboxBackend {
    SandboxBackend::Bubblewrap {
        bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
    }
}

#[test]
fn unavailable_backend_only_restricts_requested_execution() {
    let unavail = SandboxBackend::Unavailable {
        reason: "none".into(),
    };
    let req_net_no_exec = Capabilities {
        read: true,
        edit: false,
        delete: false,
        exec: false,
        net: true,
    };
    let no_exec = resolve_capabilities_pure(
        req_net_no_exec,
        &unavail,
        &IsolationProbe {
            scan_error: None,
            git_lock_error: None,
        },
    );
    assert!(!no_exec.effective.exec);
    assert!(!no_exec.effective.net);
    assert!(no_exec.restrictions.is_empty());

    let res_unavail = resolve_capabilities_pure(
        Capabilities::read_exec(),
        &unavail,
        &IsolationProbe {
            scan_error: None,
            git_lock_error: None,
        },
    );
    assert!(!res_unavail.effective.exec);
    assert!(matches!(
        res_unavail.restrictions.as_slice(),
        [Restriction::SandboxUnavailable { .. }]
    ));
}

#[test]
fn masked_files_preserve_requested_bubblewrap_capabilities() {
    for req in [
        Capabilities::read_exec(),
        Capabilities::read_edit_exec(),
        Capabilities {
            net: true,
            ..Capabilities::read_edit_exec()
        },
    ] {
        let res = resolve_capabilities_pure(
            req,
            &bwrap(),
            &IsolationProbe {
                scan_error: None,
                git_lock_error: None,
            },
        );
        assert_eq!(res.effective, req);
        assert!(res.restrictions.is_empty());
    }
}

#[test]
fn failed_masking_disables_execution_but_keeps_editing() {
    let bwrap_scan_fail = resolve_capabilities_pure(
        Capabilities {
            net: true,
            ..Capabilities::read_edit_exec()
        },
        &bwrap(),
        &IsolationProbe {
            scan_error: Some("unmaskable symlink".into()),
            git_lock_error: None,
        },
    );
    assert!(!bwrap_scan_fail.effective.exec);
    assert!(!bwrap_scan_fail.effective.net);
    assert!(bwrap_scan_fail.effective.edit);
    assert!(matches!(
        bwrap_scan_fail.restrictions.as_slice(),
        [Restriction::SensitiveFileMaskingUnavailable { .. }]
    ));
}

#[test]
fn writable_execution_requires_git_protection() {
    let bwrap_git = resolve_capabilities_pure(
        Capabilities::read_edit_exec(),
        &bwrap(),
        &IsolationProbe {
            scan_error: None,
            git_lock_error: Some("symlinked .git".into()),
        },
    );
    assert!(!bwrap_git.effective.exec);
    assert!(matches!(
        bwrap_git.restrictions.as_slice(),
        [Restriction::WritableExecUnsupported { .. }]
    ));
}

#[test]
fn bubblewrap_always_requires_network_isolation() {
    let unavailable = SandboxBackend::Unavailable {
        reason: "network namespace unavailable".into(),
    };
    let bwrap_with_net = resolve_capabilities_pure(
        Capabilities {
            net: true,
            ..Capabilities::read_exec()
        },
        &unavailable,
        &IsolationProbe::default(),
    );
    assert!(!bwrap_with_net.effective.exec);
    assert!(!bwrap_with_net.effective.net);
}

#[tokio::test]
async fn clean_scan_cannot_restore_startup_disabled_execution() {
    let ws = crate::test_support::TempDir::new("disabled");
    let mount = crate::Mount::open(&ws.0, Capabilities::read_only()).unwrap();
    let (workspace, _) = mount.target(".").unwrap();
    let disabled = mount.verify_execution(&workspace, None).await;
    assert!(matches!(
        disabled,
        Err(crate::ToolError::PermissionDenied(_))
    ));
}
