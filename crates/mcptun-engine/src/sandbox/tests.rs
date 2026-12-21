use std::collections::BTreeMap;
use std::path::PathBuf;

use mcptun_protocol::Capabilities;

use super::scan::FileIdentity;
use super::{
    IsolationProbe, Restriction, SandboxBackend, ScanStatus, check_session_masks,
    resolve_capabilities_pure,
};

fn bwrap(net_isolated: bool) -> SandboxBackend {
    SandboxBackend::Bubblewrap {
        bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
        net_isolated,
    }
}

fn landlock(abi: i32) -> SandboxBackend {
    SandboxBackend::Landlock {
        abi,
        scoped_ipc: abi >= 6,
    }
}

fn id(ino: u64) -> FileIdentity {
    #[cfg(unix)]
    {
        FileIdentity { dev: 1, ino }
    }
    #[cfg(not(unix))]
    {
        let _ = ino;
        FileIdentity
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
            scan: ScanStatus::NotNeeded,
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
            scan: ScanStatus::NotNeeded,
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
            &bwrap(true),
            &IsolationProbe {
                scan: ScanStatus::SensitiveFilesFound { count: 3 },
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
        &bwrap(true),
        &IsolationProbe {
            scan: ScanStatus::Failed {
                reason: "unmaskable symlink".into(),
            },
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
        &bwrap(true),
        &IsolationProbe {
            scan: ScanStatus::Clean,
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
fn bubblewrap_requires_network_isolation_unless_network_was_requested() {
    let bwrap_no_net_iso = resolve_capabilities_pure(
        Capabilities::read_exec(),
        &bwrap(false),
        &IsolationProbe::clean(),
    );
    assert!(!bwrap_no_net_iso.effective.exec);
    assert!(matches!(
        bwrap_no_net_iso.restrictions.as_slice(),
        [Restriction::NetworkIsolationUnavailable { .. }]
    ));
    let bwrap_with_net = resolve_capabilities_pure(
        Capabilities {
            net: true,
            ..Capabilities::read_exec()
        },
        &bwrap(false),
        &IsolationProbe::clean(),
    );
    assert!(bwrap_with_net.effective.exec);
    assert!(bwrap_with_net.effective.net);
}

#[test]
fn landlock_requires_truncate_protection_and_read_only_access() {
    let ll_abi2 = resolve_capabilities_pure(
        Capabilities {
            net: true,
            ..Capabilities::read_exec()
        },
        &landlock(2),
        &IsolationProbe::clean(),
    );
    assert!(!ll_abi2.effective.exec);
    assert!(!ll_abi2.effective.net);
    assert!(matches!(
        ll_abi2.restrictions.as_slice(),
        [Restriction::ReadOnlyIsolationUnavailable { .. }]
    ));

    // Landlock ABI >= 3 with writable request -> WritableExecUnsupported.
    let ll_rw = resolve_capabilities_pure(
        Capabilities {
            net: true,
            ..Capabilities::read_edit_exec()
        },
        &landlock(4),
        &IsolationProbe::clean(),
    );
    assert!(!ll_rw.effective.exec);
    assert!(!ll_rw.effective.net);
    assert!(matches!(
        ll_rw.restrictions.as_slice(),
        [Restriction::WritableExecUnsupported { .. }]
    ));
}

#[test]
fn landlock_requires_explicit_network_access_and_a_clean_workspace() {
    let ll_nonet = resolve_capabilities_pure(
        Capabilities::read_exec(),
        &landlock(7),
        &IsolationProbe::clean(),
    );
    assert!(!ll_nonet.effective.exec);
    assert!(matches!(
        ll_nonet.restrictions.as_slice(),
        [Restriction::NetworkIsolationUnavailable { .. }]
    ));

    // Landlock ABI >= 3 with sensitive file -> SensitiveFileMaskingUnavailable.
    let ll_env = resolve_capabilities_pure(
        Capabilities {
            net: true,
            ..Capabilities::read_exec()
        },
        &landlock(4),
        &IsolationProbe {
            scan: ScanStatus::SensitiveFilesFound { count: 1 },
            git_lock_error: None,
        },
    );
    assert!(!ll_env.effective.exec);
    assert!(!ll_env.effective.net);
    assert!(matches!(
        ll_env.restrictions.as_slice(),
        [Restriction::SensitiveFileMaskingUnavailable { .. }]
    ));

    // Landlock ABI >= 3 + read-only + --allow-net + clean -> enabled.
    let ll_ok = resolve_capabilities_pure(
        Capabilities {
            net: true,
            ..Capabilities::read_exec()
        },
        &landlock(3),
        &IsolationProbe::clean(),
    );
    assert!(ll_ok.effective.exec);
    assert!(ll_ok.effective.net);
    assert!(ll_ok.restrictions.is_empty());
}

#[tokio::test]
async fn clean_scan_cannot_restore_startup_disabled_execution() {
    let ws = crate::test_support::TempDir::new("disabled");
    let disabled = super::watch::SensitiveScanCache::new()
        .verify_and_scan(
            Capabilities::read_only(),
            &bwrap(true),
            &ws.0,
            Default::default(),
            None,
        )
        .await;
    assert!(matches!(
        disabled,
        Err(crate::ToolError::PermissionDenied(_))
    ));
}

#[test]
fn bubblewrap_session_masks_allow_deletions_but_reject_additions_and_replacements() {
    let p_old = PathBuf::from("/ws/.env");
    let p_new = PathBuf::from("/ws/.env.new");
    let session_masked = BTreeMap::from([(p_old.clone(), id(10))]);

    check_session_masks(&session_masked, &session_masked).unwrap();
    check_session_masks(&BTreeMap::new(), &session_masked).unwrap();
    for changed in [
        BTreeMap::from([(p_old.clone(), id(10)), (p_new, id(20))]),
        BTreeMap::from([(p_old, id(99))]),
    ] {
        assert!(matches!(
            check_session_masks(&changed, &session_masked),
            Err(Restriction::SensitiveFileMaskingUnavailable { .. })
        ));
    }
}

#[tokio::test]
async fn runtime_rechecks_after_scan_failure_on_both_backends() {
    let ws = crate::test_support::TempDir::new("rescan");
    let caps = Capabilities {
        net: true,
        ..Capabilities::read_exec()
    };
    for backend in [bwrap(true), landlock(7)] {
        let path = ws.0.join(".env");
        std::fs::create_dir(&path).unwrap();
        let denied = super::watch::SensitiveScanCache::new()
            .verify_and_scan(
                caps,
                &backend,
                &ws.0,
                Default::default(),
                Some(&BTreeMap::new()),
            )
            .await;
        assert!(
            matches!(denied, Err(crate::ToolError::PermissionDenied(ref msg)) if msg.contains("SensitiveFileMaskingUnavailable"))
        );
        std::fs::remove_dir(path).unwrap();
        let files = super::watch::SensitiveScanCache::new()
            .verify_and_scan(caps, &backend, &ws.0, Default::default(), None)
            .await
            .unwrap();
        assert!(files.is_empty());
    }
}
