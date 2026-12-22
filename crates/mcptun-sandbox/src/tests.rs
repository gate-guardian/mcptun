use super::*;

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
async fn runtime_rechecks_after_scan_failure() {
    let ws = tempfile::tempdir().unwrap();
    let cache = SensitiveScanCache::new(ws.path(), Default::default(), crate::scan::test_mask);
    let backend = SandboxBackend::Bubblewrap {
        bwrap_bin: "/usr/bin/bwrap".into(),
    };
    let path = ws.path().join(".env");
    std::fs::create_dir(&path).unwrap();
    let denied = cache
        .verify_and_scan(FilesystemPolicy::default(), &backend, None)
        .await;
    assert!(
        matches!(denied, Err(SandboxError::Denied(msg)) if msg.contains("SensitiveFileMaskingUnavailable"))
    );
    std::fs::remove_dir(path).unwrap();
    let verified = cache
        .verify_and_scan(FilesystemPolicy::default(), &backend, None)
        .await
        .unwrap();
    assert!(verified.masked.is_empty());
}

#[tokio::test]
#[cfg(unix)]
async fn verified_launch_rejects_replaced_masks() {
    let ws = tempfile::tempdir().unwrap();
    let cache = SensitiveScanCache::new(ws.path(), Default::default(), crate::scan::test_mask);
    let backend = SandboxBackend::Bubblewrap {
        bwrap_bin: "/usr/bin/bwrap".into(),
    };
    let path = ws.path().join(".env");
    std::fs::write(&path, "old").unwrap();
    let verified = cache
        .verify_and_scan(FilesystemPolicy::default(), &backend, None)
        .await
        .unwrap();
    std::fs::rename(&path, ws.path().join(".env.old")).unwrap();
    std::fs::write(&path, "new").unwrap();
    let result = SandboxPlan {
        filesystem: verified,
        network: NetworkPolicy::Deny,
        environment: LaunchEnvironment {
            home: "/private".into(),
            variables: vec![],
        },
    }
    .prepare(ws.path(), "sh", &[]);
    assert!(matches!(result, Err(SandboxError::Denied(_))));
}
