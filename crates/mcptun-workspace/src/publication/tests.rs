use super::*;

#[test]
fn publication_rechecks_existing_targets_and_rolls_back_earlier_writes() {
    let dir = tempfile::tempdir().unwrap();
    let root = WorkspaceRoot::open(dir.path()).unwrap();
    let before = hex::encode(Sha256::digest(b"original"));
    let batch = ["first", "second"]
        .into_iter()
        .map(|path| {
            fs::write(dir.path().join(path), "original").unwrap();
            Publication {
                path,
                expected: Some((&before, false)),
                content: Some((b"new".to_vec(), false)),
            }
        })
        .collect();
    let result = publish(
        &root,
        Access {
            read: true,
            edit: true,
            delete: true,
        },
        batch,
        |path| {
            if path == "second" {
                assert_eq!(fs::read(dir.path().join("first")).unwrap(), b"new");
                fs::write(dir.path().join(path), "concurrent")?;
            }
            Ok(())
        },
    );
    assert!(matches!(result, Err(WorkspaceError::Conflict(_))));
    assert_eq!(fs::read(dir.path().join("first")).unwrap(), b"original");
    assert_eq!(fs::read(dir.path().join("second")).unwrap(), b"concurrent");
}

#[test]
fn rollback_does_not_rename_a_concurrently_modified_destination() {
    let dir = tempfile::tempdir().unwrap();
    let root = WorkspaceRoot::open(dir.path()).unwrap();
    let src = dir.path().join("file");
    let dst = dir.path().join("renamed");
    fs::write(&src, b"original").unwrap();
    let changes = [
        Prepared::Move {
            src: src.clone(),
            dst: dst.clone(),
            source: MoveSource::read(&root, &src).unwrap(),
        },
        Prepared::Write {
            path: dir.path().join("other"),
            before: None,
            after: vec![],
            executable: None,
            move_to: None,
        },
    ];
    let failure = commit(&root, &changes, |i| {
        if i == 1 {
            fs::write(&dst, b"concurrent")?;
            return Err(WorkspaceError::Conflict("stop".into()));
        }
        Ok(())
    })
    .unwrap_err();
    assert_eq!(failure.statuses, [Status::RollbackConflict, Status::Failed]);
    assert!(!src.exists());
    assert_eq!(fs::read(&dst).unwrap(), b"concurrent");
}
