use std::fs;

use super::preflight::{Plan, prepare};
use super::*;
use mcptun_runtime::report::Outcome;
use mcptun_workspace::WorkspaceRoot;
use serde_json::Value;

#[tokio::test]
async fn direct_writes_propagate_preflight_errors_and_enforce_group_permissions() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a"), "original").unwrap();
    let engine = Arc::new(
        Mount::open_with_sandbox(
            dir.path(),
            Capabilities::read_edit_exec(),
            crate::SandboxBackend::Bubblewrap {
                bwrap_bin: Default::default(),
            },
        )
        .unwrap(),
    );
    let calls = json!([
        {"tool":"change_files","arguments":{"edits":[{"path":"a","replacements":[{"old_string":"missing","new_string":"new"}]}]}},
        {"tool":"change_files","arguments":{"deletes":[{"path":"a","version":"0123456789abcdef"}]}},
    ]);
    for (call, code) in calls.as_array().unwrap().iter().zip([
        mcptun_protocol::ToolErrorCode::InvalidInput,
        mcptun_protocol::ToolErrorCode::PermissionDenied,
    ]) {
        let result = engine.call("change_files", call["arguments"].clone()).await;
        match result {
            mcptun_protocol::ToolOutcome::Rejected { status, .. } => assert_eq!(status, code),
            mcptun_protocol::ToolOutcome::Report {
                structured,
                is_error,
                ..
            } => {
                assert!(is_error);
                assert_eq!(structured["error_code"], json!(code));
            }
        }
    }
    assert_eq!(fs::read(dir.path().join("a")).unwrap(), b"original");
}

#[tokio::test]
async fn ambiguous_matches_are_bounded_permission_aware_and_reusable() {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir().unwrap();
    let original = "头\r\n甲\r\n乙\r\n甲\r\n乙\r\n末";
    let path = dir.path().join("src");
    fs::write(&path, original).unwrap();
    let version = hex::encode(&Sha256::digest(original.as_bytes())[..8]);
    let mut args = json!({
        "writes":[{"path":"new","content":"ok"}],
        "edits":[{"path":"src","version":version,"replacements":[
            {"old_string":"甲\n乙\n","new_string":"替换\n","line_range":[2,6]}
        ]}]
    });
    for read in [false, true] {
        let caps = Capabilities {
            read,
            ..Capabilities::read_write()
        };
        let engine = Arc::new(Mount::open(dir.path(), caps).unwrap());
        let result = engine.call("change_files", args.clone()).await;
        let text = result.first_text().unwrap();
        assert!(
            text.contains("edits[0].replacements[0]") && text.contains("found 2"),
            "{text}"
        );
        assert_eq!(text.contains("at lines 2–3, 4–5"), read, "{text}");
        assert!(!dir.path().join("new").exists());
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
    }
    let engine = Arc::new(Mount::open(dir.path(), Capabilities::read_write()).unwrap());
    args["edits"][0]["replacements"][0]["line_range"] = json!([4, 5]);
    engine.call("change_files", args).await;
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "头\r\n甲\r\n乙\r\n替换\r\n末"
    );
    assert!(dir.path().join("new").exists());
    fs::write(path, "x\n".repeat(9) + "x").unwrap();
    let result = engine
        .call(
            "change_files",
            json!({"edits":[{"path":"src","replacements":[{"old_string":"x","new_string":"y"}]}]}),
        )
        .await;
    assert!(
        result
            .first_text()
            .unwrap()
            .contains("found 10 at lines 1, 2, 3, 4, 5, 6, 7, 8, 2 more")
    );
}

fn plan(root: &WorkspaceRoot, args: Value) -> Plan {
    prepare(
        root,
        &serde_json::from_value::<Args>(args).unwrap().changes(),
        Some(""),
    )
    .unwrap()
    .unwrap_or_else(|errors| panic!("{}", report::diagnostics(errors).text))
}

#[test]
fn rollback_conflict_keeps_every_status_and_only_calls_out_affected_paths() {
    let temp = tempfile::tempdir().unwrap();
    let root = WorkspaceRoot::open(temp.path()).unwrap();
    let paths = ["a.rs", "b.rs", "c.rs", "d.rs", "e.rs"];
    let batch = plan(
        &root,
        json!({"writes":paths.map(|path| json!({"path":path,"content":"ours"}))}),
    );
    let failed = publication::commit(&root, &batch.changes, |i| {
        if i == 3 {
            assert_eq!(fs::read(temp.path().join("c.rs"))?, b"ours");
            fs::write(temp.path().join("b.rs"), "concurrent")?;
            fs::write(temp.path().join("d.rs"), "other")?;
        }
        Ok(())
    })
    .unwrap_err();
    let report = report::failure(&batch, failed);
    assert!(matches!(report.outcome, Outcome::Error { .. }));
    assert_eq!(report.facts["result"], "rollback_incomplete");
    let files = report.facts["files"].as_array().unwrap();
    assert_eq!(files.len(), 5);
    for (i, status) in [
        "reverted",
        "rollback_conflict",
        "reverted",
        "failed",
        "untouched",
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(files[i]["status"], *status);
        assert_eq!(files[i]["path"], paths[i]);
        assert_eq!(files[i]["input"], format!("writes[{i}]"));
    }
    assert!(
        report.text.contains("2 reverted")
            && report.text.contains("b.rs")
            && report.text.contains("d.rs")
    );
    for path in ["a.rs", "c.rs", "e.rs"] {
        assert!(!report.text.contains(path) && !temp.path().join(path).exists());
    }
    assert_eq!(fs::read(temp.path().join("b.rs")).unwrap(), b"concurrent");
    assert_eq!(fs::read(temp.path().join("d.rs")).unwrap(), b"other");
}

#[test]
fn publication_checks_full_snapshots_for_unversioned_edits_moves_and_noops() {
    for op in [
        "edit",
        "unchanged",
        "move",
        "edited_move",
        "target_race",
        "move_race",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = WorkspaceRoot::open(temp.path()).unwrap();
        let src = temp.path().join("src");
        let dst = temp.path().join("dst");
        fs::write(&src, "A B").unwrap();
        let mut args = json!({"writes":[{"path":"nested/first","content":"ours"}]});
        if !matches!(op, "move" | "move_race") {
            let new = if op == "unchanged" { "A" } else { "X" };
            args["edits"] =
                json!([{"path":"src","replacements":[{"old_string":"A","new_string":new}]}]);
        }
        if !matches!(op, "edit" | "unchanged") {
            args["moves"] = json!([{"from":"src","to":"dst"}]);
        }
        let batch = plan(&root, args);
        let target_race = matches!(op, "target_race" | "move_race");
        fs::write(if target_race { &dst } else { &src }, "A C").unwrap();
        let failed = publication::commit(&root, &batch.changes, |_| Ok(())).unwrap_err();
        assert!(
            matches!(failed.error, mcptun_workspace::WorkspaceError::Conflict(_)),
            "{op}: {failed:?}"
        );
        let report = report::failure(&batch, failed);
        assert_eq!(report.facts["result"], "rolled_back");
        assert_eq!(report.facts["files"][0]["status"], "reverted");
        assert!(!temp.path().join("nested").exists());
        if target_race {
            assert_eq!(fs::read(dst).unwrap(), b"A C");
            assert_eq!(fs::read(src).unwrap(), b"A B");
        } else {
            assert!(!dst.exists());
            assert_eq!(fs::read(src).unwrap(), b"A C");
        }
    }
}

#[test]
fn rollback_restores_edited_move_and_marks_unconfirmed_cleanup_unknown() {
    let temp = tempfile::tempdir().unwrap();
    let root = WorkspaceRoot::open(temp.path()).unwrap();
    fs::write(temp.path().join("source"), "old").unwrap();
    fs::write(temp.path().join("other"), "old").unwrap();
    let batch = plan(
        &root,
        json!({
            "edits":[{"path":"source","replacements":[{"old_string":"old","new_string":"new"}]}],
            "moves":[{"from":"source","to":"dir/dest"},{"from":"other","to":"next"}]
        }),
    );
    let failed = publication::commit(&root, &batch.changes, |i| {
        if i == 1 {
            assert_eq!(fs::read(temp.path().join("dir/dest"))?, b"new");
            assert!(!temp.path().join("source").exists());
            fs::write(temp.path().join("dir/concurrent"), "do not delete")?;
            fs::write(temp.path().join("next"), "conflict")?;
        }
        Ok(())
    })
    .unwrap_err();
    assert_eq!(fs::read(temp.path().join("source")).unwrap(), b"old");
    assert!(!temp.path().join("dir/dest").exists());
    assert!(temp.path().join("dir/concurrent").exists());
    let report = report::failure(&batch, failed);
    assert_eq!(report.facts["files"][0]["status"], "unknown");
    assert!(report.text.contains("source -> dir/dest"));
}

#[test]
fn diagnostic_limits_keep_omissions_distinct_from_unchecked_inputs() {
    let mut errors = mcptun_workspace::changes::Diagnostics::default();
    for i in 0..34 {
        errors.invalid(format!("edits[{i}]"), "fix input");
    }
    errors.unchecked("writes[0]".into(), "split this batch");
    let report = report::diagnostics(errors);
    assert_eq!(report.facts["errors"].as_array().unwrap().len(), 32);
    assert_eq!(report.facts["omitted"], 3);
    assert_eq!(report.facts["unchecked"], json!(["writes[0]"]));
    let mut errors = mcptun_workspace::changes::Diagnostics::default();
    errors.invalid("writes[1]", "a".repeat(8192));
    errors.invalid("writes[2]", "missing");
    let report = report::diagnostics(errors);
    assert_eq!(report.facts["omitted"], 1);
    assert_eq!(report.facts["errors"][0]["input"], "writes[2]");
}
