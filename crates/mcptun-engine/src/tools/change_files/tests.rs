use std::fs;

use super::preflight::{Plan, prepare};
use super::*;
use crate::runtime::report::Outcome;
use crate::workspace::WorkspaceRoot;
use serde_json::Value;

#[tokio::test]
async fn job_steps_propagate_preflight_errors_and_enforce_group_permissions() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a"), "original").unwrap();
    let engine = Arc::new(
        WorkspaceEngine::open_with_sandbox_and_budget(
            dir.path(),
            Capabilities::read_edit_exec(),
            crate::SandboxBackend::Bubblewrap {
                bwrap_bin: Default::default(),
                net_isolated: true,
            },
            Default::default(),
        )
        .unwrap(),
    );
    let calls = json!([
        {"tool":"change_files","arguments":{"edits":[{"path":"a","replacements":[{"old_string":"missing","new_string":"new"}]}]}},
        {"tool":"change_files","arguments":{"deletes":[{"path":"a","version":"0123456789abcdef"}]}},
        {"tool":"edit_files","arguments":{"changes":[{"kind":"write","path":"legacy","content":"x"}]}},
        {"tool":"change_files","arguments":{"writes":[{"path":"keyed","content":"x"}],"request_key":"nested"}},
        {"tool":"change_files","arguments":{"writes":[{"path":"new","content":"ok"}]}}
    ]);
    let result = engine
        .call("jobs", json!({"action":"parallel","calls":calls}))
        .await;
    let mcptun_protocol::ToolOutcome::Report {
        is_error: true,
        structured,
        ..
    } = &result
    else {
        panic!("{result:?}")
    };
    assert_eq!(structured["status"], "failed");
    for (i, code) in [
        "invalid_input",
        "permission_denied",
        "invalid_input",
        "invalid_input",
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(structured["steps"][i]["error_code"], *code, "{result:?}");
    }
    assert_eq!(structured["steps"][4]["status"], "ok");
    assert!(
        result
            .first_text()
            .unwrap()
            .contains("edits[0].replacements[0]")
    );
    assert!(!dir.path().join("legacy").exists() && !dir.path().join("keyed").exists());
    assert_eq!(fs::read(dir.path().join("a")).unwrap(), b"original");
    assert_eq!(fs::read(dir.path().join("new")).unwrap(), b"ok");
}

fn plan(root: &WorkspaceRoot, args: Value) -> Plan {
    prepare(root, &serde_json::from_value(args).unwrap())
        .unwrap()
        .unwrap_or_else(|errors| panic!("{}", errors.report().text))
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
            matches!(failed.error, ToolError::Conflict(_)),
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
    let mut errors = report::Diagnostics::default();
    for i in 0..34 {
        errors.invalid(format!("edits[{i}]"), "fix input");
    }
    errors.unchecked("writes[0]".into(), "split this batch");
    let report = errors.report();
    assert_eq!(report.facts["errors"].as_array().unwrap().len(), 32);
    assert_eq!(report.facts["omitted"], 3);
    assert_eq!(report.facts["unchecked"], json!(["writes[0]"]));
    let mut errors = report::Diagnostics::default();
    errors.invalid("writes[1]", "a".repeat(8192));
    errors.invalid("writes[2]", "missing");
    let report = errors.report();
    assert_eq!(report.facts["omitted"], 1);
    assert_eq!(report.facts["errors"][0]["input"], "writes[2]");
}
