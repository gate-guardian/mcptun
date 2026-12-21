use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use mcptun_engine::WorkspaceEngine;
use mcptun_protocol::{Capabilities, ContentBlock, ToolErrorCode, ToolOutcome};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::support::{TempDir, call_err};

fn version(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(&Sha256::digest(bytes)[..8])
}

fn open(ws: &TempDir, caps: Capabilities) -> Arc<WorkspaceEngine> {
    Arc::new(WorkspaceEngine::open(&ws.0, caps).unwrap())
}

#[tokio::test]
async fn mutation_without_read_never_delivers_source_text_or_diff_artifacts() {
    let ws = TempDir::new("no-read");
    fs::write(
        ws.0.join("file"),
        format!("A\n{}\n", "private".repeat(6000)),
    )
    .unwrap();
    let engine = open(
        &ws,
        Capabilities {
            read: false,
            ..Capabilities::read_write()
        },
    );
    let args = json!({"edits":[{"path":"file","replacements":[{"old_string":"A","new_string":"B"}]}],"request_key":"blind"});
    for dry in [true, false, false] {
        let mut request = args.clone();
        if dry {
            request["dry_run"] = true.into();
            request["request_key"] = "preview".into();
        }
        let out = engine.call("change_files", request).await;
        let fields = facts(&out, false);
        assert!(fields.get("artifacts").is_none());
        assert_eq!(fields["diff_unavailable"], "read required");
        assert!(!serde_json::to_string(&out).unwrap().contains("private"));
    }
    assert!(fs::read(ws.0.join("file")).unwrap().starts_with(b"B\n"));
}

fn facts(out: &ToolOutcome, failed: bool) -> &serde_json::Map<String, Value> {
    let ToolOutcome::Report {
        structured,
        is_error,
        ..
    } = out
    else {
        panic!("expected report: {out:?}")
    };
    assert_eq!(*is_error, failed, "{out:?}");
    structured
}

#[tokio::test]
async fn mixed_batch_uses_one_snapshot_and_one_final_path() {
    let ws = TempDir::new("mixed");
    fs::write(ws.0.join("names.txt"), "A B\n").unwrap();
    let engine = open(&ws, Capabilities::read_edit_delete());
    let read = engine
        .call("read_files", json!({"files":[{"path":"names.txt"}]}))
        .await;
    let v = &facts(&read, false)["files"][0]["version"];
    assert_eq!(v, "c36bc118e5e9457c");
    let mut args = json!({
        "writes":[{"path":"expected.txt","content":"B C\n"}],
        "moves":[{"from":"names.txt","to":"labels.txt"}],
        "edits":[{"path":"names.txt","version":v,"replacements":[
            {"old_string":"A","new_string":"B"},{"old_string":"B","new_string":"C"}
        ]}],
        "dry_run":true
    });
    let dry = engine.call("change_files", args.clone()).await;
    let preview = facts(&dry, false);
    assert_eq!(preview["changed"], 2);
    assert_eq!(preview["files"][1]["status"], "preview");
    assert_eq!(preview["files"][1]["input"], "edits[0]");
    assert_eq!(preview["files"][1]["move_input"], "moves[0]");
    assert_eq!(preview["files"][1]["version"], "4552d2c964d1d0f8");
    assert_eq!(preview["files"][1]["added"], 1);
    assert_eq!(preview["files"][1]["removed"], 1);
    let diff = dry.first_text().unwrap();
    assert!(
        diff.contains("--- a/names.txt\n+++ b/labels.txt") && diff.contains("-A B\n+B C\n"),
        "{diff}"
    );
    args["edits"][0]["replacements"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let again = engine.call("change_files", args.clone()).await;
    assert_eq!(dry, again);
    assert_eq!(fs::read_dir(&ws.0).unwrap().count(), 1);
    assert_eq!(fs::read(ws.0.join("names.txt")).unwrap(), b"A B\n");
    args["diff_mode"] = "summary".into();
    let summary = engine.call("change_files", args.clone()).await;
    assert!(!summary.first_text().unwrap().contains("rename from"));
    assert_eq!(facts(&summary, false)["files"][1]["added"], 1);
    args.as_object_mut().unwrap().remove("diff_mode");
    args["dry_run"] = false.into();
    let result = engine.call("change_files", args).await;
    assert!(!result.first_text().unwrap().contains("+B C"));
    assert_eq!(
        facts(&result, false)["files"][1]["version"],
        "4552d2c964d1d0f8"
    );
    assert_eq!(facts(&result, false)["result"], "committed");
    for path in ["expected.txt", "labels.txt"] {
        assert_eq!(fs::read(ws.0.join(path)).unwrap(), b"B C\n");
    }
    assert!(!ws.0.join("names.txt").exists());
    let full = engine
        .call(
            "change_files",
            json!({"diff_mode":"full","writes":[{"path":"added","content":"visible\n"}]}),
        )
        .await;
    assert!(full.first_text().unwrap().contains("+visible"));
    let defs = engine.tools();
    let tool = defs.iter().find(|d| d.name == "change_files").unwrap();
    eprintln!(
        "catalog={} tool={} read={} changed={}",
        serde_json::to_vec(&defs).unwrap().len(),
        serde_json::to_vec(tool).unwrap().len(),
        serde_json::to_vec(&read).unwrap().len(),
        serde_json::to_vec(&result).unwrap().len()
    );
}

#[tokio::test]
async fn preflight_collects_independent_errors_and_replays_failure() {
    let ws = TempDir::new("preflight");
    let engine = open(&ws, Capabilities::read_edit_delete());
    fs::write(ws.0.join("a"), "ab ab").unwrap();
    fs::write(ws.0.join("b"), "new").unwrap();
    let mut args = json!({
        "writes":[{"path":"nested/new","content":"must not appear"}],
        "edits":[
            {"path":"a","replacements":[
                {"old_string":"absent","new_string":""},
                {"old_string":"ab","new_string":"c"},
                {"old_string":"ab a","new_string":"x"},
                {"old_string":"b ab","new_string":"z"}
            ]},
            {"path":"missing","replacements":[{"old_string":"x","new_string":"Y"},{"old_string":"z","new_string":"X"}]}
        ],
        "deletes":[{"path":"b","version":version("old")}],
        "dry_run":true
    });
    let dry = engine.call("change_files", args.clone()).await;
    args["dry_run"] = false.into();
    args["request_key"] = "client-preflight".into();
    let result = engine.call("change_files", args.clone()).await;
    assert_eq!(dry, result);
    let data = facts(&result, true);
    assert_eq!(data["result"], "preflight_failed");
    assert_eq!(data["errors"].as_array().unwrap().len(), 5);
    let text = result.first_text().unwrap();
    for expected in [
        "0 files written",
        "edits[0].replacements[0]",
        "found 0",
        "found 2",
        "overlaps edits[0].replacements[2]",
        "edits[1].path",
        "deletes[0].version",
    ] {
        assert!(text.contains(expected), "{text}");
    }
    assert!(!text.contains("edits[1].replacements"));
    assert!(!ws.0.join("nested").exists());
    assert_eq!(fs::read(ws.0.join("a")).unwrap(), b"ab ab");
    assert_eq!(fs::read(ws.0.join("b")).unwrap(), b"new");
    fs::write(ws.0.join("b"), "old").unwrap();
    assert_eq!(engine.call("change_files", args).await, result);
    let recovered = engine
        .call(
            "jobs",
            json!({"action":"recover","request_key":"client-preflight"}),
        )
        .await;
    assert_eq!(facts(&recovered, false)["errors"], data["errors"]);
    assert_eq!(facts(&recovered, false)["status"], "failed");
}

#[tokio::test]
async fn versions_counts_and_ranges_use_raw_original_bytes() {
    let ws = TempDir::new("ranges");
    let engine = open(&ws, Capabilities::read_write());
    let path = ws.0.join("cfg");
    let original = "[api]\ntimeout = 30\n[db]\ntimeout = 30\n";
    fs::write(&path, original).unwrap();
    let read = engine
        .call(
            "read_files",
            json!({"files":[{"path":"cfg","ranges":[[4,4]]}]}),
        )
        .await;
    let v = &facts(&read, false)["files"][0]["version"];
    assert_eq!(v, "7926ab6391c3e415");
    let mut args = json!({"edits":[{"path":"cfg","replacements":[
        {"old_string":"[api]","new_string":"[api]\nmode = 1"},
        {"old_string":"timeout = 30","new_string":"timeout = 60","line_range":[4,4]}
    ]}]});
    let missing = call_err(
        &engine,
        "change_files",
        args.clone(),
        ToolErrorCode::InvalidInput,
    )
    .await;
    assert!(missing.contains("edits[0].version"));
    args["edits"][0]["version"] = v.clone();
    let success = engine.call("change_files", args.clone()).await;
    assert_eq!(facts(&success, false)["changed"], 1);
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "[api]\nmode = 1\ntimeout = 30\n[db]\ntimeout = 60\n"
    );
    fs::write(&path, original.replace('\n', "\r\n")).unwrap();
    let stale = call_err(&engine, "change_files", args, ToolErrorCode::Conflict).await;
    assert!(stale.contains("re-read"));

    fs::write(&path, "A B\nnew field").unwrap();
    let mut edit =
        json!({"edits":[{"path":"cfg","replacements":[{"old_string":"A","new_string":"X"}]}]});
    let mut locked = edit.clone();
    locked["edits"][0]["version"] = version("A B\n").into();
    call_err(&engine, "change_files", locked, ToolErrorCode::Conflict).await;
    facts(&engine.call("change_files", edit.clone()).await, false);
    assert_eq!(fs::read(&path).unwrap(), b"X B\nnew field");
    edit["edits"][0]["replacements"][0]["expected_count"] = 3.into();
    for count in [0, 2, 3, 4] {
        fs::write(&path, "A".repeat(count)).unwrap();
        let result = engine.call("change_files", edit.clone()).await;
        facts(&result, count != 3);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            if count == 3 {
                "XXX".into()
            } else {
                "A".repeat(count)
            }
        );
    }
    fs::write(&path, "A\nB\nC").unwrap();
    let mut scoped = json!({"edits":[{"path":"cfg","version":version("A\nB\nC"),"replacements":[
        {"old_string":"A\nB","new_string":"X","line_range":[1,1]}]}]});
    call_err(
        &engine,
        "change_files",
        scoped.clone(),
        ToolErrorCode::InvalidInput,
    )
    .await;
    scoped["edits"][0]["replacements"][0]["line_range"] = json!([1, 2]);
    facts(&engine.call("change_files", scoped).await, false);
    assert_eq!(fs::read(&path).unwrap(), b"X\nC");
}

#[tokio::test]
async fn line_endings_unchanged_files_and_insert_retries() {
    let ws = TempDir::new("endings");
    let engine = open(&ws, Capabilities::read_write());
    let path = ws.0.join("f");
    for (original, old, new, expected) in [
        ("A\r\nB\r\nC", "A\nB", "X\nY", "X\r\nY\r\nC"),
        ("A\nB\n", "A\r\nB", "X\r\nY", "X\nY\n"),
        ("A\r\nB\nC", "A\nB", "X\nY", "A\r\nB\nC"),
        ("A\r\nB\nC", "A\r\nB", "X\nY", "X\nY\nC"),
    ] {
        fs::write(&path, original).unwrap();
        let result = engine
            .call(
                "change_files",
                json!({"edits":[{"path":"f","replacements":[
            {"old_string":old,"new_string":new}]}]}),
            )
            .await;
        facts(&result, original == expected);
        assert_eq!(fs::read_to_string(&path).unwrap(), expected);
    }
    fs::write(&path, "A\r\n").unwrap();
    let before = fs::metadata(&path).unwrap();
    let args = json!({"writes":[{"path":"f","content":"A\n","version":version("A\r\n")}]});
    let noop = engine.call("change_files", args).await;
    assert_eq!(facts(&noop, false)["files"][0]["status"], "unchanged");
    assert!(noop.first_text().unwrap().contains("0 changed"));
    assert_eq!(
        fs::metadata(&path).unwrap().modified().unwrap(),
        before.modified().unwrap()
    );
    let result = engine.call("change_files",json!({
        "writes":[{"path":"empty","content":""},{"path":"config","content":"[server]\r\nport = 8080\r\n"}],
        "edits":[{"path":"f","replacements":[{"old_string":"A","new_string":"A"}]}],
        "moves":[{"from":"f","to":"nested/moved"}]
    })).await;
    assert_eq!(facts(&result, false)["changed"], 3);
    assert_eq!(
        facts(&result, false)["files"][2]["edit_status"],
        "unchanged"
    );
    assert_eq!(
        fs::metadata(ws.0.join("nested/moved")).unwrap().ino(),
        before.ino()
    );
    assert!(ws.0.join("empty").exists() && !path.exists());
    let mut insert = json!({"edits":[{"path":"config","replacements":[
        {"old_string":"[server]","new_string":"[server]\ntimeout = 30"}]}],"request_key":"insert-1"});
    let first = engine.call("change_files", insert.clone()).await;
    facts(&first, false);
    insert["edits"][0]["replacements"][0]["expected_count"] = 1.into();
    assert_eq!(first, engine.call("change_files", insert).await);
    assert_eq!(
        fs::read(ws.0.join("config")).unwrap(),
        b"[server]\ntimeout = 30\nport = 8080\n"
    );
}

#[tokio::test]
async fn self_overlapping_matches_are_ambiguous_even_with_an_explicit_count() {
    let ws = TempDir::new("overlap");
    let engine = open(&ws, Capabilities::read_write());
    for (text, needle, count) in [
        ("banana", "ana", 1),
        ("aaaa", "aa", 2),
        ("\u{754c}a\u{754c}a\u{754c}", "\u{754c}a\u{754c}", 1),
    ] {
        fs::write(ws.0.join("a"), text).unwrap();
        let err = call_err(
            &engine,
            "change_files",
            json!({"edits":[{"path":"a","replacements":[
            {"old_string":needle,"new_string":"b","expected_count":count}]}]}),
            ToolErrorCode::InvalidInput,
        )
        .await;
        assert!(err.contains("overlapping"), "{err}");
        assert_eq!(fs::read_to_string(ws.0.join("a")).unwrap(), text);
    }
}

#[tokio::test]
async fn invalid_inputs_are_located_and_old_syntax_is_rejected() {
    let ws = TempDir::new("bad-input");
    fs::write(ws.0.join("a"), "x").unwrap();
    let engine = open(&ws, Capabilities::read_write());
    let mut args = json!({"edits":[{"path":"a","version":version("x"),
        "replacements":[{"old_string":"x","new_string":"y"}]}]});
    for (field, values) in [
        ("expected_count", json!([0, -1, 1.5, "all", null])),
        (
            "line_range",
            json!([[0, 1], [1, 0], [2, 1], [1], [1, 1, 1]]),
        ),
    ] {
        for value in values.as_array().unwrap() {
            args["edits"][0]["replacements"][0][field] = value.clone();
            let msg = call_err(
                &engine,
                "change_files",
                args.clone(),
                ToolErrorCode::InvalidInput,
            )
            .await;
            assert!(
                msg.contains(&format!("edits[0].replacements[0].{field}")),
                "{value} {msg}"
            );
        }
        args["edits"][0]["replacements"][0]
            .as_object_mut()
            .unwrap()
            .remove(field);
    }
    for bad in ["empty", "a", "0123456789abcdef0", "abcdef123456789g"] {
        args["edits"][0]["version"] = bad.into();
        let msg = call_err(
            &engine,
            "change_files",
            args.clone(),
            ToolErrorCode::InvalidInput,
        )
        .await;
        assert!(msg.contains("edits[0].version"), "{msg}");
    }
    let old = json!({"changes":[{"kind":"write","path":"legacy","content":"x"}]});
    for tool in ["change_files", "edit_files"] {
        call_err(&engine, tool, old.clone(), ToolErrorCode::InvalidInput).await;
    }
    for invalid in [
        json!({}),
        json!({"writes":vec![json!({"path":"a","content":""});51]}),
        json!({"edits":[{"path":"a","move_to":"b","replacements":[]}]}),
        json!({"moves":[{"from":"a","to":"b","to_version":"x"}]}),
        json!({"edits":[{"path":"a","replacements":[{"old_string":"x","new_string":"z","replace_all":true}]}]}),
    ] {
        call_err(
            &engine,
            "change_files",
            invalid,
            ToolErrorCode::InvalidInput,
        )
        .await;
    }
    assert_eq!(fs::read(ws.0.join("a")).unwrap(), b"x");
    assert_eq!(fs::read_dir(&ws.0).unwrap().count(), 1);
}

#[tokio::test]
async fn capabilities_paths_and_destination_conflicts_reject_the_entire_batch() {
    let ws = TempDir::new("paths");
    let outside = TempDir::new("outside");
    fs::write(outside.0.join("ext"), "ext").unwrap();
    symlink(outside.0.join("ext"), ws.0.join("ext")).unwrap();
    fs::create_dir(ws.0.join(".git")).unwrap();
    fs::create_dir(ws.0.join("src")).unwrap();
    symlink("src", ws.0.join("alias")).unwrap();
    fs::write(ws.0.join("src/a"), "A").unwrap();
    fs::write(ws.0.join("b"), "B").unwrap();
    let edit = open(&ws, Capabilities::read_write());
    let delete = open(
        &ws,
        Capabilities {
            delete: true,
            ..Capabilities::read_only()
        },
    );
    let all = open(&ws, Capabilities::read_edit_delete());
    let mixed = json!({"writes":[{"path":"new","content":"x"}],"deletes":[{"path":"b","version":version("B")}],"request_key":"mixed"});
    for engine in [&edit, &delete, &open(&ws, Capabilities::read_only())] {
        call_err(
            engine,
            "change_files",
            mixed.clone(),
            ToolErrorCode::PermissionDenied,
        )
        .await;
    }
    for path in [".git/config", "../bad", "ext"] {
        call_err(
            &all,
            "change_files",
            json!({"writes":[{"path":"new","content":"x"},{"path":path,"content":"bad"}]}),
            ToolErrorCode::PermissionDenied,
        )
        .await;
    }
    for args in [
        json!({"writes":[{"path":"new","content":"x"}],"moves":[{"from":"src/a","to":"b"}]}),
        json!({"moves":[{"from":"src/a","to":"new","version":version("old")}]}),
        json!({"writes":[{"path":"b","content":"B"}]}),
        json!({"writes":[{"path":"new","content":"x","version":version("x")}]}),
    ] {
        call_err(&all, "change_files", args, ToolErrorCode::Conflict).await;
    }
    for args in [
        json!({"writes":[{"path":"new","content":"x"},{"path":"./new","content":"y"}]}),
        json!({"edits":[{"path":"alias/a","replacements":[{"old_string":"A","new_string":"x"}]}],"deletes":[{"path":"src/a","version":version("A")}]}),
        json!({"edits":[{"path":"src/a","replacements":[{"old_string":"A","new_string":"x"}]}],"moves":[{"from":"src/a","to":"new","version":version("A")}]}),
        json!({"moves":[{"from":"src","to":"new","version":version("A")}]}),
        json!({"moves":[{"from":"src/a","to":"new"},{"from":"new","to":"other"}]}),
        json!({"moves":[{"from":"src/a","to":"new"},{"from":"b","to":"new"}]}),
        json!({"moves":[{"from":"src","to":"src/nested"}]}),
        json!({"moves":[{"from":"src","to":"new"}],"writes":[{"path":"src/other","content":"x"}]}),
    ] {
        call_err(&all, "change_files", args, ToolErrorCode::InvalidInput).await;
    }
    assert!(!ws.0.join("new").exists());
    assert_eq!(fs::read(outside.0.join("ext")).unwrap(), b"ext");
    assert_eq!(fs::read(ws.0.join("src/a")).unwrap(), b"A");
    assert_eq!(fs::read(ws.0.join("b")).unwrap(), b"B");
    let gone = delete
        .call(
            "change_files",
            json!({"deletes":[{"path":"b","version":version("B")}]}),
        )
        .await;
    assert_eq!(facts(&gone, false)["files"][0]["removed"], 1);
    assert!(!ws.0.join("b").exists());
    let moved = edit
        .call("change_files", json!({"moves":[{"from":"src","to":"lib"}]}))
        .await;
    facts(&moved, false);
    assert_eq!(fs::read(ws.0.join("lib/a")).unwrap(), b"A");
}

#[tokio::test]
async fn large_diff_is_retrievable_and_oversized_preflight_never_writes() {
    let ws = TempDir::new("diff");
    let engine = open(&ws, Capabilities::read_write());
    let text = format!("{}\nend\n", "\u{754c}".repeat(20_000));
    let result = engine
        .call(
            "change_files",
            json!({"writes":[{"path":"file","content":text}],"dry_run":true}),
        )
        .await;
    let summary = facts(&result, false);
    assert_eq!(summary["diff_truncated"], true);
    assert_eq!(summary["files"][0]["diff_truncated"], true);
    assert!(!result.first_text().unwrap().contains("+end\n"));
    let meta = &summary["artifacts"][0];
    let page = engine
        .call(
            "jobs",
            json!({"action":"read_artifact","artifact_id":meta["artifact_id"]}),
        )
        .await;
    let ToolOutcome::Report { content, .. } = page else {
        panic!("{page:?}")
    };
    let ContentBlock::Text { text } = &content[1] else {
        panic!("missing diff")
    };
    let bytes = STANDARD.decode(text).unwrap();
    assert_eq!(hex::encode(Sha256::digest(&bytes)), meta["sha256"]);
    assert!(bytes.ends_with(b"+end\n"));
    assert!(!ws.0.join("file").exists());
    fs::write(ws.0.join("big"), "a".repeat(65_537)).unwrap();
    let failed = engine.call("change_files",json!({
        "writes":[{"path":"new","content":"x"}],
        "edits":[{"path":"big","replacements":[{"old_string":"a","new_string":"b","expected_count":65537}]}]
    })).await;
    assert_eq!(
        facts(&failed, true)["unchecked"],
        json!(["edits[0].replacements[0]"])
    );
    assert!(!ws.0.join("new").exists());
}
