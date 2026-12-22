use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mcptun_engine::Mount;
use mcptun_protocol::{Capabilities, ToolErrorCode, ToolOutcome};
use serde_json::json;

use super::support::{TempDir, call_err, call_ok, extract_header_id, extract_labeled_token};

#[tokio::test]
async fn observers_preserve_order_defaults_and_per_job_cursors() {
    let ws = TempDir::new("job-observers");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };
    let jobs = |args| engine.call("jobs", args);
    let run = |command: &str| {
        engine.call(
            "run_command",
            json!({
                "program":"sh","args":["-c",command],"wait_ms":0
            }),
        )
    };
    let (first, second) = tokio::join!(run("echo first; exit 7"), run("echo second"));
    let ids =
        [first, second].map(|started| extract_header_id(started.first_text().unwrap(), "# job "));
    assert_ne!(ids[0], ids[1]);
    let targets = json!([{"job_id":ids[0]}]);
    let default = jobs(json!({"action":"observe","wait_ms":30000,"targets":targets})).await;
    let explicit = jobs(json!({
        "action":"observe","targets":[{"job_id":ids[0],"cursor":0}],
        "wake_on":"done","mode":"any","wait_ms":30000,"max_bytes":16384
    }))
    .await;
    assert_eq!(default, explicit);
    let ToolOutcome::Report {
        is_error: false,
        structured,
        ..
    } = default
    else {
        panic!("{default:?}")
    };
    assert_eq!(structured["wake"], "done");
    let failed = &structured["jobs"][0];
    assert_eq!(failed["status"], "failed");
    assert_eq!(failed["exit_code"], 7);
    assert_eq!(failed["job_id"], ids[0]);
    let targets = json!([{"job_id":ids[1]}, {"job_id":ids[0],"cursor":failed["next_cursor"]}]);
    let waited =
        jobs(json!({"action":"observe","wait_ms":30000,"targets":targets,"mode":"all"})).await;
    let got = jobs(json!({"action":"observe","targets":targets})).await;
    let text = got.first_text().unwrap();
    assert!(
        text.contains("stdout: second") && !text.contains("stdout: first"),
        "{text}"
    );
    let ToolOutcome::Report {
        is_error: false,
        structured: batch,
        ..
    } = got
    else {
        panic!("{got:?}")
    };
    assert!(!batch.contains_key("wake"));
    assert_eq!(batch["jobs"][0]["job_id"], ids[1]);
    assert_eq!(batch["jobs"][0]["status"], "ok");
    assert_eq!(batch["jobs"][1], *failed);
    let ToolOutcome::Report {
        is_error: false,
        structured,
        ..
    } = waited
    else {
        panic!("{waited:?}")
    };
    assert_eq!(structured["jobs"], batch["jobs"]);
}

#[tokio::test]
async fn observers_reject_invalid_targets_and_removed_selectors() {
    let ws = TempDir::new("job-selectors");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };
    let started = call_ok(
        &engine,
        "run_command",
        json!({"program":"true","wait_ms":0}),
    )
    .await;
    let id = extract_header_id(&started, "# job ");
    let target = json!({"job_id":id});
    let reject = |args| call_err(&engine, "jobs", args, ToolErrorCode::InvalidInput);
    {
        let action = "observe";
        for targets in [
            json!([]),
            json!([target, target]),
            json!(vec![target.clone(); 33]),
            json!([{"job_id":id,"cursor":u64::MAX}]),
            json!([{"job_id":id,"after":0}]),
            json!([{"job_id":id},{"job_id":"unknown"}]),
        ] {
            reject(json!({"action":action,"targets":targets})).await;
        }
        reject(json!({"action":action,"job_id":id})).await;
        reject(json!({"action":action,"job_ids":[id]})).await;
        for extra in [
            json!({"job_id":id}),
            json!({"job_ids":[id]}),
            json!({"cursor":0}),
            json!({"timeout_ms":100}),
            json!({"max_bytes":0}),
            json!({"max_bytes":65537}),
        ] {
            let mut args = json!({"action":action,"targets":[target]});
            args.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            reject(args).await;
        }
    }
    reject(json!({"action":"observe","targets":[target],"wait_ms":300001})).await;
    for action in ["get", "wait"] {
        reject(json!({"action":action,"targets":[target]})).await;
    }
}

#[tokio::test]
async fn recovery_watermark_does_not_acknowledge_events() {
    let ws = TempDir::new("recover-watermark");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };
    let started = call_ok(&engine, "run_command", json!({
         "program":"sh",
        "args":["-c","printf FIRST; while [ ! -f release ]; do sleep 0.02; done; printf SECOND"],
        "request_key":"stream","wait_ms":0,"timeout_ms":5000
    })).await;
    let id = extract_header_id(&started, "# job ");
    let recover = || {
        call_ok(
            &engine,
            "jobs",
            json!({"action":"recover","request_key":"stream"}),
        )
    };
    let first = call_ok(
        &engine,
        "jobs",
        json!({
            "action":"observe","targets":[{"job_id":id,"cursor":0}],"wake_on":"output","wait_ms":3000
        }),
    )
    .await;
    assert!(first.contains("stdout: FIRST"), "{first}");
    let observed = extract_labeled_token(&first, "next_cursor=");
    let running = recover().await;
    assert!(
        running.contains("status=running") && !running.contains("next_cursor="),
        "{running}"
    );
    assert_eq!(extract_labeled_token(&running, "latest_cursor="), observed);
    fs::write(ws.0.join("release"), "").unwrap();
    let all = call_ok(
        &engine,
        "jobs",
        json!({"action":"observe","wait_ms":30000,"targets":[{"job_id":id,"cursor":0}]}),
    )
    .await;
    assert!(
        all.contains("stdout: FIRST") && all.contains("stdout: SECOND"),
        "{all}"
    );
    let done = recover().await;
    assert!(
        done.contains("status=ok") && !done.contains("next_cursor="),
        "{done}"
    );
    assert_eq!(
        extract_labeled_token(&done, "latest_cursor="),
        extract_labeled_token(&all, "next_cursor=")
    );
}

#[tokio::test]
async fn keyed_retries_survive_changes_to_cwd_and_manifest() {
    let ws = TempDir::new("retry-after-changes");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };
    fs::create_dir(ws.0.join("sub")).unwrap();
    fs::write(ws.0.join("Makefile"), "test:\n\t@echo make-original\n").unwrap();
    let command = json!({"program":"pwd","cwd":"sub","request_key":"subdir"});
    let shell = json!({"action":"start","cwd":"sub","request_key":"shell"});
    let check = json!({"program":"make","args":["test"],"request_key":"manifest"});
    let original = call_ok(&engine, "run_command", command.clone()).await;
    let session = call_ok(&engine, "shell", shell.clone()).await;
    let checked = call_ok(&engine, "run_command", check.clone()).await;
    assert!(checked.contains("make-original"), "{checked}");
    fs::remove_dir(ws.0.join("sub")).unwrap();
    fs::remove_file(ws.0.join("Makefile")).unwrap();
    let retry = call_ok(&engine, "run_command", command).await;
    assert_eq!(original.trim_end(), retry.trim_end());
    assert_eq!(call_ok(&engine, "shell", shell).await, session);
    let retry = call_ok(&engine, "run_command", check).await;
    assert_eq!(checked.trim_end(), retry.trim_end());
    call_err(
        &engine,
        "run_command",
        json!({
            "program":"pwd","cwd":"missing","request_key":"subdir"
        }),
        ToolErrorCode::Conflict,
    )
    .await;
    call_err(
        &engine,
        "run_command",
        json!({
            "program":"make","args":["other"],"request_key":"manifest"
        }),
        ToolErrorCode::Conflict,
    )
    .await;
    call_ok(
        &engine,
        "shell",
        json!({
            "action":"close","session_id":extract_header_id(&session, "# session ")
        }),
    )
    .await;
}

#[tokio::test]
async fn incremental_wait_cursors_and_request_key_recovery_contracts() {
    let ws = TempDir::new("jobs-1c-contract");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };

    let s1 = call_ok(
        &engine,
        "run_command",
        json!({
            "program":"echo","args":["first-line"],"wait_ms":0,
            "request_key": "start-k1"
        }),
    )
    .await;
    let s2 = call_ok(
        &engine,
        "run_command",
        json!({
            "program":"echo","args":["first-line"],"wait_ms":0,
            "request_key": "start-k1"
        }),
    )
    .await;
    let jid = extract_header_id(&s1, "# job ");
    assert_eq!(extract_header_id(&s2, "# job "), jid);
    call_err(
        &engine,
        "run_command",
        json!({
            "program":"echo","args":["other"],"wait_ms":0,
            "request_key": "start-k1"
        }),
        ToolErrorCode::Conflict,
    )
    .await;

    let waited = call_ok(
        &engine,
        "jobs",
        json!({
            "action":"observe","wait_ms":30000,
            "targets": [{"job_id":jid,"cursor":0}],
            "mode": "all",
            "wake_on": "done"
        }),
    )
    .await;
    assert!(
        waited.starts_with("# wait wake=done mode=all\n"),
        "{waited}"
    );
    assert!(waited.contains("first-line"), "{waited}");

    let paged = call_ok(
        &engine,
        "jobs",
        json!({
            "action":"observe",
            "targets": [{"job_id":jid,"cursor":0}],
            "max_bytes": 1024
        }),
    )
    .await;
    assert!(paged.starts_with("# job_events\n"), "{paged}");
    assert!(paged.contains("next_cursor="), "{paged}");

    let unknown = call_ok(
        &engine,
        "jobs",
        json!({"action":"recover","request_key":"never-sent"}),
    )
    .await;
    assert!(unknown.starts_with("# recover key=never-sent status=unknown\n"));
    assert!(unknown.contains("Inspect the workspace before retrying"));

    let list_after = call_ok(&engine, "jobs", json!({"action":"list"})).await;
    assert!(!list_after.contains("never-sent"), "{list_after}");

    // Edit-only mount exposes change_files idempotency and jobs.recover while rejecting job control.
    let edit_ws = TempDir::new("jobs-1c-edit");
    let edit_engine = Arc::new(Mount::open(&edit_ws.0, Capabilities::read_write()).unwrap());
    let wr = call_ok(
        &edit_engine,
        "change_files",
        json!({
            "writes": [{"path":"a.txt","content":"v1\n"}],
            "request_key": "rw-k1"
        }),
    )
    .await;
    assert!(wr.contains("## created a.txt"), "{wr}");
    let rec = call_ok(
        &edit_engine,
        "jobs",
        json!({"action":"recover","request_key":"rw-k1"}),
    )
    .await;
    assert!(
        rec.contains("# recover key=rw-k1 status=ok tool=change_files"),
        "{rec}"
    );
    let denied = edit_engine.call("jobs", json!({"action":"list"})).await;
    assert!(matches!(
        denied,
        ToolOutcome::Rejected {
            status: ToolErrorCode::PermissionDenied,
            ..
        }
    ));
}

#[tokio::test]
async fn cancellation_reaches_terminal_state_for_commands_and_shells() {
    let ws = TempDir::new("cancel-tree");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };
    let shell = call_ok(&engine, "shell", json!({"action":"start"})).await;
    let session = extract_header_id(&shell, "# session ");
    let idle = call_ok(&engine, "shell", json!({"action":"list"})).await;
    assert!(idle.contains(&session) && idle.contains("idle"));
    let commands = [
        json!({"program":"sleep","args":["60"]}),
        json!({"program":"sh","args":["-c","sleep 60"]}),
        json!({"program":"sh","args":["-c","sleep 60 & wait"]}),
        json!({"program":"sh","args":["-c","while true; do echo progress; sleep 0.01; done"]}),
        json!({"action":"exec","session_id":session,"command":"sleep 60"}),
    ];
    for (i, mut command) in commands.into_iter().enumerate() {
        command["wait_ms"] = json!(0);
        let tool = if command.get("session_id").is_some() {
            "shell"
        } else {
            "run_command"
        };
        let started = call_ok(&engine, tool, command).await;
        let id = extract_header_id(&started, "# job ");
        let targets = json!([{"job_id":id}]);
        tokio::time::sleep(Duration::from_millis(80)).await;
        let active = call_ok(
            &engine,
            "jobs",
            json!({"action":"observe","targets":targets}),
        )
        .await;
        assert!(active.contains("(running)"), "{active}");
        let start = Instant::now();
        if tool == "shell" {
            let busy = call_ok(&engine, "shell", json!({"action":"list"})).await;
            assert!(busy.contains(&id) && busy.contains("busy"));
        }
        let cancelled = call_ok(
            &engine,
            "jobs",
            json!({"action":"cancel","job_id":id,"wait_ms":2000}),
        )
        .await;
        assert!(cancelled.contains("(cancelled)"), "{cancelled}");
        let ack = start.elapsed();
        let done = call_ok(
            &engine,
            "jobs",
            json!({"action":"observe","targets":targets,"wait_ms":2000}),
        )
        .await;
        eprintln!(
            "cancel case={i} ack_us={} done_us={}",
            ack.as_micros(),
            start.elapsed().as_micros()
        );
        assert!(done.contains("(cancelled)"), "{done}");
    }
}
