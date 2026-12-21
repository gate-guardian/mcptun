use std::fs;
use std::sync::Arc;

use mcptun_engine::WorkspaceEngine;
use mcptun_protocol::{Capabilities, ToolErrorCode, ToolOutcome};
use serde_json::json;

use super::support::{
    TempDir, call_err, call_ok, extract_header_id, extract_labeled_token, read_exec_engine,
};

#[tokio::test]
async fn session_command_failures_and_shell_exit_fail_the_step() {
    let ws = TempDir::new("job-shell");
    let Some(engine) = read_exec_engine(&ws) else {
        return;
    };
    let started = call_ok(&engine, "run_command", json!({"action":"start_session"})).await;
    let session = extract_header_id(&started, "# session ");
    for (command, expected) in [("false", "exit=1"), ("exit 7", "session_dead=true")] {
        let log = call_ok(
            &engine,
            "jobs",
            json!({"action":"parallel", "calls":[{
                "tool":"run_command",
                "arguments":{"action":"session_command","session_id":session,"command":command}
            }]}),
        )
        .await;
        assert!(
            log.contains("(failed)") && log.contains("step 0 tool: error"),
            "{log}"
        );
        assert!(log.contains(expected), "{log}");
    }
}

#[tokio::test]
async fn failed_commands_keep_diagnostics_and_stop_dependent_steps() {
    let ws = TempDir::new("job-outcome");
    fs::write(
        ws.0.join("Makefile"),
        "test:\n\t@echo check-diagnostic\n\t@exit 1\n",
    )
    .unwrap();
    let Some(engine) = read_exec_engine(&ws) else {
        return;
    };
    for (arguments, diagnostic) in [
        (
            json!({"action":"run","program":"sh","args":["-c","echo command-diagnostic; exit 7"]}),
            "command-diagnostic",
        ),
        (
            json!({"action":"run","program":"make","args":["test"]}),
            "check-diagnostic",
        ),
    ] {
        for keep_going in [false, true] {
            let started = call_ok(
                &engine,
                "jobs",
                json!({
                    "action":"start", "continue_on_error":keep_going, "steps":[
                        {"kind":"tool", "tool":"run_command", "arguments":arguments},
                        {"kind":"tool", "tool":"list_dirs"}
                    ]
                }),
            )
            .await;
            let id = extract_header_id(&started, "# job ");
            let log = call_ok(
                &engine,
                "jobs",
                json!({"action":"wait","targets":[{"job_id":id}]}),
            )
            .await;
            assert!(log.contains(&format!("job {id} (failed)")), "{log}");
            assert!(
                log.contains("step 0 tool: error") && log.contains(diagnostic),
                "{log}"
            );
            assert_eq!(log.contains("step 1 tool: ok"), keep_going, "{log}");
        }
    }
}

#[tokio::test]
async fn parallel_discovery_steps_preserve_directory_groups_and_glob_indices() {
    let ws = TempDir::new("job-discovery");
    fs::create_dir(ws.0.join("src")).unwrap();
    fs::create_dir(ws.0.join("docs")).unwrap();
    fs::write(ws.0.join("src/first.rs"), "old").unwrap();
    fs::write(ws.0.join("src/lib.rs"), "ok").unwrap();
    let Some(engine) = read_exec_engine(&ws) else {
        return;
    };
    let log = call_ok(
        &engine,
        "jobs",
        json!({
            "action":"parallel", "calls":[
                {"tool":"list_dirs", "arguments":{"paths":["docs","src"],"after":{"src":"first.rs"}}},
                {"tool":"find_files", "arguments":{"globs":["*.rs","lib.*"],"after":"src/first.rs"}}
            ]
        }),
    )
    .await;
    assert!(
        log.contains("step 0 tool: ok") && log.contains("step 1 tool: ok"),
        "{log}"
    );
    assert!(
        log.contains("# docs (0/0 entries)\n# src (1/2 entries)"),
        "{log}"
    );
    assert!(log.contains("src/lib.rs\t[0,1]"), "{log}");
    assert!(!log.contains("first.rs"), "{log}");
}

#[tokio::test]
async fn parallel_preserves_exit_codes_and_command_timeouts() {
    let ws = TempDir::new("job-parallel-exit");
    let Some(engine) = read_exec_engine(&ws) else {
        return;
    };
    let log = call_ok(&engine, "jobs", json!({
        "action":"parallel", "calls":[
            {"tool":"run_command","arguments":{"action":"run","program":"false"}},
            {"tool":"run_command","arguments":{"action":"run","program":"false","allowed_exit_codes":[1]}},
            {"tool":"run_command","arguments":{"action":"run","program":"sleep","args":["5"],"timeout_ms":100}}
        ]
    })).await;
    assert!(log.contains("(timeout)"), "{log}");
    assert!(
        log.lines()
            .any(|line| line.starts_with("step 0 tool: error") && line.ends_with("exit=1")),
        "{log}"
    );
    assert!(log.contains("step 1 tool: ok exit=1"), "{log}");
    assert!(log.contains("step 2 tool: timeout"), "{log}");
    assert!(!log.contains("job exceeded its deadline"), "{log}");
}

#[tokio::test]
async fn jobs_start_wait_cancel_and_tool_steps() {
    let ws = TempDir::new("jobs");
    fs::write(ws.0.join("f.txt"), "content-one\n").unwrap();
    let Some(engine) = read_exec_engine(&ws) else {
        return;
    };
    let started = call_ok(
        &engine,
        "jobs",
        json!({
            "action": "start",
            "steps": [
                { "kind": "exec", "program": "sh", "args": ["-c", "echo step-one"] },
                { "kind": "tool", "tool": "read_files", "arguments": { "files": [{"path": "f.txt"}] } }
            ]
        }),
    )
    .await;
    let job_id = extract_header_id(&started, "# job ");

    let waited = call_ok(
        &engine,
        "jobs",
        json!({"action":"wait","targets":[{"job_id":job_id}],"wait_ms":30000}),
    )
    .await;
    assert!(
        waited.contains(&format!("job {job_id} (ok)")),
        "waited={waited}"
    );
    assert!(waited.contains("step 0 exec: ok"), "waited={waited}");
    assert!(waited.contains("step 1 tool: ok"), "waited={waited}");
    assert!(waited.contains("step-one"), "waited={waited}");
    assert!(waited.contains("content-one"), "waited={waited}");

    let failed = call_ok(
        &engine,
        "jobs",
        json!({
            "action": "start",
            "steps": [
                { "kind": "exec", "program": "false" },
                { "kind": "exec", "program": "sh", "args": ["-c", "echo should-not-run > nope.txt"] }
            ]
        }),
    )
    .await;
    let fid = extract_header_id(&failed, "# job ");
    let fw = call_ok(
        &engine,
        "jobs",
        json!({"action":"wait","targets":[{"job_id":fid}],"wait_ms":30000}),
    )
    .await;
    assert!(fw.contains(&format!("job {fid} (failed)")), "fw={fw}");
    assert!(!ws.0.join("nope.txt").exists());

    let slow = call_ok(
        &engine,
        "jobs",
        json!({
            "action": "start",
            "steps": [{ "kind": "exec", "program": "sleep", "args": ["30"] }]
        }),
    )
    .await;
    let sid = extract_header_id(&slow, "# job ");
    let _ = call_ok(
        &engine,
        "jobs",
        json!({ "action": "cancel", "job_id": sid }),
    )
    .await;
    let cw = call_ok(
        &engine,
        "jobs",
        json!({"action":"wait","targets":[{"job_id":sid}],"wait_ms":30000}),
    )
    .await;
    assert!(
        cw.contains("(cancelled)") || cw.contains("(timeout)"),
        "cw={cw}"
    );

    let list = call_ok(&engine, "jobs", json!({ "action": "list" })).await;
    assert!(
        list.contains(&job_id) && list.contains(&fid) && list.contains(&sid),
        "list={list}"
    );

    call_err(
        &engine,
        "jobs",
        json!({
            "action": "start",
            "steps": [{ "kind": "tool", "tool": "jobs", "arguments": {"action":"list"} }]
        }),
        ToolErrorCode::InvalidInput,
    )
    .await;
}

#[tokio::test]
async fn jobs_parallel_fans_out_calls() {
    let ws = TempDir::new("jobs-par");
    fs::write(ws.0.join("a.txt"), "AAA\n").unwrap();
    fs::write(ws.0.join("b.txt"), "BBB\n").unwrap();
    let Some(engine) = read_exec_engine(&ws) else {
        return;
    };
    let res = call_ok(
        &engine,
        "jobs",
        json!({
            "action": "parallel",
            "timeout_ms": 30000,
            "calls": [
                { "tool": "read_files", "arguments": {"files": [{"path":"a.txt"}]} },
                { "tool": "read_files", "arguments": {"files": [{"path":"b.txt"}]} }
            ]
        }),
    )
    .await;
    let jid = extract_header_id(&res, "# job ");
    assert!(res.starts_with(&format!("# job {jid} (ok)")), "res={res}");
    assert!(
        res.contains("step 0 tool: ok") && res.contains("step 1 tool: ok"),
        "res={res}"
    );
    assert!(res.contains("AAA") && res.contains("BBB"), "res={res}");
    for action in ["get", "wait"] {
        let events = call_ok(
            &engine,
            "jobs",
            json!({"action":action,"targets":[{"job_id":jid}]}),
        )
        .await;
        assert!(events.contains(&format!("job {jid} (ok)")), "{events}");
        for expected in ["step 0 tool: ok", "step 1 tool: ok", "AAA", "BBB"] {
            assert!(events.contains(expected), "{events}");
        }
    }
}

#[tokio::test]
async fn observers_preserve_order_defaults_and_per_job_cursors() {
    let ws = TempDir::new("job-observers");
    let Some(engine) = read_exec_engine(&ws) else {
        return;
    };
    let jobs = |args| engine.call("jobs", args);
    let mut ids = Vec::new();
    for command in ["echo first; exit 7", "echo second"] {
        let started = jobs(json!({"action":"start","steps":[
            {"kind":"exec","program":"sh","args":["-c",command]}
        ]}))
        .await;
        ids.push(extract_header_id(started.first_text().unwrap(), "# job "));
    }
    let targets = json!([{"job_id":ids[0]}]);
    let default = jobs(json!({"action":"wait","targets":targets})).await;
    let explicit = jobs(json!({
        "action":"wait","targets":[{"job_id":ids[0],"cursor":0}],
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
    assert_eq!(failed["steps"][0]["exit_code"], 7);
    assert_eq!(failed["job_id"], ids[0]);
    let targets = json!([{"job_id":ids[1]}, {"job_id":ids[0],"cursor":failed["next_cursor"]}]);
    let waited = jobs(json!({"action":"wait","targets":targets,"mode":"all"})).await;
    let got = jobs(json!({"action":"get","targets":targets})).await;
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
    let Some(engine) = read_exec_engine(&ws) else {
        return;
    };
    let started = call_ok(
        &engine,
        "jobs",
        json!({
            "action":"start","steps":[{"kind":"tool","tool":"list_dirs"}]
        }),
    )
    .await;
    let id = extract_header_id(&started, "# job ");
    let target = json!({"job_id":id});
    let reject = |args| call_err(&engine, "jobs", args, ToolErrorCode::InvalidInput);
    for action in ["get", "wait"] {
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
    for (key, value) in [
        ("mode", json!("any")),
        ("wake_on", json!("done")),
        ("wait_ms", json!(100)),
    ] {
        reject(json!({"action":"get","targets":[target], (key):value})).await;
    }
    for wait_ms in [0, 99, 300001] {
        reject(json!({"action":"wait","targets":[target],"wait_ms":wait_ms})).await;
    }
}

#[tokio::test]
async fn recovery_watermark_does_not_acknowledge_events() {
    let ws = TempDir::new("recover-watermark");
    let Some(engine) = read_exec_engine(&ws) else {
        return;
    };
    let started = call_ok(&engine, "run_command", json!({
        "action":"run", "program":"sh",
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
            "action":"wait","targets":[{"job_id":id,"cursor":0}],"wake_on":"output","wait_ms":3000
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
        json!({"action":"wait","targets":[{"job_id":id,"cursor":0}]}),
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
    let Some(engine) = read_exec_engine(&ws) else {
        return;
    };
    fs::create_dir(ws.0.join("sub")).unwrap();
    fs::write(ws.0.join("Makefile"), "test:\n\t@echo make-original\n").unwrap();
    let command = json!({"action":"run","program":"pwd","cwd":"sub","request_key":"subdir"});
    let shell = json!({"action":"start_session","cwd":"sub","request_key":"shell"});
    let check = json!({"action":"run","program":"make","args":["test"],"request_key":"manifest"});
    let original = call_ok(&engine, "run_command", command.clone()).await;
    let session = call_ok(&engine, "run_command", shell.clone()).await;
    let checked = call_ok(&engine, "run_command", check.clone()).await;
    assert!(checked.contains("make-original"), "{checked}");
    fs::remove_dir(ws.0.join("sub")).unwrap();
    fs::remove_file(ws.0.join("Makefile")).unwrap();
    let retry = call_ok(&engine, "run_command", command).await;
    assert_eq!(original.trim_end(), retry.trim_end());
    assert_eq!(call_ok(&engine, "run_command", shell).await, session);
    let retry = call_ok(&engine, "run_command", check).await;
    assert_eq!(checked.trim_end(), retry.trim_end());
    call_err(
        &engine,
        "run_command",
        json!({
            "action":"run","program":"pwd","cwd":"missing","request_key":"subdir"
        }),
        ToolErrorCode::Conflict,
    )
    .await;
    call_err(
        &engine,
        "run_command",
        json!({
            "action":"run","program":"make","args":["other"],"request_key":"manifest"
        }),
        ToolErrorCode::Conflict,
    )
    .await;
    call_ok(
        &engine,
        "run_command",
        json!({
            "action":"close_session","session_id":extract_header_id(&session, "# session ")
        }),
    )
    .await;
}

#[tokio::test]
async fn keyed_plans_ignore_nested_wait_but_distinguish_execution_parameters() {
    let ws = TempDir::new("plan-identity");
    fs::write(ws.0.join("Makefile"), "test:\n\t@echo tested\n").unwrap();
    let Some(engine) = read_exec_engine(&ws) else {
        return;
    };
    for action in ["start", "parallel"] {
        let plan = |wait_ms, program| {
            let mut steps = [
                json!({"tool":"run_command","arguments":{"action":"run","program":program,"wait_ms":wait_ms}}),
                json!({"tool":"run_command","arguments":{"action":"run","program":"make","args":["test"],"wait_ms":wait_ms}}),
            ];
            if action == "start" {
                for step in &mut steps {
                    step["kind"] = json!("tool");
                }
                json!({"action":action,"request_key":action,"steps":steps})
            } else {
                json!({"action":action,"request_key":action,"calls":steps})
            }
        };
        let original = call_ok(&engine, "jobs", plan(0, "true")).await;
        let id = extract_header_id(&original, "# job ");
        let done = call_ok(
            &engine,
            "jobs",
            json!({"action":"wait","targets":[{"job_id":id}]}),
        )
        .await;
        assert!(done.contains("(ok)") && done.contains("tested"), "{done}");
        let replay = call_ok(&engine, "jobs", plan(1000, "true")).await;
        assert_eq!(extract_header_id(&replay, "# job "), id);
        call_err(
            &engine,
            "jobs",
            plan(1000, "false"),
            ToolErrorCode::Conflict,
        )
        .await;
    }
}

#[tokio::test]
async fn incremental_wait_cursors_and_request_key_recovery_contracts() {
    let ws = TempDir::new("jobs-1c-contract");
    let Some(engine) = read_exec_engine(&ws) else {
        return;
    };

    let s1 = call_ok(
        &engine,
        "jobs",
        json!({
            "action": "start",
            "steps": [{"kind":"exec","program":"echo","args":["first-line"]}],
            "request_key": "start-k1"
        }),
    )
    .await;
    let s2 = call_ok(
        &engine,
        "jobs",
        json!({
            "action": "start",
            "steps": [{"kind":"exec","program":"echo","args":["first-line"]}],
            "request_key": "start-k1"
        }),
    )
    .await;
    let jid = extract_header_id(&s1, "# job ");
    assert_eq!(extract_header_id(&s2, "# job "), jid);
    call_err(
        &engine,
        "jobs",
        json!({
            "action": "start",
            "steps": [{"kind":"exec","program":"echo","args":["other"]}],
            "request_key": "start-k1"
        }),
        ToolErrorCode::Conflict,
    )
    .await;

    let waited = call_ok(
        &engine,
        "jobs",
        json!({
            "action": "wait",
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
            "action": "get",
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

    // Edit-only mount exposes change_files idempotency and jobs.recover while rejecting jobs.start.
    let edit_ws = TempDir::new("jobs-1c-edit");
    let edit_engine =
        Arc::new(WorkspaceEngine::open(&edit_ws.0, Capabilities::read_write()).unwrap());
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
    let denied = edit_engine
        .call(
            "jobs",
            json!({"action":"start","steps":[{"kind":"tool","tool":"list_dirs"}]}),
        )
        .await;
    assert!(matches!(
        denied,
        ToolOutcome::Rejected {
            status: ToolErrorCode::PermissionDenied,
            ..
        }
    ));
}
