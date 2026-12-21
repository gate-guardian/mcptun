use std::fs;
use std::sync::Arc;

use mcptun_engine::WorkspaceEngine;
use mcptun_protocol::{Capabilities, ToolErrorCode, ToolOutcome};
use serde_json::json;

use super::support::{TempDir, call_err, call_ok, read_exec_engine};

#[tokio::test]
async fn exec_command_enforces_capability_gate_and_validation() {
    let ws = TempDir::new("exec-gate");
    fs::write(ws.0.join("hello.txt"), "hello\n").unwrap();

    let ro = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap());
    call_err(
        &ro,
        "run_command",
        json!({ "action": "run", "program": "cat", "args": ["hello.txt"] }),
        ToolErrorCode::PermissionDenied,
    )
    .await;

    let Some(re) = read_exec_engine(&ws) else {
        return;
    };
    call_err(
        &re,
        "run_command",
        json!({ "action": "run", "program": "/bin/cat", "args": ["hello.txt"] }),
        ToolErrorCode::PermissionDenied,
    )
    .await;

    call_err(
        &re,
        "run_command",
        json!({ "action": "run", "program": "../outside.sh" }),
        ToolErrorCode::PermissionDenied,
    )
    .await;
}

#[tokio::test]
async fn ordinary_commands_do_not_generate_test_evidence_and_share_the_new_time_budget() {
    let ws = TempDir::new("command-evidence");
    let Some(engine) = read_exec_engine(&ws) else {
        return;
    };

    let mut args = json!({
        "action":"run","program":"printf","request_key":"timed-command",
        "args":["running 1 test\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"]
    });
    let result = engine.call("run_command", args.clone()).await;
    let ToolOutcome::Report {
        is_error: false,
        ref structured,
        ..
    } = result
    else {
        panic!("{result:?}");
    };
    assert!(result.first_text().unwrap().contains("test result: ok"));
    assert!(structured.get("evidence").is_none());
    args["timeout_ms"] = json!(300_000);
    let retry = call_ok(&engine, "run_command", args.clone()).await;
    assert!(retry.contains(structured["job_id"].as_str().unwrap()));
    args["timeout_ms"] = json!(600_000);
    call_err(&engine, "run_command", args, ToolErrorCode::Conflict).await;
}
