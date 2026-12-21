use std::fs;
use std::sync::Arc;

use mcptun_protocol::{Capabilities, ToolErrorCode, ToolOutcome};
use serde_json::json;

use super::{start_session, started_id};
use crate::WorkspaceEngine;
use crate::test_support::{TempDir, landlock_backend};

fn read_with_network() -> Capabilities {
    Capabilities {
        net: true,
        ..Capabilities::read_exec()
    }
}

fn clean_workspace() -> Option<(TempDir, WorkspaceEngine)> {
    let backend = landlock_backend()?;
    let ws = TempDir::new("ll-clean");
    fs::write(ws.0.join(".env.example"), "OK=1\n").unwrap();
    let engine = WorkspaceEngine::open_with_sandbox_and_budget(
        &ws.0,
        read_with_network(),
        backend,
        Default::default(),
    )
    .unwrap();
    assert_eq!(engine.capabilities(), read_with_network());
    Some((ws, engine))
}

#[tokio::test]
async fn startup_sensitive_file_keeps_execution_disabled_after_removal() {
    let ws_dirty = TempDir::new("ll-dirty");
    fs::write(ws_dirty.0.join(".env"), "SECRET=1\n").unwrap();
    let disabled_eng = Arc::new(
        WorkspaceEngine::open_with_sandbox_and_budget(
            &ws_dirty.0,
            read_with_network(),
            crate::SandboxBackend::Landlock {
                abi: 3,
                scoped_ipc: false,
            },
            Default::default(),
        )
        .unwrap(),
    );
    assert!(!disabled_eng.capabilities().exec);
    assert!(!disabled_eng.capabilities().net);
    super::assert_artifact_only(&disabled_eng);
    fs::remove_file(ws_dirty.0.join(".env")).unwrap();
    assert!(!disabled_eng.capabilities().exec);
    assert!(matches!(
        disabled_eng
            .call(
                "run_command",
                json!({ "action": "run", "program": "echo", "args": ["nope"] })
            )
            .await,
        ToolOutcome::Rejected {
            status: ToolErrorCode::PermissionDenied,
            ..
        }
    ));
}

#[tokio::test]
async fn runtime_sensitive_file_retires_session_until_clean() {
    let Some((ws_clean, eng)) = clean_workspace() else {
        return;
    };
    let eng = Arc::new(eng);
    let sid = start_session(&eng).await;
    let ok_sess = eng
        .call(
            "run_command",
            json!({ "action": "session_command", "session_id": sid, "command": "cat .env.example" }),
        )
        .await;
    assert!(matches!(ok_sess.first_text(), Some(text) if text.contains("OK=1")));

    // Introduce .env -> session killed & rejected before executing, one-shot rejected, effective.exec stays true.
    fs::write(ws_clean.0.join(".env"), "ADDED=1\n").unwrap();
    let denied_sess = eng
        .call(
            "run_command",
            json!({ "action": "session_command", "session_id": sid, "command": "cat .env" }),
        )
        .await;
    super::assert_failed_job(&denied_sess, ToolErrorCode::PermissionDenied);
    assert!(eng.sessions.lock().unwrap().is_empty());

    let denied_once = eng
        .call(
            "run_command",
            json!({ "action": "run", "program": "cat", "args": [".env.example"] }),
        )
        .await;
    super::assert_failed_job(&denied_once, ToolErrorCode::PermissionDenied);
    assert!(eng.capabilities().exec);

    // Remove .env -> one-shot and a fresh session succeed again on the same engine.
    fs::remove_file(ws_clean.0.join(".env")).unwrap();
    let recovered = eng
        .call(
            "run_command",
            json!({ "action": "run", "program": "cat", "args": [".env.example"] }),
        )
        .await;
    assert!(matches!(recovered.first_text(), Some(text) if text.contains("OK=1")));
    let _fresh = start_session(&eng).await;
    crate::runtime::session::terminate_all(&eng.sessions).await;
}

#[tokio::test]
async fn queued_exec_rechecks_after_the_preceding_step_and_recovers() {
    #[derive(serde::Deserialize, schemars::JsonSchema)]
    struct EmptyArgs {}
    let Some((ws_clean, mut eng)) = clean_workspace() else {
        return;
    };
    eng.registry.register_sync(
        crate::registry::ToolMeta {
            name: "inject_env",
            capability: crate::registry::ToolCapability::Read,
            allow_in_job: true,
            description: crate::registry::ToolDescription::Static("inject .env for job test"),
            annotations: crate::registry::ToolAnnotations::Static(|| json!({})),
        },
        |e, _args: EmptyArgs| {
            fs::write(e.root.root().join(".env"), "JOB_ADDED=1\n")
                .map(|()| "injected".to_string())
                .map_err(crate::error::ToolError::Io)
        },
        String::clone,
    );
    let eng = Arc::new(eng);
    let queued = eng
        .call(
            "jobs",
            json!({
                "action": "start",
                "steps": [
                    { "kind": "tool", "tool": "inject_env", "arguments": {} },
                    { "kind": "exec", "program": "cat", "args": [".env.example"] }
                ]
            }),
        )
        .await;
    let qid = started_id(queued, "# job ");
    let waited = eng
        .call(
            "jobs",
            json!({"action":"wait","targets":[{"job_id":qid}],"wait_ms":15000}),
        )
        .await;
    assert!(
        matches!(waited.first_text(), Some(text) if text.contains("(failed)") && text.contains("SensitiveFileMaskingUnavailable")),
        "expected Landlock queued step 1 to fail runtime re-verification: {waited:?}"
    );
    fs::remove_file(ws_clean.0.join(".env")).unwrap();
    let job_ok = eng
        .call(
            "jobs",
            json!({
                "action": "start",
                "steps": [{ "kind": "exec", "program": "cat", "args": [".env.example"] }]
            }),
        )
        .await;
    let jid_ok = started_id(job_ok, "# job ");
    let waited_ok = eng
        .call(
            "jobs",
            json!({"action":"wait","targets":[{"job_id":jid_ok}],"wait_ms":15000}),
        )
        .await;
    assert!(
        matches!(waited_ok.first_text(), Some(text) if text.contains("(ok)") && text.contains("OK=1")),
        "expected recovered Landlock job to succeed: {waited_ok:?}"
    );
}

#[tokio::test]
async fn rejected_parallel_step_retires_only_its_target_session() {
    let Some((ws_clean, eng)) = clean_workspace() else {
        return;
    };
    let eng = Arc::new(eng);
    let s2 = crate::runtime::session::start_session(&eng, None)
        .await
        .unwrap();
    let unrelated = crate::runtime::session::start_session(&eng, None)
        .await
        .unwrap();
    fs::write(ws_clean.0.join(".env"), "ADDED=1\n").unwrap();
    // A denied job step must retire its target even if dispatch never reaches the shell.
    let denied = eng
        .call(
            "jobs",
            json!({
                "action": "parallel",
                "calls": [{
                    "tool": "run_command",
                    "arguments": {
                        "action": "session_command",
                        "session_id": s2.session_id,
                        "command": "echo should-not-run"
                    }
                }]
            }),
        )
        .await;
    assert!(
        matches!(denied.first_text(), Some(text) if text.contains("SensitiveFileMaskingUnavailable") && !text.contains("should-not-run")),
        "{denied:?}"
    );
    assert!(crate::runtime::session::lookup(&eng.sessions, &s2.session_id).is_err());
    assert!(crate::runtime::session::lookup(&eng.sessions, &unrelated.session_id).is_ok());
    crate::runtime::session::terminate_all(&eng.sessions).await;
}

#[tokio::test]
async fn missing_program_error_preserves_job_id_and_invalid_input_code() {
    let Some((_ws, eng)) = clean_workspace() else {
        return;
    };
    let eng = Arc::new(eng);
    let out = eng
        .call(
            "run_command",
            json!({ "action": "run", "program": "definitely_no_such_mcptun_bin" }),
        )
        .await;
    let ToolOutcome::Report {
        is_error: true,
        ref structured,
        ..
    } = out
    else {
        panic!("expected InvalidInput with job id, got {out:?}");
    };
    assert_eq!(structured["error_code"], "invalid_input");
    let job_id = structured["job_id"].as_str().unwrap();
    assert!(
        out.first_text()
            .unwrap()
            .ends_with(&format!("[job={job_id}]"))
    );
    let got = eng
        .call(
            "jobs",
            json!({"action":"get","targets":[{"job_id":job_id}]}),
        )
        .await;
    assert!(
        matches!(got.first_text(), Some(text) if text.contains(&format!("job {job_id} (failed)"))),
        "{got:?}"
    );

    let args = json!({"action":"run","program":"x".repeat(24_000),"request_key":"large-error"});
    let first = eng.call("run_command", args.clone()).await;
    let second = eng.call("run_command", args).await;
    for result in [&first, &second] {
        assert!(
            matches!(result, ToolOutcome::Report { is_error:true, structured, .. }
            if structured["error_code"] == "invalid_input")
        );
    }
    let suffix = first.first_text().unwrap().split_once("[job=").unwrap().1;
    let retry = second.first_text().unwrap();
    assert!(retry.ends_with(suffix) && retry.contains("[truncated]"));
    let Some(text) = (eng
        .call(
            "jobs",
            json!({
                "action":"recover","request_key":"large-error"
            }),
        )
        .await)
        .first_text()
        .map(str::to_owned)
    else {
        panic!("expected error receipt")
    };
    assert!(text.contains("truncated=true") && text.contains("error_code: InvalidInput"));
    assert!(text.split_once("error: ").unwrap().1.trim_end().len() <= 8192);
}
