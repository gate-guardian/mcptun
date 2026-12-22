use std::fs;
use std::sync::Arc;

use mcptun_protocol::{Capabilities, ToolErrorCode};
use serde_json::json;

use super::{start_session, started_id};
use crate::test_support::TempDir;
use crate::{Mount, SandboxBackend};

fn available() -> bool {
    if matches!(SandboxBackend::detect(), SandboxBackend::Bubblewrap { .. }) {
        return true;
    }
    eprintln!("skipping Bubblewrap test (requires network isolation)");
    false
}

#[tokio::test]
async fn temporary_scan_error_denies_one_call_then_recovers() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    if !available() {
        return;
    }
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping chmod 000 runtime test under root");
        return;
    }
    let ws = TempDir::new("rt-chmod");
    let locked = ws.0.join("locked");
    fs::create_dir_all(&locked).unwrap();
    let healthy = Arc::new(Mount::open(&ws.0, Capabilities::read_exec()).unwrap());
    assert!(healthy.capabilities().exec);

    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    struct Restore(PathBuf);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }
    let restore = Restore(locked.clone());

    let denied = healthy
        .call(
            "run_command",
            json!({  "program": "echo", "args": ["blocked"] }),
        )
        .await;
    super::assert_failed_job(&denied, ToolErrorCode::PermissionDenied);
    assert!(healthy.capabilities().exec);

    drop(restore);
    let recovered = healthy
        .call(
            "run_command",
            json!({  "program": "echo", "args": ["ok-again"] }),
        )
        .await;
    assert!(matches!(recovered.first_text(), Some(text) if text.contains("ok-again")));
}

#[tokio::test]
async fn new_or_replaced_sensitive_files_retire_stale_sessions() {
    if !available() {
        return;
    }
    let ws = TempDir::new("bwrap-rt-sess");
    fs::write(ws.0.join(".env"), "ORIG=secret\n").unwrap();
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_edit_exec()).unwrap());
    assert!(engine.capabilities().exec);
    let sess_id = start_session(&engine).await;
    // Initial .env is masked inside the session.
    let ok1 = engine
        .call(
            "shell",
            json!({ "action":"exec", "session_id": sess_id, "command": "echo BYTES=$(wc -c < .env)" }),
        )
        .await;
    assert!(
        matches!(ok1.first_text(), Some(text) if text.contains("BYTES=0")),
        "{ok1:?}"
    );

    // Atomic rename replacing .env (new inode) must kill session without running command.
    fs::write(ws.0.join(".env.next"), "NEW=secret\n").unwrap();
    fs::rename(ws.0.join(".env.next"), ws.0.join(".env")).unwrap();

    let denied_replace = engine
        .call(
            "shell",
            json!({ "action":"exec", "session_id": sess_id, "command": "echo bad > side_effect1.txt" }),
        )
        .await;
    super::assert_failed_job(&denied_replace, ToolErrorCode::PermissionDenied);
    assert!(denied_replace.first_text().unwrap().contains("shell"));
    assert!(!ws.0.join("side_effect1.txt").exists());
    assert!(engine.execution.sessions.lock().unwrap().is_empty());

    // Start a second session, then add a brand new .env.runtime file.
    let sess_id2 = start_session(&engine).await;
    fs::write(ws.0.join(".env.runtime"), "LIVE=secret\n").unwrap();

    let denied_new = engine
        .call(
            "shell",
            json!({ "action":"exec", "session_id": sess_id2, "command": "echo bad > side_effect2.txt" }),
        )
        .await;
    super::assert_failed_job(&denied_new, ToolErrorCode::PermissionDenied);
    assert!(!ws.0.join("side_effect2.txt").exists());

    // Rebuilding a new session masks .env.runtime properly; effective.exec stayed true.
    assert!(engine.capabilities().exec);
    let sess_id3 = start_session(&engine).await;
    let ok3 = engine
        .call(
            "shell",
            json!({ "action":"exec", "session_id": sess_id3, "command": "echo RT=$(wc -c < .env.runtime)" }),
        )
        .await;
    assert!(
        matches!(ok3.first_text(), Some(text) if text.contains("RT=0")),
        "{ok3:?}"
    );
    crate::execution::session::terminate_all(&engine.execution.sessions).await;
}

#[tokio::test]
async fn queued_exec_rechecks_before_execution() {
    if !available() {
        return;
    }
    let ws = TempDir::new("bwrap-rt-job");
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_edit_exec()).unwrap());
    assert!(engine.capabilities().exec);
    let queued = engine
        .call(
            "run_command",
            json!({"program":"touch","args":["job_ran.txt"],"wait_ms":0}),
        )
        .await;
    fs::create_dir(ws.0.join(".env.dir")).unwrap();
    let qid = started_id(queued, "# job ");
    let waited = engine
        .call(
            "jobs",
            json!({"action":"observe","targets":[{"job_id":qid}],"wait_ms":15000}),
        )
        .await;
    assert!(
        matches!(waited.first_text(), Some(text) if text.contains("(failed)") && text.contains("SensitiveFileMaskingUnavailable")),
        "expected queued command to fail runtime re-verification: {waited:?}"
    );
    assert!(!ws.0.join("job_ran.txt").exists());
}

#[tokio::test]
async fn rejected_command_retires_only_its_target_session() {
    let ws_clean = TempDir::new("parallel-sessions");
    let Some(eng) = ws_clean.read_exec_engine() else {
        return;
    };
    let s2 = crate::execution::session::start_session(&eng, None)
        .await
        .unwrap();
    let unrelated = crate::execution::session::start_session(&eng, None)
        .await
        .unwrap();
    fs::write(ws_clean.0.join(".env"), "ADDED=1\n").unwrap();
    // A denied command must retire its target even if dispatch never reaches the shell.
    let denied = eng
        .call(
            "shell",
            json!({
                        "action":"exec",
                        "session_id": s2.session_id,
                        "command": "echo should-not-run"
            }),
        )
        .await;
    assert!(
        matches!(denied.first_text(), Some(text) if text.contains("SensitiveFileMaskingUnavailable") && !text.contains("should-not-run")),
        "{denied:?}"
    );
    assert!(crate::execution::session::lookup(&eng.execution.sessions, &s2.session_id).is_err());
    assert!(
        crate::execution::session::lookup(&eng.execution.sessions, &unrelated.session_id).is_ok()
    );
    crate::execution::session::terminate_all(&eng.execution.sessions).await;
}
