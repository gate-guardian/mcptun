#[cfg(unix)]
mod bubblewrap;
#[cfg(unix)]
mod landlock;
mod workspace;

use std::fs;
use std::sync::Arc;

use mcptun_protocol::{Capabilities, ToolErrorCode, ToolOutcome};
use serde_json::json;

use super::WorkspaceEngine;
use crate::SandboxBackend;
use crate::test_support::TempDir;

fn assert_artifact_only(engine: &WorkspaceEngine) {
    let tools = engine.tools();
    assert!(!tools.iter().any(|t| t.name == "run_command"));
    let jobs = tools.iter().find(|t| t.name == "jobs").unwrap();
    let actions = jobs.input_schema["oneOf"].as_array().unwrap();
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0]["properties"]["action"]["const"], "read_artifact");
}

fn assert_failed_job(outcome: &ToolOutcome, code: ToolErrorCode) {
    assert!(
        matches!(outcome, ToolOutcome::Report {
        phase: mcptun_protocol::ReportPhase::Done, is_error: true, structured, ..
    } if structured["error_code"] == json!(code) && structured["job_id"].is_string()
        && structured["status"] == "failed"),
        "{outcome:?}"
    );
}

fn started_id(outcome: ToolOutcome, prefix: &str) -> String {
    let Some(text) = outcome.first_text() else {
        panic!("expected {prefix}, got {outcome:?}");
    };
    text.strip_prefix(prefix)
        .unwrap_or_else(|| panic!("missing {prefix} in {text}"))
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned()
}

async fn start_session(engine: &Arc<WorkspaceEngine>) -> String {
    let outcome = engine
        .call("run_command", json!({ "action": "start_session" }))
        .await;
    started_id(outcome, "# session ")
}

#[tokio::test]
async fn expired_write_artifact_keeps_its_receipt_and_does_not_reapply_the_edit() {
    use mcptun_runtime::artifact::ArtifactStore;
    use std::time::Duration;

    let ws = TempDir::new("expired-write");
    let mut engine = WorkspaceEngine::open(&ws.0, Capabilities::read_write()).unwrap();
    let ttl = Duration::from_millis(50);
    engine.artifacts = Arc::new(ArtifactStore::with_limits(64 * 1024, ttl));
    let engine = Arc::new(engine);
    let changes: Vec<_> = (0..16)
        .map(|index| {
            json!({
                "path":format!("file-{index}"), "content":"first"
            })
        })
        .collect();
    let args = json!({"request_key":"write-once","writes":changes});
    let first = engine
        .admit("change_files", args.clone(), |_| {})
        .unwrap()
        .run_with_budget(2400)
        .await;
    let ToolOutcome::Report {
        is_error: false,
        structured,
        ..
    } = first
    else {
        panic!("{first:?}")
    };
    let id = structured["artifacts"][0]["artifact_id"].as_str().unwrap();
    let read = json!({"action":"read_artifact", "artifact_id":id});
    fs::write(ws.0.join("file-0"), "changed later").unwrap();
    tokio::time::sleep(ttl + Duration::from_millis(10)).await;
    assert!(matches!(
        engine.call("jobs", read).await,
        ToolOutcome::Rejected {
            status: ToolErrorCode::InvalidInput,
            ..
        }
    ));
    let recovered = engine
        .call(
            "jobs",
            json!({"action":"recover","request_key":"write-once"}),
        )
        .await;
    assert!(recovered.first_text().unwrap().contains("status=ok"));
    let replayed = engine.call("change_files", args).await;
    assert!(replayed.first_text().unwrap().contains("## created file-0"));
    assert_eq!(
        fs::read_to_string(ws.0.join("file-0")).unwrap(),
        "changed later"
    );
}

#[tokio::test]
async fn image_reads_return_image_blocks_and_only_original_segments_advance_offset() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use mcptun_protocol::ContentBlock;

    let ws = TempDir::new("images");
    let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap());
    let png = STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=").unwrap();
    let meta = engine.artifacts.put("tiny.png", "image/png", &png).unwrap();
    for thumbnail in [true, false] {
        let response = engine
            .call(
                "jobs",
                json!({
                    "action":"read_artifact", "artifact_id":meta.artifact_id, "thumbnail":thumbnail
                }),
            )
            .await;
        let ToolOutcome::Report {
            content,
            structured,
            ..
        } = response
        else {
            panic!("{response:?}")
        };
        assert!(
            matches!(&content[1], ContentBlock::Image {mime_type, ..} if mime_type == "image/png")
        );
        assert_eq!(structured["complete"], !thumbnail);
        assert_eq!(
            structured["next_offset"],
            if thumbnail { 0 } else { png.len() }
        );
    }
}

#[tokio::test]
async fn startup_scan_budget_failure_keeps_execution_disabled() {
    let ws = TempDir::new("rt-budget");
    fs::create_dir_all(ws.0.join("d1/d2")).unwrap();
    fs::write(ws.0.join("ok.txt"), "ok\n").unwrap();

    // Startup budget exhausted -> exec disabled at startup, never auto-recovers later.
    let tiny_budget = crate::sandbox::scan::SensitiveScanBudget {
        max_dirs: 2,
        ..Default::default()
    };
    let degraded = Arc::new(
        WorkspaceEngine::open_with_sandbox_and_budget(
            &ws.0,
            Capabilities::read_exec(),
            SandboxBackend::Bubblewrap {
                bwrap_bin: Default::default(),
                net_isolated: true,
            },
            tiny_budget,
        )
        .unwrap(),
    );
    assert!(!degraded.capabilities().exec);
    assert!(matches!(
        degraded.capability_resolution().restrictions.as_slice(),
        [crate::Restriction::SensitiveFileMaskingUnavailable { .. }]
    ));
    assert_artifact_only(&degraded);
    for args in [
        json!({"action":"recover","request_key":"x"}),
        json!({"action":"start","steps":[]}),
    ] {
        assert!(matches!(
            degraded.call("jobs", args).await,
            ToolOutcome::Rejected {
                status: ToolErrorCode::PermissionDenied,
                ..
            }
        ));
    }
    fs::remove_dir_all(ws.0.join("d1")).unwrap();
    // Removing subdirectories does NOT restore startup-disabled exec on the same instance.
    assert!(!degraded.capabilities().exec);
    assert!(matches!(
        degraded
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
