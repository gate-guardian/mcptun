use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use mcptun_engine::{SandboxBackend, WorkspaceEngine};
use mcptun_protocol::{Capabilities, ToolErrorCode, ToolOutcome};
use serde_json::json;
use uuid::Uuid;

pub(super) struct TempDir(pub(super) PathBuf);

impl TempDir {
    pub(super) fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("mcptun-test-{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn read_exec_engine(ws: &TempDir) -> Option<Arc<WorkspaceEngine>> {
    let net = match SandboxBackend::detect() {
        SandboxBackend::Bubblewrap { net_isolated, .. } => !net_isolated,
        SandboxBackend::Landlock { abi: 3.., .. } => true,
        _ => {
            eprintln!("skipping command test (requires a read-only sandbox)");
            return None;
        }
    };
    let requested = Capabilities {
        net,
        ..Capabilities::read_exec()
    };
    let engine = WorkspaceEngine::open(&ws.0, requested).unwrap();
    assert_eq!(engine.capabilities(), requested);
    Some(Arc::new(engine))
}

pub(super) async fn call_ok(
    engine: &Arc<WorkspaceEngine>,
    tool: &str,
    args: serde_json::Value,
) -> String {
    match engine.call(tool, args).await {
        out @ ToolOutcome::Report { .. } => out.first_text().unwrap().to_owned(),
        ToolOutcome::Rejected { status, message } => {
            panic!("{tool} failed ({status:?}): {message}");
        }
    }
}

pub(super) async fn call_err(
    engine: &Arc<WorkspaceEngine>,
    tool: &str,
    args: serde_json::Value,
    expected: ToolErrorCode,
) -> String {
    match engine.call(tool, args).await {
        ToolOutcome::Rejected { status, message } => {
            assert_eq!(status, expected, "{tool} unexpected code: {message}");
            message
        }
        ref out @ ToolOutcome::Report {
            is_error: true,
            ref structured,
            ..
        } if structured["error_code"] == serde_json::json!(expected) => {
            out.first_text().unwrap().to_owned()
        }
        out => panic!("{tool} unexpected result: {out:?}"),
    }
}

pub(super) async fn read_version(engine: &Arc<WorkspaceEngine>, path: &str) -> String {
    let text = call_ok(engine, "read_files", json!({ "files": [{ "path": path }] })).await;
    extract_labeled_token(&text, "version: ")
}

pub(super) fn extract_labeled_token(text: &str, marker: &str) -> String {
    let rest = text
        .split(marker)
        .nth(1)
        .unwrap_or_else(|| panic!("missing '{marker}' in text:\n{text}"));
    rest.split([',', ')', ' ', '\n', '\r'])
        .next()
        .unwrap()
        .to_string()
}

pub(super) fn extract_header_id(text: &str, prefix: &str) -> String {
    let rest = text
        .strip_prefix(prefix)
        .unwrap_or_else(|| panic!("expected prefix '{prefix}' in:\n{text}"));
    rest.split([' ', '\n']).next().unwrap().to_string()
}
