use mcptun_engine::{Mount, SandboxBackend};
use mcptun_protocol::{ToolErrorCode, ToolOutcome};
use serde_json::json;
use std::sync::Arc;

#[path = "fixture.rs"]
mod fixture;
pub(super) use fixture::{TempDir, require_sandbox};

pub(super) async fn call_ok(engine: &Arc<Mount>, tool: &str, args: serde_json::Value) -> String {
    match engine.call(tool, args).await {
        out @ ToolOutcome::Report { .. } => out.first_text().unwrap().to_owned(),
        ToolOutcome::Rejected { status, message } => {
            panic!("{tool} failed ({status:?}): {message}");
        }
    }
}

pub(super) async fn call_err(
    engine: &Arc<Mount>,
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

pub(super) async fn read_version(engine: &Arc<Mount>, path: &str) -> String {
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
