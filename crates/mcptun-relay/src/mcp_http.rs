use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use mcptun_protocol::{
    Capabilities, JsonRpcRequest, JsonRpcResponse, ToolStatus, negotiate_protocol_version,
    tool_definitions,
};
use mcptun_tools::WorkspaceEngine;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::state::RelayState;

type ToolResultFuture<'a> = Pin<
    Box<dyn Future<Output = Result<(ToolStatus, Option<Value>, Option<String>), String>> + Send + 'a>,
>;

pub async fn relay_mcp_post(
    Path(workspace_id): Path<String>,
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let bearer = extract_bearer(&headers);
    let (caps, online) = match state
        .get_workspace_for_mcp(&workspace_id, bearer.as_deref())
        .await
    {
        Ok(v) => v,
        Err(rej) => {
            let status = StatusCode::from_u16(rej.status_code).unwrap_or(StatusCode::BAD_REQUEST);
            let mut resp =
                (status, axum::Json(JsonRpcResponse::err(None, -32001, rej.message, None)))
                    .into_response();
            if rej.challenge_bearer {
                let base = state.public_base_url().await;
                let prm = format!("{base}/.well-known/oauth-protected-resource/d/{workspace_id}/mcp");
                let challenge = if rej.insufficient_scope {
                    format!(
                        "Bearer error=\"insufficient_scope\", resource_metadata=\"{prm}\", scope=\"mcp:tools\""
                    )
                } else {
                    format!("Bearer resource_metadata=\"{prm}\", scope=\"mcp:tools\"")
                };
                if let Ok(val) = HeaderValue::from_str(&challenge) {
                    resp.headers_mut().insert("www-authenticate", val);
                }
            }
            return resp;
        }
    };

    handle_mcp_jsonrpc(&headers, &body, caps, |tool, args| {
        let state = Arc::clone(&state);
        let ws_id = workspace_id.clone();
        Box::pin(async move {
            if !online {
                return Err("workspace device is currently offline".into());
            }
            state.invoke_workspace_tool(&ws_id, &tool, args).await
        })
    })
    .await
}

pub async fn relay_mcp_delete() -> StatusCode {
    StatusCode::NO_CONTENT
}

pub async fn relay_mcp_get_ws(
    Path(workspace_id): Path<String>,
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
) -> Response {
    let bearer = extract_bearer(&headers);
    if let Err(rej) = state
        .get_workspace_for_mcp(&workspace_id, bearer.as_deref())
        .await
    {
        let status = StatusCode::from_u16(rej.status_code).unwrap_or(StatusCode::BAD_REQUEST);
        let mut resp = (status, rej.message).into_response();
        if rej.challenge_bearer {
            let base = state.public_base_url().await;
            let prm = format!("{base}/.well-known/oauth-protected-resource/d/{workspace_id}/mcp");
            let challenge = format!("Bearer resource_metadata=\"{prm}\", scope=\"mcp:tools\"");
            if let Ok(val) = HeaderValue::from_str(&challenge) {
                resp.headers_mut().insert("www-authenticate", val);
            }
        }
        return resp;
    }
    (
        StatusCode::METHOD_NOT_ALLOWED,
        "Streamable HTTP POST /mcp only",
    )
        .into_response()
}

pub async fn relay_mcp_get() -> (StatusCode, &'static str) {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        "Streamable HTTP POST /mcp only",
    )
}

pub fn build_local_up_router(engine: Arc<WorkspaceEngine>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { axum::Json(json!({"status": "ok"})) }))
        .route(
            "/mcp",
            post(local_mcp_post)
                .get(relay_mcp_get)
                .delete(relay_mcp_delete),
        )
        .with_state(engine)
}

async fn local_mcp_post(
    State(engine): State<Arc<WorkspaceEngine>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let caps = engine.capabilities();
    handle_mcp_jsonrpc(&headers, &body, caps, |tool, args| {
        let engine = Arc::clone(&engine);
        Box::pin(async move {
            let outcome = engine.invoke_async(&tool, args).await;
            Ok((outcome.status, outcome.result, outcome.error))
        })
    })
    .await
}

pub async fn handle_mcp_jsonrpc<F>(
    headers: &HeaderMap,
    body: &str,
    caps: Capabilities,
    invoke_fn: F,
) -> Response
where
    F: FnOnce(String, Value) -> ToolResultFuture<'static>,
{
    let req: JsonRpcRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(err) => {
            let resp = JsonRpcResponse::err(None, -32700, format!("parse error: {err}"), None);
            return (StatusCode::BAD_REQUEST, axum::Json(resp)).into_response();
        }
    };

    if req.jsonrpc != "2.0" {
        let resp = JsonRpcResponse::err(req.id, -32600, "jsonrpc must be '2.0'", None);
        return (StatusCode::BAD_REQUEST, axum::Json(resp)).into_response();
    }

    let header_proto = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok());

    // Notification (no id) -> 202 Accepted
    if req.id.is_none() || req.method.starts_with("notifications/") {
        return StatusCode::ACCEPTED.into_response();
    }

    let req_id = req.id.clone();

    match req.method.as_str() {
        "initialize" => {
            let requested_proto = req
                .params
                .as_ref()
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
                .or(header_proto);
            let negotiated = negotiate_protocol_version(requested_proto);
            let session_id = headers
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
                .unwrap_or_else(|| Uuid::new_v4().to_string());

            let result = json!({
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "mcptun",
                    "version": env!("CARGO_PKG_VERSION")
                }
            });

            let mut resp = (StatusCode::OK, axum::Json(JsonRpcResponse::ok(req_id, result)))
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&session_id) {
                resp.headers_mut().insert("mcp-session-id", val);
            }
            if let Ok(val) = HeaderValue::from_str(negotiated) {
                resp.headers_mut().insert("mcp-protocol-version", val);
            }
            resp
        }
        "ping" => json_rpc_ok(req_id, json!({}), header_proto),
        "tools/list" => {
            let tools = tool_definitions(&caps);
            json_rpc_ok(req_id, json!({ "tools": tools }), header_proto)
        }
        "tools/call" => {
            let Some(params) = req.params else {
                return json_rpc_err(req_id, -32602, "missing params", header_proto);
            };
            let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                return json_rpc_err(req_id, -32602, "missing tool name", header_proto);
            };
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));

            match invoke_fn(tool_name.to_string(), args).await {
                Ok((ToolStatus::Ok, Some(val), _)) => {
                    let text = format_tool_result_text(tool_name, &val);
                    let mcp_res = json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": false
                    });
                    json_rpc_ok(req_id, mcp_res, header_proto)
                }
                Ok((status, _, err_msg)) => {
                    let msg = err_msg.unwrap_or_else(|| format!("tool failed ({status:?})"));
                    let mcp_res = json!({
                        "content": [{ "type": "text", "text": msg }],
                        "isError": true
                    });
                    json_rpc_ok(req_id, mcp_res, header_proto)
                }
                Err(transport_err) => {
                    json_rpc_err(req_id, -32002, transport_err, header_proto)
                }
            }
        }
        other => json_rpc_err(
            req_id,
            -32601,
            format!("method not found: {other}"),
            header_proto,
        ),
    }
}

fn json_rpc_ok(id: Option<Value>, result: Value, header_proto: Option<&str>) -> Response {
    let mut resp = (StatusCode::OK, axum::Json(JsonRpcResponse::ok(id, result))).into_response();
    let proto = negotiate_protocol_version(header_proto);
    if let Ok(val) = HeaderValue::from_str(proto) {
        resp.headers_mut().insert("mcp-protocol-version", val);
    }
    resp
}

fn json_rpc_err(
    id: Option<Value>,
    code: i64,
    message: impl Into<String>,
    header_proto: Option<&str>,
) -> Response {
    let mut resp = (
        StatusCode::OK,
        axum::Json(JsonRpcResponse::err(id, code, message, None)),
    )
        .into_response();
    let proto = negotiate_protocol_version(header_proto);
    if let Ok(val) = HeaderValue::from_str(proto) {
        resp.headers_mut().insert("mcp-protocol-version", val);
    }
    resp
}

fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    let auth = headers.get("authorization")?.to_str().ok()?;
    let rest = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer "))?;
    Some(rest.trim().to_string())
}

fn format_read_header(prefix: &str, val: &Value) -> String {
    let path = val["path"].as_str().unwrap_or("?");
    let start = val["start_line"].as_u64().unwrap_or(1);
    let end = val["end_line"].as_u64().unwrap_or(0);
    let mut header = if let Some(total) = val["total_lines"].as_u64() {
        format!("{prefix} {path} (lines {start}-{end}/{total}")
    } else {
        format!("{prefix} {path} (lines {start}-{end}")
    };
    if let Some(sha) = val["sha256"].as_str() {
        header.push_str(&format!(", sha256: {sha}"));
    }
    if val["truncated"].as_bool() == Some(true) {
        header.push_str(", truncated");
        if let Some(next) = val["next_start_line"].as_u64() {
            header.push_str(&format!(", next_start_line: {next}"));
        }
    }
    header.push(')');
    header
}

fn append_dir_entries(out: &mut String, entries: &[Value], name_key: &str) {
    for entry in entries {
        let kind = entry["kind"].as_str().unwrap_or("file");
        let name = entry[name_key].as_str().unwrap_or("?");
        let size_str = if kind == "dir" {
            "-".to_string()
        } else {
            entry["size_bytes"]
                .as_u64()
                .map_or_else(|| "-".to_string(), |s| s.to_string())
        };
        let suffix = if kind == "dir" { "/" } else { "" };
        out.push_str(&format!("\n{kind}\t{size_str}\t{name}{suffix}"));
    }
}

pub(crate) fn format_tool_result_text(tool: &str, val: &Value) -> String {
    match tool {
        "read_file" => {
            let mut out = format_read_header("#", val);
            if let Some(content) = val["content"].as_str()
                && !content.is_empty()
            {
                out.push('\n');
                out.push_str(content);
            }
            out
        }
        "read_many_files" => {
            let files = val["files"].as_array().map(Vec::as_slice).unwrap_or(&[]);
            let total_bytes = val["total_bytes"].as_u64().unwrap_or(0);
            let budget_bytes = val["budget_bytes"].as_u64().unwrap_or(0);
            let trunc = if val["truncated"].as_bool() == Some(true) {
                ", truncated"
            } else {
                ""
            };
            let mut out = format!(
                "# read_many_files ({} files, {total_bytes}/{budget_bytes} bytes{trunc})",
                files.len()
            );
            for item in files {
                let path = item["path"].as_str().unwrap_or("?");
                if item["ok"].as_bool() == Some(false) {
                    let err = item["error"].as_str().unwrap_or("unknown error");
                    out.push_str(&format!("\n## {path} [error: {err}]"));
                } else if item["skipped_due_to_budget"].as_bool() == Some(true) {
                    out.push_str(&format!("\n## {path} [skipped: budget exhausted]"));
                } else {
                    out.push('\n');
                    out.push_str(&format_read_header("##", item));
                    if let Some(content) = item["content"].as_str() {
                        let trimmed = content.trim_end_matches('\n');
                        if !trimmed.is_empty() {
                            out.push('\n');
                            out.push_str(trimmed);
                        }
                    }
                }
            }
            out
        }
        "list_dir" => {
            let path = val["path"].as_str().unwrap_or(".");
            let entries = val["entries"].as_array().map(Vec::as_slice).unwrap_or(&[]);
            let total_seen = val["total_seen"].as_u64().unwrap_or(entries.len() as u64);
            let trunc = if val["truncated"].as_bool() == Some(true) {
                ", truncated"
            } else {
                ""
            };
            let mut out = format!("# {path} ({}/{total_seen} entries{trunc})", entries.len());
            append_dir_entries(&mut out, entries, "name");
            out
        }
        "find_files" => {
            let path = val["path"].as_str().unwrap_or(".");
            let entries = val["entries"].as_array().map(Vec::as_slice).unwrap_or(&[]);
            let count = val["count"].as_u64().unwrap_or(entries.len() as u64);
            let trunc = if val["truncated"].as_bool() == Some(true) {
                ", truncated"
            } else {
                ""
            };
            let mut out = format!("# {path} ({count} entries{trunc})");
            append_dir_entries(&mut out, entries, "path");
            out
        }
        "search" => {
            let files_searched = val["files_searched"].as_u64().unwrap_or(0);
            let trunc = if val["truncated"].as_bool() == Some(true) {
                ", truncated"
            } else {
                ""
            };
            if val["files_only"].as_bool() == Some(true) {
                let files = val["files"].as_array().map(Vec::as_slice).unwrap_or(&[]);
                let mut out = format!(
                    "# search ({} files matched, {files_searched} searched{trunc})",
                    files.len()
                );
                for f in files {
                    if let Some(p) = f.as_str() {
                        out.push('\n');
                        out.push_str(p);
                    }
                }
                out
            } else {
                let matches = val["matches"].as_array().map(Vec::as_slice).unwrap_or(&[]);
                let match_count = val["match_count"].as_u64().unwrap_or(matches.len() as u64);
                let mut out = format!(
                    "# search ({match_count} matches, {files_searched} files searched{trunc})"
                );
                for entry in matches {
                    if entry["break"].as_bool() == Some(true) {
                        out.push_str("\n--");
                    }
                    let path = entry["path"].as_str().unwrap_or("?");
                    let line = entry["line"].as_u64().unwrap_or(0);
                    let text = entry["text"].as_str().unwrap_or("");
                    if entry["kind"].as_str() == Some("context") {
                        out.push_str(&format!("\n{path}-{line}- {text}"));
                    } else {
                        out.push_str(&format!("\n{path}:{line}: {text}"));
                    }
                }
                out
            }
        }
        "edit_file" => {
            let path = val["path"].as_str().unwrap_or("?");
            let edits_applied = val["edits_applied"].as_u64().unwrap_or(1);
            let replacements = val["replacements"].as_u64().unwrap_or(1);
            let new_sha = val["new_sha256"].as_str().unwrap_or("");
            let trunc = if val["diff_truncated"].as_bool() == Some(true) {
                ", diff_truncated"
            } else {
                ""
            };
            let mut out = format!(
                "# edited {path} (edits: {edits_applied}, replacements: {replacements}, sha256: {new_sha}{trunc})"
            );
            if let Some(diff) = val["diff"].as_str()
                && !diff.is_empty()
            {
                out.push('\n');
                out.push_str(diff);
            }
            out
        }
        "write_file" => {
            let verb = if val["created"].as_bool() == Some(true) {
                "created"
            } else {
                "overwrote"
            };
            let path = val["path"].as_str().unwrap_or("?");
            let bytes = val["bytes_written"].as_u64().unwrap_or(0);
            let new_sha = val["new_sha256"].as_str().unwrap_or("");
            let trunc = if val["diff_truncated"].as_bool() == Some(true) {
                ", diff_truncated"
            } else {
                ""
            };
            let mut out = format!(
                "# {verb} {path} ({bytes} bytes, sha256: {new_sha}{trunc})"
            );
            if let Some(diff) = val["diff"].as_str()
                && !diff.is_empty()
            {
                out.push('\n');
                out.push_str(diff);
            }
            out
        }
        "move_file" => {
            let from = val["from"].as_str().unwrap_or("?");
            let to = val["to"].as_str().unwrap_or("?");
            let kind = val["kind"].as_str().unwrap_or("file");
            let mut out = format!("# moved {from} -> {to} ({kind}");
            if val["overwrote"].as_bool() == Some(true) {
                out.push_str(", overwrote");
            }
            if let Some(sha) = val["sha256"].as_str() {
                out.push_str(&format!(", sha256: {sha}"));
            }
            out.push(')');
            out
        }
        "delete_file" => {
            let path = val["path"].as_str().unwrap_or("?");
            let size = val["size_bytes"].as_u64().unwrap_or(0);
            let prev = val["previous_sha256"].as_str().unwrap_or("");
            format!("# deleted {path} ({size} bytes, previous_sha256: {prev})")
        }
        "exec_command" => {
            let backend = val["backend"].as_str().unwrap_or("sandbox");
            let exit = val["exit_code"]
                .as_i64()
                .map_or_else(|| "none".to_string(), |c| c.to_string());
            let mut out = format!("# exec [{backend}] exit={exit}");
            if val["timed_out"].as_bool() == Some(true) {
                out.push_str(" timed_out=true");
            }
            if val["truncated"].as_bool() == Some(true) {
                out.push_str(" truncated=true");
            }
            if let Some(w) = val["warning"].as_str()
                && !w.is_empty()
            {
                out.push_str(&format!("\nwarning: {w}"));
            }
            let stdout = val["stdout"].as_str().unwrap_or("");
            let stderr = val["stderr"].as_str().unwrap_or("");
            match (!stdout.is_empty(), !stderr.is_empty()) {
                (true, false) => {
                    out.push('\n');
                    out.push_str(stdout);
                }
                (true, true) => {
                    out.push_str("\n[stdout]\n");
                    out.push_str(stdout);
                    out.push_str("\n[stderr]\n");
                    out.push_str(stderr);
                }
                (false, true) => {
                    out.push_str("\n[stderr]\n");
                    out.push_str(stderr);
                }
                (false, false) => {}
            }
            out
        }
        _ => serde_json::to_string(val).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::format_tool_result_text;

    #[test]
    fn formats_compact_plain_text_for_all_tools() {
        let rf = format_tool_result_text(
            "read_file",
            &json!({
                "path": "src/main.rs",
                "sha256": "abcd1234",
                "total_lines": 10,
                "start_line": 1,
                "end_line": 2,
                "truncated": false,
                "content": "1: fn main() {}\n2: // end\n"
            }),
        );
        assert_eq!(
            rf,
            "# src/main.rs (lines 1-2/10, sha256: abcd1234)\n1: fn main() {}\n2: // end\n"
        );

        let rmf = format_tool_result_text(
            "read_many_files",
            &json!({
                "files": [
                    { "path": "a.rs", "ok": true, "start_line": 1, "end_line": 1, "total_lines": null, "sha256": null, "truncated": false, "content": "1: a\n" },
                    { "path": "missing.rs", "ok": false, "error": "not found" },
                    { "path": "b.rs", "ok": true, "skipped_due_to_budget": true, "truncated": true, "content": "" }
                ],
                "total_bytes": 5,
                "budget_bytes": 100,
                "truncated": true
            }),
        );
        assert!(rmf.contains("# read_many_files (3 files, 5/100 bytes, truncated)"));
        assert!(rmf.contains("## a.rs (lines 1-1)\n1: a"));
        assert!(rmf.contains("## missing.rs [error: not found]"));
        assert!(rmf.contains("## b.rs [skipped: budget exhausted]"));

        let ld = format_tool_result_text(
            "list_dir",
            &json!({
                "path": ".",
                "entries": [
                    { "name": "src", "kind": "dir" },
                    { "name": "Cargo.toml", "kind": "file", "size_bytes": 42 }
                ],
                "truncated": false,
                "total_seen": 2
            }),
        );
        assert_eq!(ld, "# . (2/2 entries)\ndir\t-\tsrc/\nfile\t42\tCargo.toml");

        let ff = format_tool_result_text(
            "find_files",
            &json!({
                "path": ".",
                "count": 2,
                "entries": [
                    { "path": "crates", "kind": "dir" },
                    { "path": "Cargo.toml", "kind": "file", "size_bytes": 120 }
                ],
                "truncated": false
            }),
        );
        assert_eq!(ff, "# . (2 entries)\ndir\t-\tcrates/\nfile\t120\tCargo.toml");

        let s_ctx = format_tool_result_text(
            "search",
            &json!({
                "matches": [
                    { "path": "a.rs", "line": 1, "text": "before", "kind": "context" },
                    { "path": "a.rs", "line": 2, "text": "hit", "kind": "match" },
                    { "path": "a.rs", "line": 8, "text": "hit2", "kind": "match", "break": true }
                ],
                "match_count": 2,
                "truncated": false,
                "files_searched": 1
            }),
        );
        assert_eq!(
            s_ctx,
            "# search (2 matches, 1 files searched)\na.rs-1- before\na.rs:2: hit\n--\na.rs:8: hit2"
        );

        let s_files = format_tool_result_text(
            "search",
            &json!({
                "files_only": true,
                "files": ["a.rs", "b.rs"],
                "truncated": false,
                "files_searched": 4
            }),
        );
        assert_eq!(s_files, "# search (2 files matched, 4 searched)\na.rs\nb.rs");

        let ed = format_tool_result_text(
            "edit_file",
            &json!({ "path": "a.rs", "edits_applied": 2, "replacements": 2, "new_sha256": "dead", "diff": "--- a\n+++ b\n" }),
        );
        assert_eq!(ed, "# edited a.rs (edits: 2, replacements: 2, sha256: dead)\n--- a\n+++ b\n");

        let wr = format_tool_result_text(
            "write_file",
            &json!({ "path": "n.rs", "created": true, "bytes_written": 3, "new_sha256": "beef", "diff": "+hi\n" }),
        );
        assert_eq!(wr, "# created n.rs (3 bytes, sha256: beef)\n+hi\n");

        let mv = format_tool_result_text(
            "move_file",
            &json!({ "from": "a.rs", "to": "b.rs", "kind": "file", "overwrote": true, "sha256": "cafe" }),
        );
        assert_eq!(mv, "# moved a.rs -> b.rs (file, overwrote, sha256: cafe)");

        let del = format_tool_result_text(
            "delete_file",
            &json!({ "path": "b.rs", "size_bytes": 9, "previous_sha256": "f00d" }),
        );
        assert_eq!(del, "# deleted b.rs (9 bytes, previous_sha256: f00d)");

        let ex = format_tool_result_text(
            "exec_command",
            &json!({ "backend": "bwrap", "exit_code": 0, "timed_out": false, "truncated": false, "stdout": "ok\n", "stderr": "" }),
        );
        assert_eq!(ex, "# exec [bwrap] exit=0\nok\n");
    }
}
