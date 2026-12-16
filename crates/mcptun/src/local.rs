use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::{get, post};
use mcptun_engine::WorkspaceEngine;
use mcptun_mcp::{handle_mcp_jsonrpc, mcp_delete, mcp_get_disallowed};
use serde_json::json;
use tokio::net::TcpListener;
use tower_http::compression::CompressionLayer;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

/// Serve a local `WorkspaceEngine` over Streamable HTTP MCP on a loopback listener.
pub async fn serve_local_up(
    listen: SocketAddr,
    engine: Arc<WorkspaceEngine>,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(listen).await?;
    let app = build_local_up_router(engine)
        .layer(CompressionLayer::new())
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http());
    axum::serve(listener, app).await?;
    Ok(())
}

pub fn build_local_up_router(engine: Arc<WorkspaceEngine>) -> Router {
    Router::new()
        .route(
            "/healthz",
            get(|| async { axum::Json(json!({"status": "ok"})) }),
        )
        .route(
            "/mcp",
            post(local_mcp_post)
                .get(mcp_get_disallowed)
                .delete(mcp_delete),
        )
        .with_state(engine)
}

async fn local_mcp_post(
    State(engine): State<Arc<WorkspaceEngine>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let tools = engine.tools();
    handle_mcp_jsonrpc(&headers, &body, &tools, |tool, args| {
        let engine = Arc::clone(&engine);
        Box::pin(async move { Ok(engine.call(&tool, args).await) })
    })
    .await
    .response
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;

    use mcptun_protocol::Capabilities;
    use serde_json::{Value, json};
    use tokio::net::TcpListener;
    use uuid::Uuid;

    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-up-{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn local_up_serves_mcp_2025_11_25_and_executes_tools() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let ws = TempDir::new("local");
        fs::write(ws.0.join("hello.txt"), "hello world\n").unwrap();
        let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, build_local_up_router(engine)).await;
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = format!("http://{addr}/mcp");

        // Supported version 2025-11-25 succeeds.
        let init_ok = client
            .post(&url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-11-25" }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(init_ok.status(), 200);
        assert!(init_ok.headers().contains_key("mcp-session-id"));
        assert_eq!(
            init_ok
                .headers()
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok()),
            Some("2025-11-25")
        );
        let init_json: Value = init_ok.json().await.unwrap();
        assert_eq!(init_json["result"]["protocolVersion"], "2025-11-25");

        // Unsupported version 2026-07-28 negotiates back to 2025-11-25.
        let init_2026 = client
            .post(&url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": { "protocolVersion": "2026-07-28" }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            init_2026
                .headers()
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok()),
            Some("2025-11-25")
        );
        let init_2026_json: Value = init_2026.json().await.unwrap();
        assert_eq!(init_2026_json["result"]["protocolVersion"], "2025-11-25");
        assert_ne!(init_2026_json["result"]["protocolVersion"], "2026-07-28");

        // Omitted MCP-Protocol-Version on post-initialize requests defaults to 2025-03-26 per MCP HTTP transport spec.
        let omitted_ver_list = client
            .post(&url)
            .json(&json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }))
            .send()
            .await
            .unwrap();
        assert_eq!(omitted_ver_list.status(), 200);
        assert_eq!(
            omitted_ver_list
                .headers()
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok()),
            Some("2025-03-26")
        );

        // tools/list returns read-only catalog when MCP-Protocol-Version is valid.
        let list_resp = client
            .post(&url)
            .header("mcp-protocol-version", "2025-11-25")
            .json(&json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }))
            .send()
            .await
            .unwrap();
        assert_eq!(list_resp.status(), 200);
        assert_eq!(
            list_resp
                .headers()
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok()),
            Some("2025-11-25")
        );
        let list_json: Value = list_resp.json().await.unwrap();
        let names: Vec<&str> = list_json["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&"list_dir"));
        assert!(!names.contains(&"edit_files"));
        assert!(!names.contains(&"run_command"));

        // tools/call list_dir succeeds.
        let call_resp = client
            .post(&url)
            .header("mcp-protocol-version", "2025-11-25")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "list_dir", "arguments": {} }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(call_resp.status(), 200);
        let call_json: Value = call_resp.json().await.unwrap();
        assert_eq!(call_json["result"]["isError"], false);
        let text = call_json["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("hello.txt"), "text={text}");

        // Valid notification succeeds with 202; unsupported header on notification returns 400.
        let notif_ok = client
            .post(&url)
            .header("mcp-protocol-version", "2025-11-25")
            .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .send()
            .await
            .unwrap();
        assert_eq!(notif_ok.status(), 202);

        let notif_bad = client
            .post(&url)
            .header("mcp-protocol-version", "2026-07-28")
            .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .send()
            .await
            .unwrap();
        assert_eq!(notif_bad.status(), 400);

        // Post-initialize requests with unsupported or invalid MCP-Protocol-Version must return HTTP 400.
        for (req_id, method, params, bad_ver) in [
            (5, "tools/list", json!(null), "2026-07-28"),
            (
                6,
                "tools/call",
                json!({ "name": "list_dir", "arguments": {} }),
                "2026-07-28",
            ),
            (
                7,
                "tools/call",
                json!({ "name": "list_dir", "arguments": {} }),
                "invalid",
            ),
        ] {
            let mut body = json!({ "jsonrpc": "2.0", "id": req_id, "method": method });
            if !params.is_null() {
                body["params"] = params;
            }
            let bad_resp = client
                .post(&url)
                .header("mcp-protocol-version", bad_ver)
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(
                bad_resp.status(),
                400,
                "expected 400 for {method} with {bad_ver}"
            );
            assert!(bad_resp.headers().get("mcp-protocol-version").is_none());
            let err_json: Value = bad_resp.json().await.unwrap();
            assert_eq!(err_json["error"]["code"], -32600);
        }

        // Calling an unpublished tool must return JSON-RPC -32602 without executing.
        let unpub_resp = client
            .post(&url)
            .header("mcp-protocol-version", "2025-11-25")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": { "name": "edit_files", "arguments": {} }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(unpub_resp.status(), 200);
        let unpub_json: Value = unpub_resp.json().await.unwrap();
        assert_eq!(unpub_json["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn local_up_degrades_exec_on_unmaskable_sensitive_entry() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let ws = TempDir::new("local-degraded");
        fs::write(ws.0.join("Makefile"), "test:\n\t@echo ok\n").unwrap();
        fs::create_dir_all(ws.0.join(".env")).unwrap();

        let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_exec()).unwrap());
        assert!(!engine.capabilities().exec);
        assert!(engine.capability_resolution().is_degraded());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, build_local_up_router(engine)).await;
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = format!("http://{addr}/mcp");

        let list_resp = client
            .post(&url)
            .header("mcp-protocol-version", "2025-11-25")
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        assert!(!tools.iter().any(|t| t["name"] == "run_command"));
        assert!(!tools.iter().any(|t| t["name"] == "jobs"));
        let checks = tools.iter().find(|t| t["name"] == "checks").unwrap();
        assert!(
            checks["description"]
                .as_str()
                .unwrap()
                .contains("\"run\" disabled")
        );

        let disc = client
            .post(&url)
            .header("mcp-protocol-version", "2025-11-25")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "checks", "arguments": { "action": "discover" } }
            }))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        assert_eq!(disc["result"]["isError"], false);

        let denied_check = client
            .post(&url)
            .header("mcp-protocol-version", "2025-11-25")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "checks", "arguments": { "action": "run", "id": "make:test" } }
            }))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        assert_eq!(denied_check["result"]["isError"], true);

        let hidden_run = client
            .post(&url)
            .header("mcp-protocol-version", "2025-11-25")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "run_command", "arguments": { "action": "run", "program": "echo", "args": ["hi"] } }
            }))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        assert_eq!(hidden_run["error"]["code"], -32602);
    }
}
