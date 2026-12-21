use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use mcptun_engine::WorkspaceEngine;
use mcptun_mcp::{
    extract_bearer, handle_mcp_jsonrpc, listener_origin_allowed, mcp_delete, mcp_get_disallowed,
};
use mcptun_relay::state::constant_time_eq_bytes;
use serde_json::json;
use tokio::net::TcpListener;
use tower_http::compression::CompressionLayer;
use tower_http::trace::TraceLayer;

/// Serve a local `WorkspaceEngine` over Streamable HTTP MCP on a loopback listener.
pub async fn serve_local_up(
    listener: TcpListener,
    engine: Arc<WorkspaceEngine>,
    token: String,
) -> anyhow::Result<()> {
    let app = build_local_up_router(Arc::clone(&engine), listener.local_addr()?, token)
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http());
    let stop = Arc::clone(&engine);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            crate::shutdown_signal().await;
            stop.stop();
        })
        .await?;
    engine.drain().await;
    Ok(())
}

struct LocalAccess {
    listen: SocketAddr,
    token: String,
}

async fn authorize(State(access): State<Arc<LocalAccess>>, req: Request, next: Next) -> Response {
    if !listener_origin_allowed(req.headers(), access.listen) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !extract_bearer(req.headers())
        .is_some_and(|t| constant_time_eq_bytes(t.as_bytes(), access.token.as_bytes()))
    {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response();
    }
    next.run(req).await
}

fn build_local_up_router(
    engine: Arc<WorkspaceEngine>,
    listen: SocketAddr,
    token: String,
) -> Router {
    let access = Arc::new(LocalAccess { listen, token });
    Router::new()
        .route(
            "/healthz",
            get(|| async { axum::Json(json!({"status": "ok"})) }),
        )
        .route(
            "/mcp",
            post(local_mcp_post)
                .get(mcp_get_disallowed)
                .delete(mcp_delete)
                .layer(middleware::from_fn_with_state(access, authorize)),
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

    const LOCAL_TOKEN: &str = "local-test";

    fn local_client() -> reqwest::Client {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {LOCAL_TOKEN}").parse().unwrap(),
        );
        reqwest::Client::builder()
            .no_proxy()
            .default_headers(headers)
            .build()
            .unwrap()
    }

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
        let ws = TempDir::new("local");
        fs::write(ws.0.join("hello.txt"), "hello world\n").unwrap();
        let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                build_local_up_router(engine, addr, LOCAL_TOKEN.into()),
            )
            .await;
        });

        let client = local_client();
        let url = format!("http://{addr}/mcp");

        let unauthorized = client
            .post(&url)
            .header(header::AUTHORIZATION, "Bearer invalid")
            .send()
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), 401);
        assert_eq!(unauthorized.headers()[header::WWW_AUTHENTICATE], "Bearer");
        let refused = client
            .post(&url)
            .header(header::ORIGIN, "null")
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), 403);
        assert!(
            !refused
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );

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
        assert!(names.contains(&"list_dirs"));
        assert!(!names.contains(&"change_files"));
        assert!(!names.contains(&"run_command"));

        // tools/call list_dirs succeeds.
        let call_resp = client
            .post(&url)
            .header("mcp-protocol-version", "2025-11-25")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "list_dirs", "arguments": {} }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(call_resp.status(), 200);
        let call_json: Value = call_resp.json().await.unwrap();
        assert_eq!(call_json["result"]["isError"], false);
        assert_eq!(
            call_json["result"]["structuredContent"],
            json!({"phase":"done","status":"ok","dirs":[
                {"path":".","status":"ok","shown":1,"total":1,"truncated":false}
            ]})
        );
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
                json!({ "name": "list_dirs", "arguments": {} }),
                "2026-07-28",
            ),
            (
                7,
                "tools/call",
                json!({ "name": "list_dirs", "arguments": {} }),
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
                "params": { "name": "change_files", "arguments": {} }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(unpub_resp.status(), 200);
        let unpub_json: Value = unpub_resp.json().await.unwrap();
        assert_eq!(unpub_json["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn local_execution_error_and_successful_query_share_the_remote_contract() {
        let ws = TempDir::new("local-execution");
        let net = match mcptun_engine::SandboxBackend::detect() {
            mcptun_engine::SandboxBackend::Bubblewrap { net_isolated, .. } => !net_isolated,
            mcptun_engine::SandboxBackend::Landlock { abi: 3.., .. } => true,
            _ => {
                eprintln!("skipping local execution test (no execution backend)");
                return;
            }
        };
        let caps = Capabilities {
            net,
            ..Capabilities::read_exec()
        };
        let engine = Arc::new(WorkspaceEngine::open(&ws.0, caps).unwrap());
        let call = |name: &str, args: Value, version: &'static str| {
            let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}}).to_string();
            let mut headers = HeaderMap::new();
            headers.insert("mcp-protocol-version", version.parse().unwrap());
            let engine = Arc::clone(&engine);
            async move {
                let response = local_mcp_post(State(engine), headers, body).await;
                let bytes = axum::body::to_bytes(response.into_body(), 16384)
                    .await
                    .unwrap();
                serde_json::from_slice::<Value>(&bytes).unwrap()["result"].take()
            }
        };
        for version in ["2025-11-25", "2025-06-18", "2025-03-26"] {
            let failed = call(
                "run_command",
                json!({"action":"run","program":"false"}),
                version,
            )
            .await;
            assert_eq!(failed["isError"], true);
            assert!(
                failed["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("exit=1")
            );
            if version == "2025-03-26" {
                assert!(failed.get("structuredContent").is_none());
                continue;
            }
            let facts = &failed["structuredContent"];
            assert_eq!(facts["phase"], "done");
            assert_eq!(facts["exit_code"], 1);
            assert_eq!(facts["status"], "failed");
            let get = call(
                "jobs",
                json!({"action":"get","targets":[{"job_id":facts["job_id"]}]}),
                version,
            )
            .await;
            assert_eq!(get["isError"], false);
            assert_eq!(get["structuredContent"]["jobs"][0]["status"], "failed");
        }
    }

    #[tokio::test]
    async fn local_up_degrades_exec_on_unmaskable_sensitive_entry() {
        let ws = TempDir::new("local-degraded");
        fs::create_dir_all(ws.0.join(".env")).unwrap();

        let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_exec()).unwrap());
        assert!(!engine.capabilities().exec);
        assert!(engine.capability_resolution().is_degraded());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                build_local_up_router(engine, addr, LOCAL_TOKEN.into()),
            )
            .await;
        });

        let client = local_client();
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
        let jobs = tools.iter().find(|t| t["name"] == "jobs").unwrap();
        let schema = &jobs["inputSchema"];
        assert!(schema.get("oneOf").is_none(), "{schema}");
        assert_eq!(
            schema["properties"]["action"]["enum"],
            json!(["read_artifact"]),
            "{schema}"
        );
        for (name, arguments) in [
            ("checks", json!({"action":"discover"})),
            (
                "run_command",
                json!({"action":"run","program":"echo","args":["hi"]}),
            ),
        ] {
            assert!(!tools.iter().any(|t| t["name"] == name));
            let denied = client
                .post(&url)
                .header("mcp-protocol-version", "2025-11-25")
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": arguments }
                }))
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap();
            assert_eq!(denied["error"]["code"], -32602, "{denied}");
        }
    }
}
