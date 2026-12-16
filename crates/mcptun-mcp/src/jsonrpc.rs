use std::future::Future;
use std::pin::Pin;

use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use mcptun_protocol::{ToolDefinition, ToolOutcome};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::mcp::{
    JsonRpcRequest, JsonRpcResponse, negotiate_protocol_version, validate_protocol_version,
};

pub type ToolResultFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ToolOutcome, String>> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpRejection {
    UnknownTool { tool: String },
}

pub struct McpHttpOutcome {
    pub response: Response,
    pub rejection: Option<McpRejection>,
}

impl McpHttpOutcome {
    fn ok(response: Response) -> Self {
        Self {
            response,
            rejection: None,
        }
    }
}

pub async fn mcp_get_disallowed() -> (StatusCode, &'static str) {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        "Streamable HTTP POST /mcp only",
    )
}

pub async fn mcp_delete() -> StatusCode {
    StatusCode::NO_CONTENT
}

pub async fn handle_mcp_jsonrpc<F>(
    headers: &HeaderMap,
    body: &str,
    tools: &[ToolDefinition],
    invoke_fn: F,
) -> McpHttpOutcome
where
    F: FnOnce(String, Value) -> ToolResultFuture<'static>,
{
    let req: JsonRpcRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(err) => {
            let resp = JsonRpcResponse::err(None, -32700, format!("parse error: {err}"), None);
            return McpHttpOutcome::ok((StatusCode::BAD_REQUEST, axum::Json(resp)).into_response());
        }
    };

    if req.jsonrpc != "2.0" {
        let resp = JsonRpcResponse::err(req.id, -32600, "jsonrpc must be '2.0'", None);
        return McpHttpOutcome::ok((StatusCode::BAD_REQUEST, axum::Json(resp)).into_response());
    }

    if req.method == "initialize" && req.id.is_some() {
        let header_proto = extract_protocol_version_header(headers).ok().flatten();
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

        let mut resp = (
            StatusCode::OK,
            axum::Json(JsonRpcResponse::ok(req.id, result)),
        )
            .into_response();
        if let Ok(val) = HeaderValue::from_str(&session_id) {
            resp.headers_mut().insert("mcp-session-id", val);
        }
        if let Ok(val) = HeaderValue::from_str(negotiated) {
            resp.headers_mut().insert("mcp-protocol-version", val);
        }
        return McpHttpOutcome::ok(resp);
    }

    let header_proto = match extract_protocol_version_header(headers) {
        Ok(v) => v,
        Err(msg) => {
            let resp = JsonRpcResponse::err(req.id, -32600, msg, None);
            return McpHttpOutcome::ok((StatusCode::BAD_REQUEST, axum::Json(resp)).into_response());
        }
    };
    let proto = match validate_protocol_version(header_proto) {
        Ok(v) => v,
        Err(msg) => {
            let resp = JsonRpcResponse::err(req.id, -32600, msg, None);
            return McpHttpOutcome::ok((StatusCode::BAD_REQUEST, axum::Json(resp)).into_response());
        }
    };

    // Notification (no id) -> 202 Accepted
    if req.id.is_none() || req.method.starts_with("notifications/") {
        return McpHttpOutcome::ok(StatusCode::ACCEPTED.into_response());
    }

    let req_id = req.id.clone();

    match req.method.as_str() {
        "ping" => McpHttpOutcome::ok(json_rpc_ok(req_id, json!({}), proto)),
        "tools/list" => McpHttpOutcome::ok(json_rpc_ok(req_id, json!({ "tools": tools }), proto)),
        "tools/call" => {
            let Some(params) = req.params else {
                return McpHttpOutcome::ok(json_rpc_err(req_id, -32602, "missing params", proto));
            };
            let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                return McpHttpOutcome::ok(json_rpc_err(
                    req_id,
                    -32602,
                    "missing tool name",
                    proto,
                ));
            };
            if !tools.iter().any(|t| t.name == tool_name) {
                return McpHttpOutcome {
                    response: json_rpc_err(
                        req_id,
                        -32602,
                        format!(
                            "Unknown tool '{tool_name}'; call tools/list to inspect available tools"
                        ),
                        proto,
                    ),
                    rejection: Some(McpRejection::UnknownTool {
                        tool: tool_name.to_string(),
                    }),
                };
            }
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            let resp = match invoke_fn(tool_name.to_string(), args).await {
                Ok(ToolOutcome::Ok { text }) => {
                    let mcp_res = json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": false
                    });
                    json_rpc_ok(req_id, mcp_res, proto)
                }
                Ok(ToolOutcome::Err { status: _, message }) => {
                    let mcp_res = json!({
                        "content": [{ "type": "text", "text": message }],
                        "isError": true
                    });
                    json_rpc_ok(req_id, mcp_res, proto)
                }
                Err(transport_err) => json_rpc_err(req_id, -32002, transport_err, proto),
            };
            McpHttpOutcome::ok(resp)
        }
        other => McpHttpOutcome::ok(json_rpc_err(
            req_id,
            -32601,
            format!("method not found: {other}"),
            proto,
        )),
    }
}

fn extract_protocol_version_header(headers: &HeaderMap) -> Result<Option<&str>, String> {
    let mut values = headers.get_all("mcp-protocol-version").iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err("duplicate MCP-Protocol-Version header".into());
    }
    first
        .to_str()
        .map(Some)
        .map_err(|_| "invalid non-UTF-8 MCP-Protocol-Version header".into())
}

fn json_rpc_ok(id: Option<Value>, result: Value, proto: &'static str) -> Response {
    let mut resp = (StatusCode::OK, axum::Json(JsonRpcResponse::ok(id, result))).into_response();
    if let Ok(val) = HeaderValue::from_str(proto) {
        resp.headers_mut().insert("mcp-protocol-version", val);
    }
    resp
}

fn json_rpc_err(
    id: Option<Value>,
    code: i64,
    message: impl Into<String>,
    proto: &'static str,
) -> Response {
    let mut resp = (
        StatusCode::OK,
        axum::Json(JsonRpcResponse::err(id, code, message, None)),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(proto) {
        resp.headers_mut().insert("mcp-protocol-version", val);
    }
    resp
}

pub fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    let auth = headers.get("authorization")?.to_str().ok()?;
    let rest = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))?;
    Some(rest.trim().to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::body::to_bytes;
    use axum::http::HeaderMap;
    use mcptun_protocol::{ToolDefinition, ToolErrorCode, ToolOutcome};
    use serde_json::json;

    use super::{McpRejection, handle_mcp_jsonrpc};

    fn sample_tools() -> Vec<ToolDefinition> {
        let mut extra = BTreeMap::new();
        extra.insert("title".into(), json!("Diagnostics Tool"));
        extra.insert(
            "icons".into(),
            json!([{ "src": "https://example.com/icon.png" }]),
        );
        vec![ToolDefinition {
            name: "diagnostics".into(),
            description: "Inspect runtime".into(),
            input_schema: json!({ "type": "object", "additionalProperties": false }),
            annotations: json!({ "readOnlyHint": true }),
            extra,
        }]
    }

    async fn read_body_json(resp: axum::response::Response) -> serde_json::Value {
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn lists_tools_with_extra_metadata_and_rejects_unknown_tools() {
        let tools = sample_tools();
        let headers = HeaderMap::new();

        let list_out = handle_mcp_jsonrpc(
            &headers,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            &tools,
            |_, _| Box::pin(async { unreachable!("list must not invoke tools") }),
        )
        .await;
        assert!(list_out.rejection.is_none());
        let list_json = read_body_json(list_out.response).await;
        assert_eq!(list_json["result"]["tools"][0]["name"], "diagnostics");
        assert_eq!(list_json["result"]["tools"][0]["title"], "Diagnostics Tool");
        assert!(list_json["result"]["tools"][0]["icons"].is_array());

        let invoked = Arc::new(AtomicUsize::new(0));
        let invoked_clone = Arc::clone(&invoked);
        let unknown_out = handle_mcp_jsonrpc(
            &headers,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"not_registered","arguments":{}}}"#,
            &tools,
            move |_, _| {
                invoked_clone.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(ToolOutcome::Ok { text: "no".into() }) })
            },
        )
        .await;
        assert_eq!(invoked.load(Ordering::SeqCst), 0);
        assert_eq!(
            unknown_out.rejection,
            Some(McpRejection::UnknownTool {
                tool: "not_registered".into()
            })
        );
        let err_json = read_body_json(unknown_out.response).await;
        assert_eq!(err_json["error"]["code"], -32602);
        assert!(
            err_json["error"]["message"]
                .as_str()
                .unwrap()
                .contains("tools/list")
        );
    }

    #[tokio::test]
    async fn maps_tool_outcome_and_transport_errors() {
        let tools = sample_tools();
        let headers = HeaderMap::new();
        let call_body = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"diagnostics","arguments":{}}}"#;

        let ok_out = handle_mcp_jsonrpc(&headers, call_body, &tools, |_, _| {
            Box::pin(async {
                Ok(ToolOutcome::Ok {
                    text: "all clear".into(),
                })
            })
        })
        .await;
        let ok_json = read_body_json(ok_out.response).await;
        assert_eq!(ok_json["result"]["isError"], false);
        assert_eq!(ok_json["result"]["content"][0]["text"], "all clear");

        let err_out = handle_mcp_jsonrpc(&headers, call_body, &tools, |_, _| {
            Box::pin(async {
                Ok(ToolOutcome::Err {
                    status: ToolErrorCode::PermissionDenied,
                    message: "denied".into(),
                })
            })
        })
        .await;
        let err_json = read_body_json(err_out.response).await;
        assert_eq!(err_json["result"]["isError"], true);
        assert_eq!(err_json["result"]["content"][0]["text"], "denied");

        let xport_out = handle_mcp_jsonrpc(&headers, call_body, &tools, |_, _| {
            Box::pin(async { Err("agent offline".into()) })
        })
        .await;
        let xport_json = read_body_json(xport_out.response).await;
        assert_eq!(xport_json["error"]["code"], -32002);
    }
}
