use std::future::Future;
use std::pin::Pin;

use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use mcptun_protocol::{ContentBlock, ToolDefinition, ToolOutcome};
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
            let (code, reason) = if err.is_data() {
                (-32600, "invalid request")
            } else {
                (-32700, "parse error")
            };
            let resp = JsonRpcResponse::err(None, code, format!("{reason}: {err}"), None);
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
            .and_then(|p| p.protocol_version.as_deref())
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
    if req.id.is_none() {
        return McpHttpOutcome::ok(StatusCode::ACCEPTED.into_response());
    }

    let req_id = req.id.clone();

    match req.method.as_str() {
        "ping" => McpHttpOutcome::ok(json_rpc_ok(req_id, json!({}), proto)),
        "tools/list" => {
            if tools
                .iter()
                .any(|t| crate::schema::needs_flattening(&t.input_schema))
            {
                let mut flattened = tools.to_vec();
                for tool in &mut flattened {
                    crate::schema::flatten_discriminated_schema(&mut tool.input_schema);
                }
                McpHttpOutcome::ok(json_rpc_ok(req_id, json!({ "tools": flattened }), proto))
            } else {
                McpHttpOutcome::ok(json_rpc_ok(req_id, json!({ "tools": tools }), proto))
            }
        }
        "tools/call" => {
            let Some(params) = req.params else {
                return McpHttpOutcome::ok(json_rpc_err(req_id, -32602, "missing params", proto));
            };
            let Some(tool_name) = params.name else {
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
            let resp = match invoke_fn(tool_name, params.arguments).await {
                Ok(outcome) => json_rpc_ok(req_id, tool_result(outcome, proto), proto),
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

fn tool_result(outcome: ToolOutcome, proto: &str) -> Value {
    let modern = proto != "2025-03-26";
    let (is_error, content, facts) = match outcome {
        ToolOutcome::Rejected { status, message } => (
            true,
            vec![ContentBlock::Text { text: message }],
            json!({"phase":"rejected", "error_code":status}),
        ),
        ToolOutcome::Report {
            phase,
            is_error,
            content,
            mut structured,
        } => {
            structured.insert("phase".into(), json!(phase));
            (is_error, content, Value::Object(structured))
        }
    };
    let content: Vec<_> = content
        .into_iter()
        .map(|block| match block {
            ContentBlock::Text { text } => json!({"type":"text", "text":text}),
            ContentBlock::Image { data, mime_type } => {
                json!({"type":"image", "data":data, "mimeType":mime_type})
            }
            ContentBlock::Audio { data, mime_type } => {
                json!({"type":"audio", "data":data, "mimeType":mime_type})
            }
            ContentBlock::ResourceLink {
                uri,
                name,
                mime_type,
            } if modern => {
                json!({"type":"resource_link", "uri":uri, "name":name, "mimeType":mime_type})
            }
            ContentBlock::ResourceLink { uri, name, .. } => {
                json!({"type":"text", "text":format!("{name}: {uri}")})
            }
        })
        .collect();
    let mut result = json!({"isError": is_error});
    result["content"] = Value::Array(content);
    if modern {
        result["structuredContent"] = facts;
    }
    result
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

pub fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let auth = headers.get("authorization")?.to_str().ok()?;
    let (scheme, token) = auth.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("Bearer") && !token.is_empty()).then_some(token)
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

    #[tokio::test]
    async fn ambiguous_action_is_rejected_before_dispatch_in_either_order() {
        for (first, last) in [("cancel", "wait"), ("wait", "cancel")] {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"diagnostics","arguments":{{"action":"{first}","\u0061ction":"{last}"}}}}}}"#
            );
            let out = handle_mcp_jsonrpc(&HeaderMap::new(), &body, &sample_tools(), |_, _| {
                panic!("ambiguous request forwarded")
            })
            .await;
            let body = read_body_json(out.response).await;
            assert_eq!(body["error"]["code"], -32600);
            assert!(
                body["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("action")
            );
        }
    }

    #[test]
    fn versioned_blocks_do_not_duplicate_transcripts() {
        use mcptun_protocol::{ContentBlock, ReportPhase};
        let outcome = ToolOutcome::Report {
            phase: ReportPhase::Done,
            is_error: true,
            structured: [("exit_code".into(), json!(3))].into_iter().collect(),
            content: vec![
                ContentBlock::Text {
                    text: "diagnostic".repeat(100),
                },
                ContentBlock::Image {
                    data: "AA==".into(),
                    mime_type: "image/png".into(),
                },
                ContentBlock::Audio {
                    data: "AA==".into(),
                    mime_type: "audio/wav".into(),
                },
                ContentBlock::ResourceLink {
                    uri: "file:///sample".into(),
                    name: "sample".into(),
                    mime_type: "text/plain".into(),
                },
            ],
        };
        for &version in crate::SUPPORTED_MCP_VERSIONS {
            let result = super::tool_result(outcome.clone(), version);
            assert_eq!(result["isError"], true);
            assert_eq!(result["content"][1]["mimeType"], "image/png");
            assert_eq!(result["content"][2]["type"], "audio");
            if version == "2025-03-26" {
                assert!(result.get("structuredContent").is_none());
                assert_eq!(result["content"][3]["type"], "text");
            } else {
                assert_eq!(
                    result["structuredContent"],
                    json!({"phase":"done","exit_code":3})
                );
                assert_eq!(result["content"][3]["type"], "resource_link");
            }
        }
    }

    #[tokio::test]
    async fn notification_has_no_id_and_invalid_ids_are_request_errors() {
        for (body, status, code) in [
            (r#"{"jsonrpc":"2.0","method":"ping"}"#, 202, None),
            (
                r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
                400,
                Some(-32600),
            ),
            (
                r#"{"jsonrpc":"2.0","id":false,"method":"ping"}"#,
                400,
                Some(-32600),
            ),
            ("{", 400, Some(-32700)),
        ] {
            let resp = handle_mcp_jsonrpc(&HeaderMap::new(), body, &[], |_, _| unreachable!())
                .await
                .response;
            assert_eq!(resp.status(), status);
            if let Some(code) = code {
                let json = read_body_json(resp).await;
                assert_eq!(json["error"]["code"], code);
                assert_eq!(json.get("id"), Some(&serde_json::Value::Null));
            }
        }
    }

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
                Box::pin(async { Ok(ToolOutcome::text("no".into())) })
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
            Box::pin(async { Ok(ToolOutcome::text("all clear".into())) })
        })
        .await;
        let ok_json = read_body_json(ok_out.response).await;
        assert_eq!(ok_json["result"]["isError"], false);
        assert_eq!(ok_json["result"]["content"][0]["text"], "all clear");

        let err_out = handle_mcp_jsonrpc(&headers, call_body, &tools, |_, _| {
            Box::pin(async {
                Ok(ToolOutcome::Rejected {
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
