use std::future::Future;

use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use mcptun_protocol::{ContentBlock, ToolDefinition, ToolOutcome};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::mcp::{
    JsonRpcRequest, JsonRpcResponse, negotiate_protocol_version, validate_protocol_version,
};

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

pub async fn handle_mcp_jsonrpc<F, Fut>(
    headers: &HeaderMap,
    body: &str,
    tools: &[ToolDefinition],
    invoke_fn: F,
) -> McpHttpOutcome
where
    F: FnOnce(String, Value) -> Fut,
    Fut: Future<Output = Result<ToolOutcome, String>> + Send,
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
        "tools/list" => McpHttpOutcome::ok(json_rpc_ok(req_id, json!({ "tools": tools }), proto)),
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
mod tests;
