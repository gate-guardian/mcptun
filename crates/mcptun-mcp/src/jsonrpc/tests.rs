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
        let out = handle_mcp_jsonrpc(&HeaderMap::new(), &body, &sample_tools(), |_, _| async {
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
    for &version in crate::mcp::SUPPORTED_MCP_VERSIONS {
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
        let resp = handle_mcp_jsonrpc(&HeaderMap::new(), body, &[], |_, _| async {
            unreachable!()
        })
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
        |_, _| async { unreachable!("list must not invoke tools") },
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
                async { Ok(ToolOutcome::text("no".into())) }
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

    let ok_out = handle_mcp_jsonrpc(&headers, call_body, &tools, |_, _| async {
        Ok(ToolOutcome::text("all clear".into()))
    })
    .await;
    let ok_json = read_body_json(ok_out.response).await;
    assert_eq!(ok_json["result"]["isError"], false);
    assert_eq!(ok_json["result"]["content"][0]["text"], "all clear");

    let err_out = handle_mcp_jsonrpc(&headers, call_body, &tools, |_, _| async {
        Ok(ToolOutcome::Rejected {
            status: ToolErrorCode::PermissionDenied,
            message: "denied".into(),
        })
    })
    .await;
    let err_json = read_body_json(err_out.response).await;
    assert_eq!(err_json["result"]["isError"], true);
    assert_eq!(err_json["result"]["content"][0]["text"], "denied");

    let xport_out = handle_mcp_jsonrpc(&headers, call_body, &tools, |_, _| async {
        Err("agent offline".into())
    })
    .await;
    let xport_json = read_body_json(xport_out.response).await;
    assert_eq!(xport_json["error"]["code"], -32002);
}
