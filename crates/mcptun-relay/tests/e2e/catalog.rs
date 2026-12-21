use super::support::agent::{MockAgent, Registration};
use std::sync::Arc;

use mcptun_protocol::Capabilities;
use serde_json::{Value, json};

use super::support::{
    admin_status, assert_tool_ok, call_tool, local_client, mcp_json, mcp_url, start_relay,
    tool_text,
};

#[tokio::test]
async fn custom_diagnostics_tool_and_unknown_tool_catalog_gate() {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures_util::{SinkExt, StreamExt};
    use mcptun_protocol::{
        AgentMessage, MAX_FRAME_BYTES, ProbeResult, RelayMessage, ToolDefinition, ToolOutcome,
        WorkspaceRegistration,
    };
    use tokio_tungstenite::tungstenite::Message;

    let (state, public_base, admin_base) = start_relay("diag-admin", None).await;
    let pair = state.mint_pair_token().await.unwrap();

    let mut extra = BTreeMap::new();
    extra.insert("title".into(), json!("Custom Diagnostics"));
    extra.insert(
        "icons".into(),
        json!([{ "src": "https://example.com/diag.svg" }]),
    );
    let diag_def = ToolDefinition {
        name: "diagnostics".into(),
        description: "Agent-defined diagnostics tool".into(),
        input_schema: json!({ "type": "object", "additionalProperties": false }),
        annotations: json!({ "readOnlyHint": true }),
        extra,
    };
    let agent = MockAgent::connect(
        &public_base,
        "mock-diag",
        Registration::Pair(pair.pair_token),
        vec![WorkspaceRegistration {
            extensions: Default::default(),
            agent_workspace_id: "diag".into(),
            scope_id: "scope_diag".into(),
            admission: Default::default(),
            name: "diag".into(),
            root_label: "/tmp/diag".into(),
            root_fingerprint: "fp-diag".into(),
            capabilities: Capabilities::read_only(),
            tools: vec![diag_def],
        }],
    )
    .await;
    let mcp_tok = agent.mount("diag").mcp_token.clone().unwrap();
    let mut ws = agent.socket;

    let invoke_count = Arc::new(AtomicUsize::new(0));
    let invoke_count_bg = Arc::clone(&invoke_count);
    let probe_count = Arc::new(AtomicUsize::new(0));
    let probe_count_bg = Arc::clone(&probe_count);
    let agent_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws.next().await {
            let Message::Text(txt) = msg else {
                continue;
            };
            match serde_json::from_str::<RelayMessage>(&txt).unwrap() {
                RelayMessage::InvokeTool {
                    request_id,
                    scope_id,
                    workspace_id,
                    tool,
                    ..
                } => {
                    invoke_count_bg.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(tool, "diagnostics");
                    let reply = AgentMessage::ToolResult {
                        request_id,
                        scope_id,
                        workspace_id,
                        outcome: ToolOutcome::text("diag: all checks green".into()),
                    };
                    ws.send(Message::Text(serde_json::to_string(&reply).unwrap().into()))
                        .await
                        .unwrap();
                }
                RelayMessage::ProbeWorkspace {
                    request_id,
                    scope_id,
                    workspace_id,
                    ..
                } => {
                    let round = probe_count_bg.fetch_add(1, Ordering::SeqCst) + 1;
                    let result = if round == 1 {
                        ProbeResult::Ok {
                            sandbox: "mock-sandbox".into(),
                        }
                    } else {
                        ProbeResult::Err {
                            message: "root directory unreadable".into(),
                        }
                    };
                    let reply = AgentMessage::ProbeResult {
                        request_id,
                        scope_id,
                        workspace_id,
                        result,
                    };
                    ws.send(Message::Text(serde_json::to_string(&reply).unwrap().into()))
                        .await
                        .unwrap();
                }
                _ => {}
            }
        }
    });

    let client = local_client();
    let list = mcp_json(
        &client,
        &mcp_url(&public_base, "diag"),
        &mcp_tok,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .await;
    let listed = &list["result"]["tools"][0];
    assert_eq!(listed["name"], "diagnostics");
    assert_eq!(listed["title"], "Custom Diagnostics");
    assert!(listed["icons"].is_array());

    let ok_call = call_tool(
        &client,
        &public_base,
        "diag",
        &mcp_tok,
        "diagnostics",
        json!({}),
    )
    .await;
    assert_tool_ok(&ok_call);
    assert_eq!(tool_text(&ok_call), "diag: all checks green");
    assert_eq!(invoke_count.load(Ordering::SeqCst), 1);

    // Calling an unknown tool returns -32602, logs Relay refusal audit, and emits ZERO InvokeTool frames.
    let unknown_call = call_tool(
        &client,
        &public_base,
        "diag",
        &mcp_tok,
        "never_registered",
        json!({}),
    )
    .await;
    assert_eq!(unknown_call["error"]["code"], -32602);
    assert_eq!(invoke_count.load(Ordering::SeqCst), 1);
    assert_eq!(state.pending_call_count(), 0);

    // Oversized InvokeTool (> 1 MiB) is rejected before sending over WSS and leaves zero waiters.
    let huge_call = call_tool(
        &client,
        &public_base,
        "diag",
        &mcp_tok,
        "diagnostics",
        json!({ "blob": "z".repeat(MAX_FRAME_BYTES) }),
    )
    .await;
    assert_eq!(huge_call["error"]["code"], -32002);
    assert_eq!(invoke_count.load(Ordering::SeqCst), 1);
    assert_eq!(state.pending_call_count(), 0);

    let raw_status: Value = client
        .get(format!("{admin_base}/api/admin/status"))
        .bearer_auth("diag-admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(raw_status["workspaces"][0]["tool_count"], 1);
    assert!(raw_status["workspaces"][0].get("tools").is_none());

    let snap = admin_status(&client, &admin_base, "diag-admin").await;
    assert!(snap.audit_log.iter().any(|ev| {
        ev.workspace_id == "diag" && ev.tool == "never_registered" && ev.outcome == "denied"
    }));

    let probe_res: Value = client
        .post(format!("{admin_base}/api/admin/test-mcp/diag"))
        .bearer_auth("diag-admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(probe_res["probe"]["ok"], true);
    assert_eq!(probe_res["probe"]["sandbox"], "mock-sandbox");
    assert_eq!(probe_res["tools"][0]["name"], "diagnostics");

    let probe_err_resp = client
        .post(format!("{admin_base}/api/admin/test-mcp/diag"))
        .bearer_auth("diag-admin")
        .send()
        .await
        .unwrap();
    assert_eq!(probe_err_resp.status(), 502);
    let probe_err_json: Value = probe_err_resp.json().await.unwrap();
    assert_eq!(probe_err_json["probe"]["ok"], false);
    assert_eq!(
        probe_err_json["probe"]["error"],
        "root directory unreadable"
    );
    assert_eq!(state.pending_call_count(), 0);

    agent_task.abort();
}
