use super::support::agent::{MockAgent, Registration};
use std::time::Duration;

use mcptun_protocol::Capabilities;
use serde_json::{Value, json};

use super::support::{
    admin_status, assert_tool_ok, call_tool, local_client, start_relay, tool_text, wait_status,
};

#[tokio::test]
async fn protocol_mismatches_and_corrupt_frames_fail_fast() {
    use futures_util::{SinkExt, StreamExt};
    use mcptun_protocol::{
        AgentMessage, ProbeResult, RelayMessage, ToolDefinition, ToolErrorCode, ToolOutcome,
        WorkspaceRegistration,
    };
    use tokio_tungstenite::tungstenite::Message;

    let (state, public_base, admin_base) = start_relay("err-admin", None).await;
    let pair = state.mint_pair_token().await.unwrap();
    let agent = MockAgent::connect(
        &public_base,
        "bad-agent",
        Registration::Pair(pair.pair_token),
        vec![WorkspaceRegistration {
            extensions: Default::default(),
            agent_workspace_id: "ws".into(),
            scope_id: "scope_ws".into(),
            admission: Default::default(),
            name: "ws".into(),
            root_label: "/tmp/ws".into(),
            root_fingerprint: "fp".into(),
            capabilities: Capabilities::read_only(),
            tools: vec![ToolDefinition {
                name: "ping_tool".into(),
                description: "Ping".into(),
                input_schema: json!({ "type": "object" }),
                annotations: Value::Null,
                extra: Default::default(),
            }],
        }],
    )
    .await;
    let tok = agent.mount("ws").mcp_token.clone().unwrap();
    let mut ws = agent.socket;

    let agent_task = tokio::spawn(async move {
        let mut step = 0usize;
        while let Some(Ok(Message::Text(t))) = ws.next().await {
            if let Ok(RelayMessage::InvokeTool {
                request_id,
                scope_id,
                workspace_id,
                ..
            }) = serde_json::from_str(&t)
            {
                step += 1;
                match step {
                    // 1: Wrong response type (ProbeResult instead of ToolResult)
                    1 => {
                        let bad = AgentMessage::ProbeResult {
                            request_id,
                            scope_id,
                            workspace_id,
                            result: ProbeResult::Ok {
                                sandbox: "wrong-type".into(),
                            },
                        };
                        ws.send(Message::Text(serde_json::to_string(&bad).unwrap().into()))
                            .await
                            .unwrap();
                    }
                    // 2: Wrong workspace_id
                    2 => {
                        let bad = AgentMessage::ToolResult {
                            request_id,
                            scope_id,
                            workspace_id: "other-ws".into(),
                            outcome: ToolOutcome::text("no".into()),
                        };
                        ws.send(Message::Text(serde_json::to_string(&bad).unwrap().into()))
                            .await
                            .unwrap();
                    }
                    // 3: Corrupt JSON with recoverable request_id -> fails single call, keeps WS alive
                    3 => {
                        let bad = format!(
                            r#"{{"type":"tool_result","request_id":"{request_id}","workspace_id":"ws","outcome":{{"kind":"bogus"}}}}"#
                        );
                        ws.send(Message::Text(bad.into())).await.unwrap();
                    }
                    // 4: OutputTooLarge ToolOutcome -> MCP isError: true, audit error, WS stays alive
                    4 => {
                        let too_big = AgentMessage::ToolResult {
                            request_id,
                            scope_id,
                            workspace_id,
                            outcome: ToolOutcome::Rejected {
                                status: ToolErrorCode::OutputTooLarge,
                                message: "tool output exceeded 1048576-byte frame limit".into(),
                            },
                        };
                        ws.send(Message::Text(
                            serde_json::to_string(&too_big).unwrap().into(),
                        ))
                        .await
                        .unwrap();
                    }
                    // 5: Healthy call succeeds on same connection
                    5 => {
                        let ok = AgentMessage::ToolResult {
                            request_id,
                            scope_id,
                            workspace_id,
                            outcome: ToolOutcome::text("still alive".into()),
                        };
                        ws.send(Message::Text(serde_json::to_string(&ok).unwrap().into()))
                            .await
                            .unwrap();
                    }
                    6 => {
                        let stale = AgentMessage::ToolResult {
                            request_id,
                            workspace_id,
                            scope_id: "stale".into(),
                            outcome: ToolOutcome::text("not for this scope".into()),
                        };
                        ws.send(Message::Text(serde_json::to_string(&stale).unwrap().into()))
                            .await
                            .unwrap();
                    }
                    // Unrecoverable corrupt JSON without request_id -> closes connection & drains waiter
                    _ => {
                        ws.send(Message::Text("{not-json".into())).await.unwrap();
                    }
                }
            }
        }
    });

    let client = local_client();
    for expected_fail_round in 1..=3 {
        let resp = tokio::time::timeout(
            Duration::from_secs(3),
            call_tool(&client, &public_base, "ws", &tok, "ping_tool", json!({})),
        )
        .await
        .expect("must fail fast without waiting for 75s timeout");
        assert_eq!(
            resp["error"]["code"], -32002,
            "round {expected_fail_round}: {resp}"
        );
    }

    let oversized_res = tokio::time::timeout(
        Duration::from_secs(3),
        call_tool(&client, &public_base, "ws", &tok, "ping_tool", json!({})),
    )
    .await
    .unwrap();
    assert_eq!(oversized_res["result"]["isError"], true);
    assert!(tool_text(&oversized_res).contains("frame limit"));
    let err_snap = admin_status(&client, &admin_base, "err-admin").await;
    assert!(
        err_snap
            .audit_log
            .iter()
            .any(|ev| ev.workspace_id == "ws" && ev.tool == "ping_tool" && ev.outcome == "error")
    );

    let ok_resp = tokio::time::timeout(
        Duration::from_secs(3),
        call_tool(&client, &public_base, "ws", &tok, "ping_tool", json!({})),
    )
    .await
    .unwrap();
    assert_tool_ok(&ok_resp);
    assert_eq!(tool_text(&ok_resp), "still alive");

    let wrong_scope = call_tool(&client, &public_base, "ws", &tok, "ping_tool", json!({})).await;
    assert_eq!(wrong_scope["error"]["code"], -32002);
    assert!(!wrong_scope.to_string().contains("not for this scope"));

    let fatal_resp = tokio::time::timeout(
        Duration::from_secs(3),
        call_tool(&client, &public_base, "ws", &tok, "ping_tool", json!({})),
    )
    .await
    .unwrap();
    assert_eq!(fatal_resp["error"]["code"], -32002);

    let snap = wait_status(&client, &admin_base, "err-admin", |s| s.online_devices == 0).await;
    assert_eq!(snap.online_devices, 0);
    assert_eq!(state.pending_call_count(), 0);
    agent_task.abort();
}

#[tokio::test]
async fn obsolete_hello_is_rejected_before_pair_consumption_and_offline_revocation_is_explicit() {
    use futures_util::{SinkExt, StreamExt};
    use mcptun_protocol::{PROTOCOL_VERSION, RelayMessage, WorkspaceRegistration};
    use tokio_tungstenite::{connect_async, tungstenite::Message};
    let (state, base, _) = start_relay("wire", None).await;
    let pair = state.mint_pair_token().await.unwrap();
    let endpoint = base.replacen("http://", "ws://", 1) + "/agent/ws";
    let hello = |payload: Value| {
        let endpoint = endpoint.clone();
        async move {
            let (mut socket, _) = connect_async(&endpoint).await.unwrap();
            socket
                .send(Message::Text(payload.to_string().into()))
                .await
                .unwrap();
            let frame = socket.next().await.unwrap().unwrap().into_text().unwrap();
            serde_json::from_str::<RelayMessage>(&frame).unwrap()
        }
    };
    let old = hello(
        json!({"type":"hello","protocol_version":2,"pair_token":pair.pair_token,
        "workspaces":[{"agent_workspace_id":"ws"}]}),
    )
    .await;
    assert!(
        matches!(old, RelayMessage::Rejected { reason } if reason.contains("Upgrade Relay and Agent together"))
    );
    let ws = WorkspaceRegistration {
        extensions: Default::default(),
        agent_workspace_id: "ws".into(),
        name: "ws".into(),
        root_label: "/tmp".into(),
        root_fingerprint: "fp".into(),
        admission: Default::default(),
        scope_id: "scope_ws".into(),
        capabilities: Capabilities::read_only(),
        tools: vec![],
    };
    let previous = hello(json!({
        "type": "hello", "protocol_version": 3, "pair_token": pair.pair_token,
        "agent_version": "test", "device_name": "dev", "workspaces": [ws]
    }))
    .await;
    assert!(matches!(
        previous,
        RelayMessage::Rejected { reason } if reason == mcptun_protocol::version_mismatch(3)
    ));
    let first = MockAgent::connect(
        &base,
        "dev",
        Registration::Pair(pair.pair_token),
        vec![ws.clone()],
    )
    .await;
    let mut socket = first.socket;
    let second = MockAgent::connect(
        &base,
        "dev",
        Registration::Reconnect(first.device_token.clone()),
        vec![ws.clone()],
    )
    .await;
    let old_exit = socket.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(
        matches!(serde_json::from_str(&old_exit).unwrap(), RelayMessage::Superseded { retired_scopes } if retired_scopes.is_empty())
    );
    drop(second.socket);
    tokio::time::timeout(Duration::from_secs(2), async {
        while state.status_snapshot().await.online_devices != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(state.revoke_device(&first.device_id).await.unwrap());
    let reconnect = |token: &str| {
        hello(
            json!({"type":"hello","protocol_version":PROTOCOL_VERSION,"device_token":token,
        "agent_version":"test","device_name":"dev","workspaces":[ws]}),
        )
    };
    assert!(matches!(
        reconnect("invalid").await,
        RelayMessage::Rejected { .. }
    ));
    assert!(matches!(
        reconnect(&first.device_token).await,
        RelayMessage::Revoked { .. }
    ));
}
