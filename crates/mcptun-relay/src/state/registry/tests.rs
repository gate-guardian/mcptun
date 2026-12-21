use super::*;
use crate::state::test_state;

fn device(id: &str, conn_id: ConnId) -> DeviceRecord {
    DeviceRecord {
        id: id.to_string(),
        name: id.to_string(),
        agent_version: "0".into(),
        token_hash: String::new(),
        online: true,
        revoked: false,
        active_conn_id: Some(conn_id),
        connected_at: Utc::now(),
        last_seen: Utc::now(),
        mount_ids: Vec::new(),
        tx: None,
        shutdown_tx: None,
    }
}

fn sample_reg(id: &str) -> WorkspaceRegistration {
    WorkspaceRegistration {
        extensions: Default::default(),
        agent_workspace_id: id.into(),
        scope_id: format!("scope_{id}"),
        admission: AdmissionRules(
            [(
                "list_dirs".into(),
                [
                    ("close".into(), AdmissionClass::Control),
                    ("get".into(), AdmissionClass::Query),
                    ("wait".into(), AdmissionClass::Wait),
                ]
                .into(),
            )]
            .into(),
        ),
        name: id.into(),
        root_label: "/tmp/ws".into(),
        root_fingerprint: "fp1".into(),
        capabilities: Capabilities::read_only(),
        tools: vec![ToolDefinition {
            name: "list_dirs".into(),
            description: "List dir".into(),
            input_schema: serde_json::json!({ "type": "object" }),
            annotations: Value::Null,
            extra: Default::default(),
        }],
    }
}

#[tokio::test]
async fn disconnect_drains_only_that_devices_pending_calls() {
    let state = test_state();
    {
        let mut reg = state.registry.write().await;
        reg.devices.insert("dev_a".into(), device("dev_a", 1));
        reg.devices.insert("dev_b".into(), device("dev_b", 2));
    }

    let (tx_a, rx_a) = oneshot::channel();
    let (tx_b, rx_b) = oneshot::channel();
    {
        let mut pending = state.lock_pending();
        for (conn, id, sender) in [(1, "req_a", tx_a), (2, "req_b", tx_b)] {
            let mut queue = ConnectionQueue::default();
            queue
                .enqueue(
                    RelayMessage::InvokeTool {
                        request_id: id.into(),
                        workspace_id: "ws".into(),
                        scope_id: "scope_ws".into(),
                        tool: "list_dirs".into(),
                        arguments: Value::Null,
                        class: AdmissionClass::Execute,
                        remaining_ms: 0,
                    },
                    tokio::time::Instant::now() + AGENT_CALL_TIMEOUT,
                    sender,
                )
                .ok()
                .unwrap();
            pending.insert(conn, queue);
        }
    }
    let (_tx, mut rx) = mpsc::channel(1);
    state.next_frame(2, &mut rx).await.unwrap();

    state.disconnect_device("dev_a", 1).await;

    assert!(rx_a.await.is_err());
    state
        .complete_tool_response(2, "req_b", "ws", "scope_ws", ToolOutcome::text("ok".into()))
        .await;
    assert!(matches!(
        rx_b.await,
        Ok(PendingResponse::Tool(ToolOutcome::Report { .. }))
    ));
}

#[tokio::test]
async fn retired_generation_rejects_registration_and_stale_disconnect_does_not_offline_new() {
    let state = test_state();
    let pair = state.mint_pair_token().await.unwrap();
    let (tx1, rx1) = mpsc::channel(8);
    let (shut1, _shut_rx1) = oneshot::channel();
    let auth1 = state
        .authenticate_agent(
            PROTOCOL_VERSION,
            "0.1.0".into(),
            "dev".into(),
            Some(pair.pair_token),
            None,
            vec![sample_reg("ws")],
            tx1,
            shut1,
        )
        .await
        .ok()
        .unwrap();

    let welcome1: RelayMessage = serde_json::from_str(&auth1.welcome_frame).unwrap();
    let RelayMessage::Welcome {
        device_token: Some(dev_tok),
        ..
    } = welcome1
    else {
        panic!("expected Welcome with device_token");
    };

    // Reconnect with same device_token -> new conn_id
    let (tx2, _rx2) = mpsc::channel(8);
    let (shut2, _shut_rx2) = oneshot::channel();
    let auth2 = state
        .authenticate_agent(
            PROTOCOL_VERSION,
            "0.1.0".into(),
            "dev".into(),
            None,
            Some(dev_tok),
            vec![sample_reg("ws")],
            tx2.clone(),
            shut2,
        )
        .await
        .ok()
        .unwrap();
    assert_ne!(auth1.conn_id, auth2.conn_id);

    // Registration on retired conn_id must fail even if tx channel is open
    {
        let pending = state.lock_pending();
        assert!(!pending.contains_key(&auth1.conn_id));
    }
    let retired_ctx = AuthorizedWorkspaceContext {
        scope_id: "scope_ws".into(),
        admission: Default::default(),
        mount_id: "ws".into(),
        agent_workspace_id: "ws".into(),
        device_id: auth1.device_id.clone(),
        conn_id: Some(auth1.conn_id),
        capabilities: Capabilities::read_only(),
        tools: Arc::from(vec![]),
        tx: Some(mpsc::channel(1).0),
    };
    let err = state
        .invoke_workspace_tool_on_context(&retired_ctx, "list_dirs", Value::Null)
        .await
        .unwrap_err();
    assert!(err.contains("closed"));

    // Old connection exits (drop rx1 then disconnect old conn_id) -> new connection remains online
    drop(rx1);
    state
        .disconnect_device(&auth1.device_id, auth1.conn_id)
        .await;
    let ctx_now = state.get_workspace_for_mcp("ws", None).await.unwrap();
    assert_eq!(ctx_now.conn_id, Some(auth2.conn_id));
}

#[tokio::test]
async fn invalid_hello_preserves_pair_token_and_existing_connection() {
    let state = test_state();
    let pair1 = state.mint_pair_token().await.unwrap();
    let (tx1, _rx1) = mpsc::channel(8);
    let (shut1, mut shut_rx1) = oneshot::channel();
    let _auth1 = state
        .authenticate_agent(
            PROTOCOL_VERSION,
            "0.1.0".into(),
            "dev".into(),
            Some(pair1.pair_token),
            None,
            vec![sample_reg("ws")],
            tx1,
            shut1,
        )
        .await
        .ok()
        .unwrap();

    // Mint second pair token, then send invalid Hello (duplicate tool name)
    let pair2 = state.mint_pair_token().await.unwrap();
    let mut bad_reg = sample_reg("ws2");
    bad_reg.tools.push(bad_reg.tools[0].clone());
    let (tx_bad, _rx_bad) = mpsc::channel(8);
    let (shut_bad, _shut_rx_bad) = oneshot::channel();
    assert!(
        state
            .authenticate_agent(
                PROTOCOL_VERSION,
                "0.1.0".into(),
                "dev2".into(),
                Some(pair2.pair_token.clone()),
                None,
                vec![bad_reg],
                tx_bad,
                shut_bad,
            )
            .await
            .is_err()
    );

    // Original connection was NOT shut down and pair2 was NOT consumed
    assert!(shut_rx1.try_recv().is_err());
    let (tx_ok, _rx_ok) = mpsc::channel(8);
    let (shut_ok, _shut_rx_ok) = oneshot::channel();
    assert!(
        state
            .authenticate_agent(
                PROTOCOL_VERSION,
                "0.1.0".into(),
                "dev2".into(),
                Some(pair2.pair_token),
                None,
                vec![sample_reg("ws2")],
                tx_ok,
                shut_ok,
            )
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn welcome_send_failure_cleanup_leaves_no_online_state() {
    let state = test_state();
    let pair = state.mint_pair_token().await.unwrap();
    let (tx, rx) = mpsc::channel(8);
    let (shut, _shut_rx) = oneshot::channel();
    let auth = state
        .authenticate_agent(
            PROTOCOL_VERSION,
            "0.1.0".into(),
            "dev".into(),
            Some(pair.pair_token),
            None,
            vec![sample_reg("ws")],
            tx,
            shut,
        )
        .await
        .ok()
        .unwrap();

    drop(rx);
    state.disconnect_device(&auth.device_id, auth.conn_id).await;

    let ctx = state.get_workspace_for_mcp("ws", None).await.unwrap();
    assert!(ctx.conn_id.is_none());
    let snap = state.status_snapshot().await;
    assert_eq!(snap.online_devices, 0);
}

#[tokio::test]
async fn cancelled_request_leaves_zero_orphan_waiters() {
    let state = test_state();
    let pair = state.mint_pair_token().await.unwrap();
    let (tx, mut rx) = mpsc::channel(8);
    let (shut, _shut_rx) = oneshot::channel();
    let _auth = state
        .authenticate_agent(
            PROTOCOL_VERSION,
            "0.1.0".into(),
            "dev".into(),
            Some(pair.pair_token),
            None,
            vec![sample_reg("ws")],
            tx,
            shut,
        )
        .await
        .ok()
        .unwrap();

    let ctx = state.get_workspace_for_mcp("ws", None).await.unwrap();
    let state_bg = Arc::clone(&state);
    let handle = tokio::spawn(async move {
        state_bg
            .invoke_workspace_tool_on_context(&ctx, "list_dirs", Value::Null)
            .await
    });

    let outbound = state.next_frame(_auth.conn_id, &mut rx).await.unwrap();
    assert_eq!(state.pending_call_count(), 1);
    handle.abort();
    let _ = handle.await;
    assert_eq!(state.pending_call_count(), 0);
    let detach = state.next_frame(_auth.conn_id, &mut rx).await.unwrap();
    let request: Value = serde_json::from_str(&outbound.to_json().unwrap()).unwrap();
    let detached: Value = serde_json::from_str(&detach.to_json().unwrap()).unwrap();
    assert_eq!(detached["type"], "detach");
    for key in ["request_id", "workspace_id", "scope_id"] {
        assert_eq!(detached[key], request[key]);
    }
}

#[tokio::test]
async fn pending_limit_includes_send_waiters_and_is_local_to_each_connection() {
    use futures_util::{FutureExt, poll};

    let state = test_state();
    let mut receivers = Vec::new();
    for id in ["a", "b"] {
        let pair = state.mint_pair_token().await.unwrap();
        let (tx, rx) = mpsc::channel(1);
        receivers.push(rx);
        state
            .authenticate_agent(
                PROTOCOL_VERSION,
                "1".into(),
                id.into(),
                Some(pair.pair_token),
                None,
                vec![sample_reg(id)],
                tx,
                oneshot::channel().0,
            )
            .await
            .ok()
            .unwrap();
    }
    let a = state.get_workspace_for_mcp("a", None).await.unwrap();
    let b = state.get_workspace_for_mcp("b", None).await.unwrap();
    let call = || state.invoke_workspace_tool_on_context(&a, "list_dirs", Value::Null);
    let mut calls = Vec::new();
    for _ in 0..queue::ORDINARY {
        let mut request = Box::pin(call());
        assert!(poll!(&mut request).is_pending());
        calls.push(request);
    }
    assert_eq!(receivers[0].len(), 1);
    assert_eq!(state.pending_call_count(), queue::ORDINARY);
    assert!(matches!(
        call().now_or_never(),
        Some(Ok(ToolOutcome::Rejected {
            status: ToolErrorCode::Busy,
            ..
        }))
    ));
    assert!(matches!(
        state.probe_workspace_for_admin("a").now_or_never(),
        Some(Err((503, _)))
    ));
    assert_eq!(state.pending_call_count(), queue::ORDINARY);
    let mut reserved = Vec::new();
    for action in ["get", "close"] {
        for _ in 0..8 {
            let mut call = Box::pin(state.invoke_workspace_tool_on_context(
                &a,
                "list_dirs",
                serde_json::json!({"action": action}),
            ));
            assert!(poll!(&mut call).is_pending());
            reserved.push(call);
        }
    }
    assert_eq!(state.pending_call_count(), MAX_PENDING_PER_CONNECTION);
    let conn_id = a.conn_id.unwrap();
    let first = state.next_frame(conn_id, &mut receivers[0]).await.unwrap();
    let first: RelayMessage = serde_json::from_str(&first.to_json().unwrap()).unwrap();
    assert!(matches!(
        first,
        RelayMessage::InvokeTool {
            class: AdmissionClass::Control,
            ..
        }
    ));
    drop(reserved);
    let detach = state.next_frame(conn_id, &mut receivers[0]).await.unwrap();
    assert!(matches!(
        serde_json::from_str(&detach.to_json().unwrap()).unwrap(),
        RelayMessage::Detach { .. }
    ));

    let mut other = Box::pin(state.invoke_workspace_tool_on_context(&b, "list_dirs", Value::Null));
    assert!(poll!(&mut other).is_pending());
    assert_eq!(receivers[1].len(), 1);
    assert_eq!(state.pending_call_count(), queue::ORDINARY + 1);
    drop(other);
    calls.pop();
    assert_eq!(state.pending_call_count(), queue::ORDINARY - 1);
    let mut probe = Box::pin(state.probe_workspace_for_admin("a"));
    assert!(poll!(&mut probe).is_pending());
    assert_eq!(state.pending_call_count(), queue::ORDINARY);
    drop(probe);
    drop(calls);
    assert_eq!(state.pending_call_count(), 0);

    let oversized = Value::String("x".repeat(mcptun_protocol::MAX_FRAME_BYTES));
    let mut oversized =
        Box::pin(state.invoke_workspace_tool_on_context(&a, "list_dirs", oversized));
    assert!(poll!(&mut oversized).is_pending());
    let mut writer = Box::pin(state.next_frame(conn_id, &mut receivers[0]));
    assert!(
        poll!(&mut writer).is_pending(),
        "queued abandoned calls must never be sent"
    );
    let err = oversized.await.unwrap_err();
    assert!(err.contains("frame limit"));
    assert_eq!(state.pending_call_count(), 0);
}

#[tokio::test]
async fn stale_reply_cannot_complete_new_generation_and_revoked_device_rejects_registration() {
    let state = test_state();
    let pair = state.mint_pair_token().await.unwrap();
    let (tx1, _rx1) = mpsc::channel(8);
    let (shut1, _shut_rx1) = oneshot::channel();
    let auth1 = state
        .authenticate_agent(
            PROTOCOL_VERSION,
            "0.1.0".into(),
            "dev".into(),
            Some(pair.pair_token),
            None,
            vec![sample_reg("ws")],
            tx1,
            shut1,
        )
        .await
        .ok()
        .unwrap();

    let RelayMessage::Welcome {
        device_token: Some(dev_tok),
        ..
    } = serde_json::from_str(&auth1.welcome_frame).unwrap()
    else {
        panic!("expected Welcome");
    };

    let (tx2, mut rx2) = mpsc::channel(8);
    let (shut2, _shut_rx2) = oneshot::channel();
    let auth2 = state
        .authenticate_agent(
            PROTOCOL_VERSION,
            "0.1.0".into(),
            "dev".into(),
            None,
            Some(dev_tok),
            vec![sample_reg("ws")],
            tx2.clone(),
            shut2,
        )
        .await
        .ok()
        .unwrap();

    let ctx2 = state.get_workspace_for_mcp("ws", None).await.unwrap();
    let state_bg = Arc::clone(&state);
    let call_task = tokio::spawn(async move {
        state_bg
            .invoke_workspace_tool_on_context(&ctx2, "list_dirs", Value::Null)
            .await
    });

    let outbound = state.next_frame(auth2.conn_id, &mut rx2).await.unwrap();
    let RelayMessage::InvokeTool {
        request_id,
        workspace_id,
        ..
    } = serde_json::from_str(&outbound.to_json().unwrap()).unwrap()
    else {
        panic!("expected InvokeTool");
    };

    // Reply claiming the retired conn_id must be ignored and not resolve the active request
    state
        .complete_tool_response(
            auth1.conn_id,
            &request_id,
            &workspace_id,
            "scope_ws",
            ToolOutcome::text("stale".into()),
        )
        .await;
    assert_eq!(state.pending_call_count(), 1);

    // Revoking the device drains waiters immediately and blocks retired conn_id registration
    assert!(state.revoke_device(&auth2.device_id).await.unwrap());
    let res = call_task.await.unwrap();
    assert!(res.unwrap_err().contains("disconnected"));
    assert_eq!(state.pending_call_count(), 0);

    let stale_ctx = AuthorizedWorkspaceContext {
        scope_id: "scope_ws".into(),
        admission: Default::default(),
        mount_id: "ws".into(),
        agent_workspace_id: "ws".into(),
        device_id: auth2.device_id.clone(),
        conn_id: Some(auth2.conn_id),
        capabilities: Capabilities::read_only(),
        tools: Arc::from(vec![]),
        tx: Some(tx2),
    };
    let err = state
        .invoke_workspace_tool_on_context(&stale_ctx, "list_dirs", Value::Null)
        .await
        .unwrap_err();
    assert!(err.contains("closed"));
    assert_eq!(state.pending_call_count(), 0);
}

#[tokio::test]
async fn oversized_welcome_rejected_before_commit_preserving_state() {
    let state = test_state();
    let pair1 = state.mint_pair_token().await.unwrap();
    let (tx1, _rx1) = mpsc::channel(8);
    let (shut1, mut shut_rx1) = oneshot::channel();
    let _auth1 = state
        .authenticate_agent(
            PROTOCOL_VERSION,
            "0.1.0".into(),
            "dev".into(),
            Some(pair1.pair_token),
            None,
            vec![sample_reg("ws")],
            tx1,
            shut1,
        )
        .await
        .ok()
        .unwrap();

    let pair2 = state.mint_pair_token().await.unwrap();
    // Build enough workspaces with long names so Welcome exceeds MAX_FRAME_BYTES (> 1 MiB)
    let huge_workspaces: Vec<WorkspaceRegistration> = (0..600)
        .map(|i| WorkspaceRegistration {
            extensions: Default::default(),
            agent_workspace_id: format!("ws-{i}"),
            scope_id: format!("scope-{i}"),
            admission: Default::default(),
            name: format!("ws-{i}-{}", "n".repeat(2048)),
            root_label: "/tmp/ws".into(),
            root_fingerprint: "fp1".into(),
            capabilities: Capabilities::read_only(),
            tools: Vec::new(),
        })
        .collect();

    let (tx_bad, _rx_bad) = mpsc::channel(8);
    let (shut_bad, _shut_rx_bad) = oneshot::channel();
    let err = state
        .authenticate_agent(
            PROTOCOL_VERSION,
            "0.1.0".into(),
            "dev2".into(),
            Some(pair2.pair_token.clone()),
            None,
            huge_workspaces,
            tx_bad,
            shut_bad,
        )
        .await
        .err()
        .expect("oversized Welcome must be rejected");
    assert!(matches!(err, AuthError::Rejected(msg) if msg.contains("Welcome")));

    // Existing device/workspace state untouched and pair2 still unconsumed
    assert!(shut_rx1.try_recv().is_err());
    assert_eq!(state.status_snapshot().await.total_workspaces, 1);
    let (tx_ok, _rx_ok) = mpsc::channel(8);
    let (shut_ok, _shut_rx_ok) = oneshot::channel();
    assert!(
        state
            .authenticate_agent(
                PROTOCOL_VERSION,
                "0.1.0".into(),
                "dev2".into(),
                Some(pair2.pair_token),
                None,
                vec![sample_reg("ws2")],
                tx_ok,
                shut_ok,
            )
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn timeout_covers_queue_wait() {
    let state = test_state();
    let pair = state.mint_pair_token().await.unwrap();
    let (tx, _rx) = mpsc::channel(1);
    tx.try_send(()).unwrap();
    let (shutdown, _shutdown_rx) = oneshot::channel();
    state
        .authenticate_agent(
            PROTOCOL_VERSION,
            "1".into(),
            "dev".into(),
            Some(pair.pair_token),
            None,
            vec![sample_reg("ws")],
            tx,
            shutdown,
        )
        .await
        .ok()
        .unwrap();
    let result = tokio::time::timeout(
        Duration::from_millis(250),
        state.probe_workspace_with_timeout("ws", Duration::from_millis(25)),
    )
    .await;
    assert!(
        result.is_ok(),
        "probe still blocked at 10x the configured deadline"
    );
    let err = result.unwrap().unwrap_err();
    assert_eq!(err.0, 502);
    assert!(err.1.contains("timed out"));
    assert_eq!(state.pending_call_count(), 0);
}

#[tokio::test]
async fn cancelled_registration_keeps_registry_consistent() {
    let state = test_state();
    let pair = state.mint_pair_token().await.unwrap();
    let (tx, _rx) = mpsc::channel(8);
    let (shutdown, _shutdown_rx) = oneshot::channel();
    let slow_reader = state.oauth.read().await;
    let registration = state.authenticate_agent(
        PROTOCOL_VERSION,
        "1".into(),
        "dev".into(),
        Some(pair.pair_token.clone()),
        None,
        vec![sample_reg("ws")],
        tx,
        shutdown,
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(25), registration)
            .await
            .is_err()
    );
    drop(slow_reader);
    let snap = state.status_snapshot().await;
    assert_eq!(
        snap.online_devices,
        state.lock_pending().len(),
        "online generation without pending table"
    );
    assert_eq!(snap.online_devices, 0);

    // Cancelled handshake must also leave the pair token unconsumed.
    let (tx2, _rx2) = mpsc::channel(8);
    let (shut2, _shut_rx2) = oneshot::channel();
    assert!(
        state
            .authenticate_agent(
                PROTOCOL_VERSION,
                "1".into(),
                "dev".into(),
                Some(pair.pair_token),
                None,
                vec![sample_reg("ws")],
                tx2,
                shut2,
            )
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn cancelled_revoke_keeps_registry_oauth_and_pending_consistent() {
    let state = test_state();
    let pair = state.mint_pair_token().await.unwrap();
    let (tx, _rx) = mpsc::channel(8);
    let (shutdown, _shutdown_rx) = oneshot::channel();
    let auth = state
        .authenticate_agent(
            PROTOCOL_VERSION,
            "1".into(),
            "dev".into(),
            Some(pair.pair_token),
            None,
            vec![sample_reg("ws")],
            tx,
            shutdown,
        )
        .await
        .ok()
        .unwrap();

    let slow_reader = state.oauth.read().await;
    let revoking = state.revoke_device(&auth.device_id);
    assert!(
        tokio::time::timeout(Duration::from_millis(25), revoking)
            .await
            .is_err()
    );
    drop(slow_reader);

    // Device, workspace, and pending table must all remain intact after cancellation.
    let snap = state.status_snapshot().await;
    assert_eq!(snap.online_devices, 1);
    assert_eq!(snap.total_workspaces, 1);
    assert!(state.lock_pending().contains_key(&auth.conn_id));

    assert!(state.revoke_device(&auth.device_id).await.unwrap());
    let snap_after = state.status_snapshot().await;
    assert_eq!(snap_after.online_devices, 0);
    assert_eq!(snap_after.total_workspaces, 0);
    assert!(!state.lock_pending().contains_key(&auth.conn_id));
}

#[tokio::test]
async fn probe_invalidated_on_reconnect_and_respects_timeout() {
    assert_eq!(PROBE_TIMEOUT, Duration::from_secs(5));

    let state = test_state();
    let pair = state.mint_pair_token().await.unwrap();
    let (tx1, mut rx1) = mpsc::channel(8);
    let (shut1, _shut_rx1) = oneshot::channel();
    let auth1 = state
        .authenticate_agent(
            PROTOCOL_VERSION,
            "0.1.0".into(),
            "dev".into(),
            Some(pair.pair_token),
            None,
            vec![sample_reg("ws")],
            tx1,
            shut1,
        )
        .await
        .ok()
        .unwrap();
    let RelayMessage::Welcome {
        device_token: Some(dev_tok),
        ..
    } = serde_json::from_str(&auth1.welcome_frame).unwrap()
    else {
        panic!("expected Welcome");
    };

    // Timeout cleans up waiter cleanly
    let state_t = Arc::clone(&state);
    let timed_probe = tokio::spawn(async move {
        state_t
            .probe_workspace_with_timeout("ws", Duration::from_millis(50))
            .await
    });
    let _probe_frame = state.next_frame(auth1.conn_id, &mut rx1).await.unwrap();
    assert_eq!(state.pending_call_count(), 1);
    let err = timed_probe.await.unwrap().unwrap_err();
    assert_eq!(err.0, 502);
    assert!(err.1.contains("timed out"));
    assert_eq!(state.pending_call_count(), 0);
    let detach = state.next_frame(auth1.conn_id, &mut rx1).await.unwrap();
    assert!(matches!(
        serde_json::from_str(&detach.to_json().unwrap()).unwrap(),
        RelayMessage::Detach { .. }
    ));

    // Switching connection while a probe is in flight invalidates the old probe immediately
    let state_p = Arc::clone(&state);
    let inflight_probe = tokio::spawn(async move {
        state_p
            .probe_workspace_with_timeout("ws", Duration::from_secs(5))
            .await
    });
    let _probe_frame2 = state.next_frame(auth1.conn_id, &mut rx1).await.unwrap();
    assert_eq!(state.pending_call_count(), 1);

    let (tx2, _rx2) = mpsc::channel(8);
    let (shut2, _shut_rx2) = oneshot::channel();
    let _auth2 = state
        .authenticate_agent(
            PROTOCOL_VERSION,
            "0.1.0".into(),
            "dev".into(),
            None,
            Some(dev_tok),
            vec![sample_reg("ws")],
            tx2,
            shut2,
        )
        .await
        .ok()
        .unwrap();

    let err2 = inflight_probe.await.unwrap().unwrap_err();
    assert_eq!(err2.0, 502);
    assert!(err2.1.contains("disconnected"));
    assert_eq!(state.pending_call_count(), 0);
}
