use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use mcptun_protocol::{
    Capabilities, MAX_FRAME_BYTES, PROTOCOL_VERSION, ProbeResult, RelayMessage, ToolDefinition,
    ToolErrorCode, ToolOutcome, WorkspaceRegistration,
};
use serde_json::json;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

use super::{AgentMessage, SessionOutcome, connect_once, encode_bounded_agent_message};

fn mounts(
    engines: &HashMap<String, Arc<mcptun_engine::Mount>>,
) -> Vec<mcptun_protocol::MountedWorkspaceInfo> {
    engines
        .iter()
        .map(|(name, engine)| mcptun_protocol::MountedWorkspaceInfo {
            extensions: Default::default(),
            mount_id: name.clone(),
            agent_workspace_id: name.clone(),
            scope_id: engine.scope_id().into(),
            name: name.clone(),
            mcp_path: format!("/d/{name}/mcp"),
            capabilities: engine.capabilities(),
            mcp_token: None,
        })
        .collect()
}

#[tokio::test]
async fn stale_welcome_and_post_handshake_rejection_stop_retries_without_revocation() {
    use tokio_tungstenite::{WebSocketStream, tungstenite::protocol::Role};
    for version in [2, 3, PROTOCOL_VERSION] {
        let (a, b) = tokio::io::duplex(8192);
        let client = WebSocketStream::from_raw_socket(a, Role::Client, None).await;
        let mut server = WebSocketStream::from_raw_socket(b, Role::Server, None).await;
        let session = tokio::spawn(super::run_ws_session(
            client,
            "http://localhost",
            "{}".into(),
            false,
            Arc::new(HashMap::new()),
            None,
        ));
        let _hello = server.next().await.unwrap().unwrap();
        let welcome =
            json!({"type":"welcome","protocol_version":version,"device_id":"dev","workspaces":[]});
        server
            .send(Message::Text(welcome.to_string().into()))
            .await
            .unwrap();
        if version == PROTOCOL_VERSION {
            server
                .send(Message::Text(
                    json!({"type":"rejected","reason":"re-pair"})
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
        }
        let result = tokio::time::timeout(Duration::from_secs(2), session)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let SessionOutcome::Exit(crate::AgentExit::Rejected(reason)) = result else {
            panic!("expected rejection, not revocation or reconnect");
        };
        assert!(reason.contains(if version != PROTOCOL_VERSION {
            "Upgrade Relay and Agent together"
        } else {
            "re-pair"
        }));
    }
}

#[tokio::test]
async fn https_relay_starts_tls_before_sending_any_websocket_data() {
    use tokio::io::AsyncReadExt;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let server = async {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut acceptor = rustls::server::Acceptor::default();
        let mut buf = [0; 4096];
        loop {
            let n = tcp.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            acceptor.read_tls(&mut &buf[..n]).unwrap();
            if acceptor.accept().unwrap().is_some() {
                break;
            }
        }
    };
    let client = connect_once(
        &url,
        "test",
        None,
        None,
        vec![],
        Arc::new(HashMap::new()),
        None,
    );
    let ((), result) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(server, client)
    })
    .await
    .unwrap();
    assert!(result.is_err(), "an incomplete TLS handshake must fail");
}

#[test]
fn last_resort_frame_reduction_preserves_execution_and_bounds_probes() {
    let huge_tool = AgentMessage::ToolResult {
        request_id: "req_1".into(),
        workspace_id: "ws".into(),
        scope_id: "scope".into(),
        outcome: ToolOutcome::text("x".repeat(MAX_FRAME_BYTES + 1024)),
    };
    let encoded_tool = encode_bounded_agent_message(&huge_tool).unwrap();
    assert!(encoded_tool.len() <= MAX_FRAME_BYTES);
    let decoded_tool: AgentMessage =
        serde_json::from_str(&encoded_tool.to_json().unwrap()).unwrap();
    assert!(matches!(
        decoded_tool,
        AgentMessage::ToolResult {
            request_id,
            workspace_id,
            outcome: ToolOutcome::Report {
                is_error: false,
                structured,
                ..
            },
            ..
        } if request_id == "req_1" && workspace_id == "ws" && structured.contains_key("content_unavailable")
    ));

    let huge_probe = AgentMessage::ProbeResult {
        request_id: "probe_1".into(),
        workspace_id: "ws".into(),
        scope_id: "scope".into(),
        result: ProbeResult::Ok {
            sandbox: "y".repeat(MAX_FRAME_BYTES + 512),
        },
    };
    let encoded_probe = encode_bounded_agent_message(&huge_probe).unwrap();
    assert!(encoded_probe.len() <= MAX_FRAME_BYTES);
    let decoded_probe: AgentMessage =
        serde_json::from_str(&encoded_probe.to_json().unwrap()).unwrap();
    assert!(matches!(
        decoded_probe,
        AgentMessage::ProbeResult {
            request_id,
            workspace_id,
            result: ProbeResult::Err { .. },
            ..
        } if request_id == "probe_1" && workspace_id == "ws"
    ));
}

#[tokio::test]
async fn oversized_hello_rejected_before_connecting() {
    let huge_reg = WorkspaceRegistration {
        extensions: Default::default(),
        agent_workspace_id: "ws".into(),
        scope_id: "scope".into(),
        admission: Default::default(),
        name: "ws".into(),
        root_label: "/tmp/ws".into(),
        root_fingerprint: "fp".into(),
        capabilities: Capabilities::read_only(),
        tools: vec![ToolDefinition {
            name: "huge_tool".into(),
            description: "d".repeat(MAX_FRAME_BYTES + 1024),
            input_schema: json!({ "type": "object" }),
            annotations: serde_json::Value::Null,
            extra: Default::default(),
        }],
    };

    let outcome = connect_once(
        "http://127.0.0.1:1",
        "dev",
        Some("pair_test".into()),
        None,
        vec![huge_reg],
        Arc::new(HashMap::new()),
        None,
    )
    .await
    .expect("oversized Hello should return Rejected rather than a TCP connect error");
    assert!(
        matches!(outcome, SessionOutcome::Exit(crate::AgentExit::Rejected(msg)) if msg.contains("frame limit"))
    );
}

#[test]
fn reconnect_does_not_wait_for_inflight_tools() {
    use tokio_tungstenite::{WebSocketStream, tungstenite::protocol::Role};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let engine = mcptun_engine::Mount::open(
            env!("CARGO_MANIFEST_DIR"),
            Capabilities::read_only(),
        )
        .unwrap();
        let engines = Arc::new(HashMap::from([("ws".to_string(), Arc::new(engine))]));
        let (release, hold) = std::sync::mpsc::channel::<()>();
        let (ready, ready_rx) = tokio::sync::oneshot::channel();
        let worker = tokio::task::spawn_blocking(move || {
            ready.send(()).unwrap();
            let _ = hold.recv_timeout(Duration::from_secs(3));
        });
        ready_rx.await.unwrap();
        let (a, b) = tokio::io::duplex(8192);
        let client = WebSocketStream::from_raw_socket(a, Role::Client, None).await;
        let mut server = WebSocketStream::from_raw_socket(b, Role::Server, None).await;
        let mut session = tokio::spawn(super::run_ws_session(
            client,
            "http://localhost",
            "{}".into(),
            false,
            Arc::clone(&engines),
            None,
        ));
        let _hello = server.next().await.unwrap().unwrap();
        let welcome = RelayMessage::Welcome {
                protocol_version: PROTOCOL_VERSION,
                device_id: "test".into(),
                device_token: None,
                workspaces: mounts(&engines),
            };
        let calls = (0..=mcptun_engine::MAX_DEVICE_EXECUTE).map(|i| RelayMessage::InvokeTool {
                request_id: format!("call-{i}"),
                workspace_id: "ws".into(),
                scope_id: engines["ws"].scope_id().into(),
                class: mcptun_protocol::AdmissionClass::Execute,
                remaining_ms: 10_000,
                tool: "find_files".into(),
                arguments: json!({}),
            });
        for msg in std::iter::once(welcome).chain(calls) {
            server
                .send(Message::Text(serde_json::to_string(&msg).unwrap().into()))
                .await
                .unwrap();
        }
        let busy = server.next().await.unwrap().unwrap();
        assert!(matches!(serde_json::from_str(busy.to_text().unwrap()).unwrap(),
            AgentMessage::ToolResult { request_id, outcome: ToolOutcome::Rejected { status: ToolErrorCode::Busy, .. }, .. }
            if request_id == format!("call-{}", mcptun_engine::MAX_DEVICE_EXECUTE)));
        server.send(Message::Ping(vec![1].into())).await.unwrap();
        let pong = server.next().await.unwrap().unwrap();
        assert_eq!(pong, Message::Pong(vec![1].into()));
        server.send(Message::Text("{bad".into())).await.unwrap();
        let result = tokio::time::timeout(Duration::from_millis(250), &mut session).await;
        assert!(
            result.is_ok(),
            "session teardown waited for the blocked tool"
        );

        // Start a fresh session while the old worker finishes and verify isolation.
        let (a2, b2) = tokio::io::duplex(8192);
        let client2 = WebSocketStream::from_raw_socket(a2, Role::Client, None).await;
        let mut server2 = WebSocketStream::from_raw_socket(b2, Role::Server, None).await;
        let session2 = tokio::spawn(super::run_ws_session(
            client2,
            "http://localhost",
            "{}".into(),
            false,
            Arc::clone(&engines),
            None,
        ));
        let _hello2 = server2.next().await.unwrap().unwrap();
        server2
            .send(Message::Text(
                serde_json::to_string(&RelayMessage::Welcome {
                    protocol_version: PROTOCOL_VERSION,
                    device_id: "test".into(),
                    device_token: None,
                    workspaces: mounts(&engines),
                })
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();

        release.send(()).unwrap();
        worker.await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Old "call" result must never leak onto the new session.
        server2
            .send(Message::Ping(vec![2].into()))
            .await
            .unwrap();
        let frame2 = server2.next().await.unwrap().unwrap();
        assert!(
            frame2 == Message::Pong(vec![2].into()),
            "unexpected frame on new session: {frame2:?}"
        );
        drop(server2);
        let _ = session2.await;
    });
}

#[tokio::test]
async fn wait_saturation_on_mount_a_does_not_starve_cancel_or_get_on_mount_a_or_b() {
    use tokio_tungstenite::{WebSocketStream, tungstenite::protocol::Role};

    struct TempWs(std::path::PathBuf);
    impl TempWs {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "mcptun-agent-{prefix}-{}-{:x}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempWs {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let temp_a = TempWs::new("a");
    let temp_b = TempWs::new("b");
    let runtime = Arc::new(mcptun_engine::DeviceRuntime::new());
    if matches!(
        mcptun_engine::SandboxBackend::detect(),
        mcptun_engine::SandboxBackend::Unavailable { .. }
    ) {
        eprintln!("skipping agent wait saturation test (requires exec backend)");
        return;
    }
    let requested = Capabilities::read_exec();
    let eng_a = Arc::new(
        mcptun_engine::Mount::open(&temp_a.0, requested)
            .unwrap()
            .with_runtime(Arc::clone(&runtime)),
    );
    let eng_b = Arc::new(
        mcptun_engine::Mount::open(&temp_b.0, requested)
            .unwrap()
            .with_runtime(Arc::clone(&runtime)),
    );
    assert_eq!(eng_a.capabilities(), requested);
    assert_eq!(eng_b.capabilities(), requested);
    let engines = Arc::new(HashMap::from([
        ("ws_a".to_string(), Arc::clone(&eng_a)),
        ("ws_b".to_string(), Arc::clone(&eng_b)),
    ]));

    let start_sleep = |eng: &Arc<mcptun_engine::Mount>| {
        let eng = Arc::clone(eng);
        async move {
            let Some(text) = (eng
                .call(
                    "run_command",
                    json!({"program":"sleep","args":["20"],"wait_ms":0}),
                )
                .await)
                .first_text()
                .map(str::to_owned)
            else {
                panic!("expected started job");
            };
            text.strip_prefix("# job ")
                .and_then(|s| s.split_whitespace().next())
                .unwrap()
                .to_string()
        }
    };
    let job_a = start_sleep(&eng_a).await;
    let job_b = start_sleep(&eng_b).await;

    let (a, b) = tokio::io::duplex(64 * 1024);
    let client = WebSocketStream::from_raw_socket(a, Role::Client, None).await;
    let mut server = WebSocketStream::from_raw_socket(b, Role::Server, None).await;
    let session = tokio::spawn(super::run_ws_session(
        client,
        "http://localhost",
        "{}".into(),
        false,
        Arc::clone(&engines),
        None,
    ));
    let _hello = server.next().await.unwrap().unwrap();
    async fn send_msg(server: &mut WebSocketStream<tokio::io::DuplexStream>, msg: RelayMessage) {
        server
            .send(Message::Text(serde_json::to_string(&msg).unwrap().into()))
            .await
            .unwrap();
    }
    send_msg(
        &mut server,
        RelayMessage::Welcome {
            protocol_version: PROTOCOL_VERSION,
            device_id: "dev_1".into(),
            device_token: None,
            workspaces: mounts(&engines),
        },
    )
    .await;

    // Send 16 long waits on Mount A: 12 must immediately return Busy.
    for i in 0..16 {
        send_msg(
            &mut server,
            RelayMessage::InvokeTool {
                request_id: format!("wait-{i}"),
                workspace_id: "ws_a".into(),
                scope_id: eng_a.scope_id().into(),
                class: mcptun_protocol::AdmissionClass::Control,
                remaining_ms: 20_000,
                tool: "jobs".into(),
                arguments: json!({"action":"observe","targets":[{"job_id":job_a}],"wait_ms":20000}),
            },
        )
        .await;
    }
    let mut busy = 0usize;
    for _ in 0..12 {
        let frame = tokio::time::timeout(Duration::from_secs(2), server.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let AgentMessage::ToolResult { outcome, .. } =
            serde_json::from_str(frame.to_text().unwrap()).unwrap()
        else {
            panic!("unexpected frame");
        };
        if matches!(
            outcome,
            ToolOutcome::Rejected {
                status: ToolErrorCode::Busy,
                ..
            }
        ) {
            busy += 1;
        }
    }
    assert_eq!(busy, 12);

    // Control and Query on both Mount A and Mount B still complete promptly.
    for (req_id, ws_id, args) in [
        (
            "get-a",
            "ws_a",
            json!({"action":"observe","targets":[{"job_id":job_a}]}),
        ),
        (
            "get-b",
            "ws_b",
            json!({"action":"observe","targets":[{"job_id":job_b}]}),
        ),
        (
            "cancel-b",
            "ws_b",
            json!({"action":"cancel","job_id":job_b}),
        ),
        (
            "cancel-a",
            "ws_a",
            json!({"action":"cancel","job_id":job_a}),
        ),
    ] {
        send_msg(
            &mut server,
            RelayMessage::InvokeTool {
                request_id: req_id.into(),
                workspace_id: ws_id.into(),
                scope_id: engines[ws_id].scope_id().into(),
                class: mcptun_protocol::AdmissionClass::Wait,
                remaining_ms: 5_000,
                tool: "jobs".into(),
                arguments: args,
            },
        )
        .await;
    }

    let mut seen = HashMap::new();
    while seen.len() < 4 {
        let frame = tokio::time::timeout(Duration::from_secs(3), server.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let AgentMessage::ToolResult {
            request_id,
            outcome,
            ..
        } = serde_json::from_str(frame.to_text().unwrap()).unwrap()
            && matches!(
                request_id.as_str(),
                "get-a" | "get-b" | "cancel-a" | "cancel-b"
            )
        {
            assert!(
                matches!(outcome, ToolOutcome::Report { .. }),
                "{request_id}: {outcome:?}"
            );
            seen.insert(request_id, outcome);
        }
    }

    // Losing a foreground Execute observer must not abort the accepted job.
    // Synchronize on the receipt rather than on websocket write completion.
    let recover = |key: &str| eng_b.call("jobs", json!({"action":"recover","request_key":key}));
    let mut ids = Vec::new();
    for key in ["detach", "expire", "disconnect"] {
        send_msg(
            &mut server,
            RelayMessage::InvokeTool {
                request_id: key.into(),
                workspace_id: "ws_b".into(),
                scope_id: eng_b.scope_id().into(),
                class: mcptun_protocol::AdmissionClass::Execute,
                remaining_ms: if key == "expire" { 100 } else { 10_000 },
                tool: "run_command".into(),
                arguments: json!({"program":"sleep","args":["10"],"request_key":key}),
            },
        )
        .await;
        let id = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let ToolOutcome::Report { structured, .. } = recover(key).await
                    && structured["status"] == "running"
                {
                    break structured["job_id"].as_str().unwrap().to_owned();
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        ids.push((key, id));
        if key == "detach" {
            for _ in 0..2 {
                send_msg(
                    &mut server,
                    RelayMessage::Detach {
                        request_id: key.into(),
                        workspace_id: "ws_b".into(),
                        scope_id: eng_b.scope_id().into(),
                    },
                )
                .await;
            }
        }
    }
    let wait = || {
        eng_b.admit(
            "jobs",
            json!({"action":"observe","wait_ms":30000,"targets":[{"job_id":job_b}]}),
            |_| {},
        )
    };
    let permits = || (0..4).map(|_| wait()).collect::<Result<Vec<_>, _>>();
    // Wait deterministically until both "detach" and "expire" have released their wait permits,
    // leaving only the live "disconnect" foreground call holding 1 of the 4 permits.
    let active = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let acquired: Result<Vec<_>, _> = (0..3).map(|_| wait()).collect();
            if let Ok(held) = acquired {
                break held;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("detach and expire should release their wait permits");
    assert!(
        wait().is_err(),
        "the live foreground call should hold one wait permit"
    );
    drop(active);
    drop(server);
    assert!(matches!(
        session.await.unwrap().unwrap(),
        SessionOutcome::Disconnected { .. }
    ));
    assert_eq!(permits().unwrap().len(), 4);
    for (key, id) in ids {
        let ToolOutcome::Report { structured, .. } = recover(key).await else {
            panic!("missing receipt")
        };
        assert_eq!(structured["job_id"], id);
        assert_eq!(structured["status"], "running");
        let retry = eng_b
            .call(
                "run_command",
                json!({"program":"sleep","args":["10"],"request_key":key,"wait_ms":0}),
            )
            .await;
        assert!(
            matches!(retry, ToolOutcome::Report { phase: mcptun_protocol::ReportPhase::Accepted, structured, .. } if structured["job_id"] == id)
        );
    }
    eng_b.stop();
    eng_b.drain().await;
}

#[tokio::test]
async fn corrupt_relay_frame_disconnects_cleanly_for_reconnect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let _hello = ws.next().await.unwrap().unwrap();
        let welcome = RelayMessage::Welcome {
            protocol_version: PROTOCOL_VERSION,
            device_id: "dev_1".into(),
            device_token: Some("devtok_saved".into()),
            workspaces: Vec::new(),
        };
        ws.send(Message::Text(
            serde_json::to_string(&welcome).unwrap().into(),
        ))
        .await
        .unwrap();
        ws.send(Message::Text("{corrupt-json".into()))
            .await
            .unwrap();
    });

    let reg = WorkspaceRegistration {
        extensions: Default::default(),
        agent_workspace_id: "ws".into(),
        scope_id: "scope".into(),
        admission: Default::default(),
        name: "ws".into(),
        root_label: "/tmp/ws".into(),
        root_fingerprint: "fp".into(),
        capabilities: Capabilities::read_only(),
        tools: Vec::new(),
    };
    let outcome = tokio::time::timeout(
        Duration::from_secs(3),
        connect_once(
            &format!("http://{addr}"),
            "dev",
            Some("pair_test".into()),
            None,
            vec![reg],
            Arc::new(HashMap::new()),
            None,
        ),
    )
    .await
    .expect("agent must disconnect promptly on corrupt relay frame")
    .unwrap();

    server.await.unwrap();
    assert!(matches!(
        outcome,
        SessionOutcome::Disconnected {
            new_device_token: Some(tok), ..
        } if tok == "devtok_saved"
    ));
}
