use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use futures_util::{SinkExt, StreamExt};
use mcptun_engine::WorkspaceEngine;
use mcptun_protocol::{
    AgentMessage, FrameEncodeError, MAX_FRAME_BYTES, PROTOCOL_VERSION, ProbeResult, RelayMessage,
    ToolErrorCode, ToolOutcome, WorkspaceRegistration, encode_frame,
};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tracing::{error, info, warn};
use url::Url;

use crate::HANDSHAKE_TIMEOUT;
use crate::transport::connect_tcp_or_proxy;

const MAX_CONCURRENT_TOOLS: usize = 16;

pub(crate) enum SessionOutcome {
    Rejected(String),
    Revoked(String),
    Disconnected { new_device_token: Option<String> },
}

pub(crate) async fn connect_once(
    relay_url: &str,
    device_name: &str,
    pair_token: Option<String>,
    device_token: Option<String>,
    registrations: Vec<WorkspaceRegistration>,
    engines: Arc<HashMap<String, Arc<WorkspaceEngine>>>,
) -> anyhow::Result<SessionOutcome> {
    let is_initial_pairing = pair_token.is_some() && device_token.is_none();
    let hello = AgentMessage::Hello {
        protocol_version: PROTOCOL_VERSION,
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        device_name: device_name.to_string(),
        pair_token,
        device_token,
        workspaces: registrations,
    };
    let hello_text = match encode_frame(&hello) {
        Ok(txt) => txt,
        Err(err) => {
            error!(%err, "agent Hello frame exceeds protocol limit");
            return Ok(SessionOutcome::Rejected(format!(
                "agent registration exceeds frame limit: {err}"
            )));
        }
    };

    let ws_url = build_ws_url(relay_url)?;
    let scheme = ws_url.scheme();
    let host = ws_url
        .host_str()
        .context("relay URL missing host")?
        .to_string();
    let port = ws_url
        .port_or_known_default()
        .context("relay URL missing port")?;

    let tcp = connect_tcp_or_proxy(scheme, &host, port).await?;

    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_frame_size = Some(MAX_FRAME_BYTES);
    ws_cfg.max_message_size = Some(MAX_FRAME_BYTES);

    if scheme == "wss" {
        let root_store = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("invalid TLS protocol versions")?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_config));
        let clean_host = host.trim_matches(['[', ']']).to_string();
        let server_name = ServerName::try_from(clean_host)
            .with_context(|| format!("invalid TLS server name '{host}'"))?;
        let tls_stream =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp))
                .await
                .context("TLS handshake timed out")??;
        let (ws, _) = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            tokio_tungstenite::client_async_with_config(ws_url.as_str(), tls_stream, Some(ws_cfg)),
        )
        .await
        .context("WebSocket upgrade timed out")??;
        run_ws_session(ws, relay_url, hello_text, is_initial_pairing, engines).await
    } else {
        let (ws, _) = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            tokio_tungstenite::client_async_with_config(ws_url.as_str(), tcp, Some(ws_cfg)),
        )
        .await
        .context("WebSocket upgrade timed out")??;
        run_ws_session(ws, relay_url, hello_text, is_initial_pairing, engines).await
    }
}

async fn run_ws_session<S>(
    ws: WebSocketStream<S>,
    relay_url: &str,
    hello_text: String,
    is_initial_pairing: bool,
    engines: Arc<HashMap<String, Arc<WorkspaceEngine>>>,
) -> anyhow::Result<SessionOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut ws_tx, mut ws_rx) = ws.split();

    ws_tx.send(Message::Text(hello_text.into())).await?;

    let first = tokio::time::timeout(Duration::from_secs(10), ws_rx.next())
        .await
        .context("timed out waiting for Relay Welcome")?;

    let welcome_msg = match first {
        Some(Ok(Message::Text(text))) => serde_json::from_str::<RelayMessage>(&text)?,
        Some(Ok(Message::Close(_))) | None => {
            if is_initial_pairing {
                warn!(
                    "relay closed connection during initial pairing before Welcome was received; mint a new pair token and re-pair"
                );
            }
            return Ok(SessionOutcome::Disconnected {
                new_device_token: None,
            });
        }
        Some(Err(err)) => return Err(err.into()),
        Some(Ok(_)) => bail!("unexpected non-text frame during handshake"),
    };

    let issued_token = match welcome_msg {
        RelayMessage::Welcome {
            device_id,
            device_token,
            workspaces,
            ..
        } => {
            let http_base = relay_url
                .trim_end_matches('/')
                .replacen("wss://", "https://", 1)
                .replacen("ws://", "http://", 1);
            info!(%device_id, mounted = workspaces.len(), "connected to relay");
            for ws_info in &workspaces {
                let mode = ws_info.capabilities.mode_label();
                println!(
                    "  workspace '{}' [{}] -> {}{}",
                    ws_info.name, mode, http_base, ws_info.mcp_path
                );
                if let Some(tok) = &ws_info.mcp_token {
                    println!("    MCP Bearer token: {tok}");
                }
            }
            device_token
        }
        RelayMessage::Rejected { reason } => {
            error!(%reason, "relay rejected agent handshake");
            return Ok(SessionOutcome::Rejected(reason));
        }
        RelayMessage::Revoked { reason } => {
            return Ok(SessionOutcome::Revoked(reason));
        }
        _ => bail!("expected Welcome from relay"),
    };

    let (out_tx, mut out_rx) = mpsc::channel::<AgentMessage>(64);
    let (write_stop_tx, mut write_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_TOOLS));

    let write_task = tokio::spawn(async move {
        loop {
            let msg = tokio::select! {
                biased;
                _ = &mut write_stop_rx => {
                    out_rx.close();
                    break;
                }
                maybe_msg = out_rx.recv() => match maybe_msg {
                    Some(msg) => msg,
                    None => break,
                }
            };
            let Some(txt) = encode_bounded_agent_message(&msg) else {
                warn!("dropped unencodable outbound agent frame");
                continue;
            };
            let send_ok = tokio::select! {
                biased;
                _ = &mut write_stop_rx => {
                    out_rx.close();
                    false
                }
                res = ws_tx.send(Message::Text(txt.into())) => res.is_ok(),
            };
            if !send_ok {
                out_rx.close();
                break;
            }
        }
        drop(out_rx);
        let _ = tokio::time::timeout(Duration::from_millis(50), ws_tx.close()).await;
    });

    let mut revoked_reason = None;
    loop {
        let frame_res = tokio::select! {
            biased;
            _ = out_tx.closed() => {
                warn!("outbound agent writer closed; ending session");
                break;
            }
            maybe_in = ws_rx.next() => match maybe_in {
                Some(res) => res,
                None => break,
            }
        };
        match frame_res {
            Ok(Message::Text(text)) => match serde_json::from_str::<RelayMessage>(&text) {
                Ok(RelayMessage::Ping { ts_ms }) => {
                    if out_tx.send(AgentMessage::Pong { ts_ms }).await.is_err() {
                        break;
                    }
                }
                Ok(RelayMessage::InvokeTool {
                    request_id,
                    workspace_id,
                    tool,
                    arguments,
                }) => {
                    let engines = Arc::clone(&engines);
                    let out_tx = out_tx.clone();
                    let sem = Arc::clone(&semaphore);
                    tokio::spawn(async move {
                        let Ok(_permit) = sem.acquire_owned().await else {
                            return;
                        };
                        let outcome = if let Some(engine) = engines.get(&workspace_id).cloned() {
                            engine.call(&tool, arguments).await
                        } else {
                            ToolOutcome::Err {
                                status: ToolErrorCode::InvalidInput,
                                message: format!("unknown workspace '{workspace_id}' on agent"),
                            }
                        };
                        let _ = out_tx
                            .send(AgentMessage::ToolResult {
                                request_id,
                                workspace_id,
                                outcome,
                            })
                            .await;
                    });
                }
                Ok(RelayMessage::ProbeWorkspace {
                    request_id,
                    workspace_id,
                }) => {
                    let engines = Arc::clone(&engines);
                    let out_tx = out_tx.clone();
                    tokio::spawn(async move {
                        let result = if let Some(engine) = engines.get(&workspace_id).cloned() {
                            engine.probe().await
                        } else {
                            ProbeResult::Err {
                                message: format!("unknown workspace '{workspace_id}' on agent"),
                            }
                        };
                        let _ = out_tx
                            .send(AgentMessage::ProbeResult {
                                request_id,
                                workspace_id,
                                result,
                            })
                            .await;
                    });
                }
                Ok(RelayMessage::Revoked { reason }) => {
                    warn!(%reason, "device revoked by relay; shutting down");
                    revoked_reason = Some(reason);
                    break;
                }
                Ok(RelayMessage::Rejected { reason }) => {
                    revoked_reason = Some(reason);
                    break;
                }
                Ok(RelayMessage::Welcome { .. }) => {
                    warn!("unexpected Welcome frame after handshake; closing session");
                    break;
                }
                Err(err) => {
                    warn!(%err, "corrupt relay frame; closing session to reconnect");
                    break;
                }
            },
            Ok(Message::Close(_)) => break,
            Ok(_) => {}
            Err(err) => {
                warn!(%err, "websocket read error");
                break;
            }
        }
    }

    let _ = write_stop_tx.send(());
    drop(out_tx);
    let _ = write_task.await;

    if let Some(reason) = revoked_reason {
        Ok(SessionOutcome::Revoked(reason))
    } else {
        Ok(SessionOutcome::Disconnected {
            new_device_token: issued_token,
        })
    }
}

pub fn build_ws_url(relay_url: &str) -> anyhow::Result<Url> {
    let trimmed = relay_url.trim().trim_end_matches('/');
    let mut url =
        Url::parse(trimmed).with_context(|| format!("invalid relay URL '{relay_url}'"))?;
    match url.scheme() {
        "http" => {
            url.set_scheme("ws")
                .map_err(|()| anyhow::anyhow!("failed to switch scheme to ws"))?;
        }
        "https" => {
            url.set_scheme("wss")
                .map_err(|()| anyhow::anyhow!("failed to switch scheme to wss"))?;
        }
        "ws" | "wss" => {}
        other => bail!("unsupported relay URL scheme '{other}'"),
    }
    url.set_path("/agent/ws");
    Ok(url)
}

fn encode_bounded_agent_message(msg: &AgentMessage) -> Option<String> {
    match encode_frame(msg) {
        Ok(text) => Some(text),
        Err(FrameEncodeError::TooLarge {
            actual_bytes,
            max_bytes,
        }) => match msg {
            AgentMessage::ToolResult {
                request_id,
                workspace_id,
                ..
            } => {
                let fallback = AgentMessage::ToolResult {
                    request_id: request_id.clone(),
                    workspace_id: workspace_id.clone(),
                    outcome: ToolOutcome::Err {
                        status: ToolErrorCode::OutputTooLarge,
                        message: format!(
                            "tool output ({actual_bytes} bytes) exceeded {max_bytes}-byte frame limit"
                        ),
                    },
                };
                encode_frame(&fallback).ok()
            }
            AgentMessage::ProbeResult {
                request_id,
                workspace_id,
                ..
            } => {
                let fallback = AgentMessage::ProbeResult {
                    request_id: request_id.clone(),
                    workspace_id: workspace_id.clone(),
                    result: ProbeResult::Err {
                        message: format!(
                            "probe result ({actual_bytes} bytes) exceeded {max_bytes}-byte frame limit"
                        ),
                    },
                };
                encode_frame(&fallback).ok()
            }
            _ => None,
        },
        Err(FrameEncodeError::Serialize(_)) => None,
    }
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn oversized_tool_and_probe_results_degrade_to_bounded_errors() {
        let huge_tool = AgentMessage::ToolResult {
            request_id: "req_1".into(),
            workspace_id: "ws".into(),
            outcome: ToolOutcome::Ok {
                text: "x".repeat(MAX_FRAME_BYTES + 1024),
            },
        };
        let encoded_tool = encode_bounded_agent_message(&huge_tool).unwrap();
        assert!(encoded_tool.len() <= MAX_FRAME_BYTES);
        let decoded_tool: AgentMessage = serde_json::from_str(&encoded_tool).unwrap();
        assert!(matches!(
            decoded_tool,
            AgentMessage::ToolResult {
                request_id,
                workspace_id,
                outcome: ToolOutcome::Err {
                    status: ToolErrorCode::OutputTooLarge,
                    ..
                },
            } if request_id == "req_1" && workspace_id == "ws"
        ));

        let huge_probe = AgentMessage::ProbeResult {
            request_id: "probe_1".into(),
            workspace_id: "ws".into(),
            result: ProbeResult::Ok {
                sandbox: "y".repeat(MAX_FRAME_BYTES + 512),
            },
        };
        let encoded_probe = encode_bounded_agent_message(&huge_probe).unwrap();
        assert!(encoded_probe.len() <= MAX_FRAME_BYTES);
        let decoded_probe: AgentMessage = serde_json::from_str(&encoded_probe).unwrap();
        assert!(matches!(
            decoded_probe,
            AgentMessage::ProbeResult {
                request_id,
                workspace_id,
                result: ProbeResult::Err { .. },
            } if request_id == "probe_1" && workspace_id == "ws"
        ));
    }

    #[tokio::test]
    async fn oversized_hello_rejected_before_connecting() {
        let huge_reg = WorkspaceRegistration {
            agent_workspace_id: "ws".into(),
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
        )
        .await
        .expect("oversized Hello should return Rejected rather than a TCP connect error");
        assert!(matches!(outcome, SessionOutcome::Rejected(msg) if msg.contains("frame limit")));
    }

    #[test]
    fn review_reconnect_does_not_wait_for_inflight_tools() {
        use tokio_tungstenite::{WebSocketStream, tungstenite::protocol::Role};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let engine = mcptun_engine::WorkspaceEngine::open(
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
            ));
            let _hello = server.next().await.unwrap().unwrap();
            for msg in [
                RelayMessage::Welcome {
                    protocol_version: PROTOCOL_VERSION,
                    device_id: "test".into(),
                    device_token: None,
                    workspaces: vec![],
                },
                RelayMessage::InvokeTool {
                    request_id: "call".into(),
                    workspace_id: "ws".into(),
                    tool: "list_dir".into(),
                    arguments: json!({}),
                },
                RelayMessage::Ping { ts_ms: 1 },
            ] {
                server
                    .send(Message::Text(serde_json::to_string(&msg).unwrap().into()))
                    .await
                    .unwrap();
            }
            let pong = server.next().await.unwrap().unwrap();
            assert!(pong.to_text().unwrap().contains("pong"));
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
                engines,
            ));
            let _hello2 = server2.next().await.unwrap().unwrap();
            server2
                .send(Message::Text(
                    serde_json::to_string(&RelayMessage::Welcome {
                        protocol_version: PROTOCOL_VERSION,
                        device_id: "test".into(),
                        device_token: None,
                        workspaces: vec![],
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
                .send(Message::Text(
                    serde_json::to_string(&RelayMessage::Ping { ts_ms: 2 })
                        .unwrap()
                        .into(),
                ))
                .await
                .unwrap();
            let frame2 = server2.next().await.unwrap().unwrap();
            assert!(
                frame2.to_text().unwrap().contains("pong"),
                "unexpected frame on new session: {frame2:?}"
            );
            drop(server2);
            let _ = session2.await;
        });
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
            agent_workspace_id: "ws".into(),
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
            ),
        )
        .await
        .expect("agent must disconnect promptly on corrupt relay frame")
        .unwrap();

        server.await.unwrap();
        assert!(matches!(
            outcome,
            SessionOutcome::Disconnected {
                new_device_token: Some(tok)
            } if tok == "devtok_saved"
        ));
    }
}
