use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use futures_util::{SinkExt, StreamExt};
use mcptun_engine::WorkspaceEngine;
use mcptun_protocol::{
    AgentMessage, FrameEncodeError, MAX_FRAME_BYTES, PROTOCOL_VERSION, ProbeResult, RelayMessage,
    ToolErrorCode, ToolOutcome, WireFrame, WorkspaceRegistration, compress_wire_frame,
    decode_binary_frame, encode_frame,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Semaphore, mpsc};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tracing::{error, info, warn};
use url::Url;

use crate::transport::connect_tcp_or_proxy;
use crate::{AgentExit, HANDSHAKE_TIMEOUT};

const MAX_CONCURRENT_PROBES: usize = 2;
const MAX_OUTBOUND_BATCH: usize = 16;

pub(crate) enum SessionOutcome {
    Exit(AgentExit),
    Disconnected {
        new_device_token: Option<String>,
        connected_for: Duration,
    },
}

type ObservationKey = (String, String, String);

/// Owned by one websocket generation. Only observer tasks are abortable here.
#[derive(Default)]
struct Observers {
    handles: HashMap<ObservationKey, tokio::task::AbortHandle>,
    tasks: tokio::task::JoinSet<(ObservationKey, Option<AgentMessage>)>,
}

impl Observers {
    fn observe(
        &mut self,
        key: ObservationKey,
        remaining_ms: u64,
        future: impl Future<Output = AgentMessage> + Send + 'static,
    ) {
        if remaining_ms == 0 {
            return;
        }
        let std::collections::hash_map::Entry::Vacant(slot) = self.handles.entry(key.clone())
        else {
            return;
        };
        let budget = tokio::time::Duration::from_millis(remaining_ms.min(75_000));
        let deadline = tokio::time::Instant::now() + budget;
        slot.insert(self.tasks.spawn(async move {
            if tokio::time::Instant::now() >= deadline {
                return (key, None);
            }
            let reply = tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => None,
                reply = future => Some(reply),
            };
            (key, reply)
        }));
    }

    fn detach(&mut self, key: ObservationKey) {
        if let Some(handle) = self.handles.remove(&key) {
            handle.abort();
        }
    }
}

fn bind_worktrees(
    engines: &HashMap<String, Arc<WorkspaceEngine>>,
    relay: &str,
    token: &str,
) -> anyhow::Result<()> {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, token.as_bytes());
    for (id, engine) in engines {
        let scope = serde_json::to_vec(&("worktrees", relay, id, engine.capabilities()))?;
        let owner = ring::hmac::sign(&key, &scope);
        engine.bind_worktree_owner(&hex::encode(owner.as_ref()))?;
    }
    Ok(())
}

pub(crate) async fn connect_once(
    relay_url: &str,
    device_name: &str,
    pair_token: Option<String>,
    device_token: Option<String>,
    registrations: Vec<WorkspaceRegistration>,
    engines: Arc<HashMap<String, Arc<WorkspaceEngine>>>,
    device: Option<&mut crate::device::Device>,
) -> anyhow::Result<SessionOutcome> {
    let is_initial_pairing = pair_token.is_some() && device_token.is_none();
    if device.is_none()
        && let Some(token) = &device_token
    {
        bind_worktrees(&engines, relay_url, token)?;
    }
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
            return Ok(SessionOutcome::Exit(AgentExit::Rejected(format!(
                "agent registration exceeds frame limit: {err}"
            ))));
        }
    };

    let ws_url = build_ws_url(relay_url)?;
    let host = ws_url.host_str().context("relay URL missing host")?;
    let port = ws_url
        .port_or_known_default()
        .context("relay URL missing port")?;

    let tcp = connect_tcp_or_proxy(ws_url.scheme(), host, port).await?;

    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_frame_size = Some(MAX_FRAME_BYTES);
    ws_cfg.max_message_size = Some(MAX_FRAME_BYTES);

    let (ws, _) = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        tokio_tungstenite::client_async_tls_with_config(ws_url.as_str(), tcp, Some(ws_cfg), None),
    )
    .await
    .context("WebSocket handshake timed out")??;
    run_ws_session(
        ws,
        relay_url,
        hello_text,
        is_initial_pairing,
        engines,
        device,
    )
    .await
}

async fn run_ws_session<S>(
    ws: WebSocketStream<S>,
    relay_url: &str,
    hello_text: String,
    is_initial_pairing: bool,
    engines: Arc<HashMap<String, Arc<WorkspaceEngine>>>,
    device: Option<&mut crate::device::Device>,
) -> anyhow::Result<SessionOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut ws_tx, mut ws_rx) = ws.split();

    ws_tx
        .send(wire_to_tungstenite(compress_wire_frame(hello_text)))
        .await?;

    let first = tokio::time::timeout(Duration::from_secs(10), ws_rx.next())
        .await
        .context("timed out waiting for Relay Welcome")?;

    let welcome_msg = match first {
        Some(Ok(Message::Text(text))) => decode_welcome_json(&text)?,
        Some(Ok(Message::Binary(bytes))) => {
            let text =
                decode_binary_frame(&bytes).context("failed to decode compressed Welcome frame")?;
            decode_welcome_json(&text)?
        }
        Some(Ok(Message::Close(_))) | None => {
            if is_initial_pairing {
                warn!(
                    "relay closed connection during initial pairing before Welcome was received; mint a new pair token and re-pair"
                );
            }
            return Ok(SessionOutcome::Disconnected {
                new_device_token: None,
                connected_for: Duration::ZERO,
            });
        }
        Some(Err(err)) => return Err(err.into()),
        Some(Ok(_)) => bail!("unexpected control frame during handshake"),
    };
    let welcome_msg = match welcome_msg {
        WelcomeDecode::Message(msg) => msg,
        WelcomeDecode::VersionMismatch(reason) => {
            return Ok(SessionOutcome::Exit(AgentExit::Rejected(reason)));
        }
    };

    let issued_token = match welcome_msg {
        RelayMessage::Welcome {
            device_id,
            device_token,
            workspaces,
            ..
        } => {
            let mut seen = std::collections::HashSet::new();
            if workspaces.len() != engines.len()
                || workspaces.iter().any(|ws| {
                    !seen.insert(&ws.agent_workspace_id)
                        || engines.get(&ws.agent_workspace_id).is_none_or(|engine| {
                            engine.scope_id() != ws.scope_id
                                || engine.capabilities() != ws.capabilities
                                || engine.extensions() != &ws.extensions
                        })
                })
            {
                return Ok(SessionOutcome::Exit(AgentExit::Rejected(
                    "Welcome does not match registered workspace scopes or permissions".into(),
                )));
            }
            if let Some(device) = device {
                if let Err(error) = device.accept(&device_id, device_token.as_deref(), &engines) {
                    return Ok(SessionOutcome::Exit(AgentExit::Rejected(format!(
                        "cannot save device registration: {error}; check local state and re-pair if needed"
                    ))));
                }
            } else if let Some(token) = &device_token {
                bind_worktrees(&engines, relay_url, token)?;
            }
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
            return Ok(SessionOutcome::Exit(AgentExit::Rejected(reason)));
        }
        RelayMessage::Revoked { reason } => {
            return Ok(SessionOutcome::Exit(AgentExit::Revoked(reason)));
        }
        _ => bail!("expected Welcome from relay"),
    };

    let connected_at = tokio::time::Instant::now();
    let (out_tx, mut out_rx) = mpsc::channel::<AgentMessage>(64);
    let (write_stop_tx, mut write_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let probes = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));

    let write_task = tokio::spawn(async move {
        loop {
            let first_msg = tokio::select! {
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
            let mut batch = Vec::with_capacity(MAX_OUTBOUND_BATCH);
            if let Some(frame) = encode_bounded_agent_message(&first_msg) {
                batch.push(frame);
            } else {
                warn!("dropped unencodable outbound agent frame");
            }
            while batch.len() < MAX_OUTBOUND_BATCH {
                match out_rx.try_recv() {
                    Ok(msg) => {
                        if let Some(frame) = encode_bounded_agent_message(&msg) {
                            batch.push(frame);
                        } else {
                            warn!("dropped unencodable outbound agent frame");
                        }
                    }
                    Err(_) => break,
                }
            }
            if batch.is_empty() {
                continue;
            }
            let send_ok = tokio::select! {
                biased;
                _ = &mut write_stop_rx => {
                    out_rx.close();
                    false
                }
                res = async {
                    for frame in batch {
                        ws_tx.feed(wire_to_tungstenite(frame)).await?;
                    }
                    ws_tx.flush().await
                } => res.is_ok(),
            };
            if !send_ok {
                out_rx.close();
                break;
            }
        }
        drop(out_rx);
        let _ = tokio::time::timeout(Duration::from_millis(50), ws_tx.close()).await;
    });

    let mut exit = None;
    let mut observers = Observers::default();
    loop {
        let frame_res = tokio::select! {
            biased;
            _ = out_tx.closed() => {
                warn!("outbound agent writer closed; ending session");
                break;
            }
            joined = observers.tasks.join_next_with_id(), if !observers.tasks.is_empty() => {
                match joined {
                    Some(Ok((id, (key, reply)))) => {
                        if observers.handles.get(&key).is_some_and(|h| h.id() == id) {
                            observers.handles.remove(&key);
                            if let Some(reply) = reply && out_tx.send(reply).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Err(err)) if !err.is_cancelled() => {
                        warn!(%err, "observer failed; closing connection");
                        break;
                    }
                    _ => {}
                }
                continue;
            }
            maybe_in = ws_rx.next() => match maybe_in {
                Some(res) => res,
                None => break,
            }
        };
        let text = match frame_res {
            Ok(Message::Text(text)) => text.to_string(),
            Ok(Message::Binary(bytes)) => match decode_binary_frame(&bytes) {
                Ok(text) => text,
                Err(err) => {
                    warn!(%err, "corrupt compressed relay frame; closing session to reconnect");
                    break;
                }
            },
            Ok(Message::Close(_)) => break,
            Ok(_) => continue,
            Err(err) => {
                warn!(%err, "websocket read error");
                break;
            }
        };
        match serde_json::from_str::<RelayMessage>(&text) {
            Ok(RelayMessage::InvokeTool {
                request_id,
                workspace_id,
                scope_id,
                class,
                remaining_ms,
                tool,
                arguments,
            }) => {
                let Some(engine) = engines
                    .get(&workspace_id)
                    .filter(|e| e.scope_id() == scope_id)
                else {
                    let message =
                        format!("unknown workspace or stale scope for '{workspace_id}' on agent");
                    let response = AgentMessage::ToolResult {
                        request_id,
                        workspace_id,
                        scope_id,
                        outcome: ToolOutcome::Rejected {
                            status: ToolErrorCode::InvalidInput,
                            message,
                        },
                    };
                    if out_tx.send(response).await.is_err() {
                        break;
                    }
                    continue;
                };
                let call = match engine.admit(&tool, arguments, |actual| {
                            if class != actual {
                                warn!(target: "mcptun_agent::audit", %request_id, %workspace_id, %scope_id, %tool, ?class, ?actual, "admission class mismatch; using typed action");
                            }
                        }) {
                            Ok(call) => call,
                            Err(err) => {
                                let response = AgentMessage::ToolResult {
                                    request_id,
                                    workspace_id,
                                    scope_id,
                                    outcome: err.into_outcome(),
                                };
                                if out_tx.send(response).await.is_err() {
                                    break;
                                }
                                continue;
                            }
                        };
                let key = (workspace_id.clone(), scope_id.clone(), request_id.clone());
                observers.observe(key, remaining_ms, async move {
                    let budget =
                        mcptun_protocol::tool_result_budget(&request_id, &workspace_id, &scope_id);
                    AgentMessage::ToolResult {
                        request_id,
                        workspace_id,
                        scope_id,
                        outcome: call.run_with_budget(budget).await,
                    }
                });
            }
            Ok(RelayMessage::Detach {
                request_id,
                workspace_id,
                scope_id,
            }) => {
                observers.detach((workspace_id, scope_id, request_id));
            }
            Ok(RelayMessage::ProbeWorkspace {
                request_id,
                workspace_id,
                scope_id,
                remaining_ms,
            }) => {
                let Ok(permit) = Arc::clone(&probes).try_acquire_owned() else {
                    let response = AgentMessage::ProbeResult {
                        request_id,
                        workspace_id,
                        scope_id,
                        result: ProbeResult::Err {
                            message: "agent probe busy; retry later".into(),
                        },
                    };
                    if out_tx.send(response).await.is_err() {
                        break;
                    }
                    continue;
                };
                let engines = Arc::clone(&engines);
                let key = (workspace_id.clone(), scope_id.clone(), request_id.clone());
                observers.observe(key, remaining_ms, async move {
                    let _permit = permit;
                    let result = if let Some(engine) = engines
                        .get(&workspace_id)
                        .filter(|e| e.scope_id() == scope_id)
                    {
                        engine.probe().await
                    } else {
                        ProbeResult::Err {
                            message: format!(
                                "unknown workspace or stale scope for '{workspace_id}' on agent"
                            ),
                        }
                    };
                    AgentMessage::ProbeResult {
                        request_id,
                        workspace_id,
                        scope_id,
                        result,
                    }
                });
            }
            Ok(RelayMessage::Superseded { retired_scopes }) => {
                for engine in engines.values() {
                    if retired_scopes
                        .iter()
                        .any(|scope| scope == engine.scope_id())
                    {
                        engine.stop();
                    }
                }
                exit = Some(AgentExit::Superseded);
                break;
            }
            Ok(RelayMessage::Revoked { reason }) => {
                for engine in engines.values() {
                    engine.stop();
                }
                warn!(%reason, "device revoked by relay; shutting down");
                exit = Some(AgentExit::Revoked(reason));
                break;
            }
            Ok(RelayMessage::Rejected { reason }) => {
                exit = Some(AgentExit::Rejected(reason));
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
        }
    }

    let _ = write_stop_tx.send(());
    observers.tasks.shutdown().await;
    drop(out_tx);
    let _ = write_task.await;

    if let Some(exit) = exit {
        Ok(SessionOutcome::Exit(exit))
    } else {
        Ok(SessionOutcome::Disconnected {
            new_device_token: issued_token,
            connected_for: connected_at.elapsed(),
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

enum WelcomeDecode {
    Message(RelayMessage),
    VersionMismatch(String),
}

fn decode_welcome_json(text: &str) -> anyhow::Result<WelcomeDecode> {
    let value = serde_json::from_str::<serde_json::Value>(text)?;
    if let Some(version) = value["protocol_version"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        && version != PROTOCOL_VERSION
    {
        return Ok(WelcomeDecode::VersionMismatch(
            mcptun_protocol::version_mismatch(version),
        ));
    }
    Ok(WelcomeDecode::Message(serde_json::from_value::<
        RelayMessage,
    >(value)?))
}

fn wire_to_tungstenite(frame: WireFrame) -> Message {
    match frame {
        WireFrame::Text(text) => Message::Text(text.into()),
        WireFrame::Binary(bytes) => Message::Binary(bytes.into()),
    }
}

fn encode_bounded_agent_message(msg: &AgentMessage) -> Option<WireFrame> {
    match encode_frame(msg) {
        Ok(text) => Some(compress_wire_frame(text)),
        Err(FrameEncodeError::TooLarge {
            actual_bytes,
            max_bytes,
        }) => match msg {
            AgentMessage::ToolResult {
                request_id,
                workspace_id,
                scope_id,
                outcome,
            } => {
                let fallback = AgentMessage::ToolResult {
                    request_id: request_id.clone(),
                    workspace_id: workspace_id.clone(),
                    scope_id: scope_id.clone(),
                    outcome: mcptun_runtime::artifact::unavailable(outcome),
                };
                encode_frame(&fallback).ok().map(compress_wire_frame)
            }
            AgentMessage::ProbeResult {
                request_id,
                workspace_id,
                scope_id,
                ..
            } => {
                let fallback = AgentMessage::ProbeResult {
                    request_id: request_id.clone(),
                    workspace_id: workspace_id.clone(),
                    scope_id: scope_id.clone(),
                    result: ProbeResult::Err {
                        message: format!(
                            "probe result ({actual_bytes} bytes) exceeded {max_bytes}-byte frame limit"
                        ),
                    },
                };
                encode_frame(&fallback).ok().map(compress_wire_frame)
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

    fn mounts(
        engines: &HashMap<String, Arc<mcptun_engine::WorkspaceEngine>>,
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
    async fn observer_release_is_scoped_to_connection_and_transport_deadline() {
        use super::Observers;
        let key = ("ws".to_owned(), "scope".to_owned(), "r1".to_owned());
        let mut old = Observers::default();
        let mut new = Observers::default();
        let slots = Arc::new(tokio::sync::Semaphore::new(2));
        let hold = || {
            let permit = Arc::clone(&slots).try_acquire_owned().unwrap();
            async move {
                let _permit = permit;
                std::future::pending::<AgentMessage>().await
            }
        };
        old.observe(key.clone(), 5_000, hold());
        new.observe(key.clone(), 5_000, hold());
        old.detach(key.clone());
        old.detach(key.clone());
        new.detach(("other".into(), "scope".into(), "r1".into()));
        new.detach(("ws".into(), "wrong".into(), "r1".into()));
        new.detach(("ws".into(), "scope".into(), "wrong".into()));
        old.tasks.shutdown().await;
        assert_eq!(slots.available_permits(), 1);
        assert_eq!(new.handles.len(), 1);
        // A missing Detach must not keep its permit for the tool's full wait.
        new.observe(("ws".into(), "scope".into(), "r2".into()), 25, hold());
        let (expired, reply) = tokio::time::timeout(Duration::from_secs(1), new.tasks.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(expired.2, "r2");
        assert!(reply.is_none());
        assert_eq!(slots.available_permits(), 1);
        new.tasks.shutdown().await;
        assert_eq!(slots.available_permits(), 2);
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
            let welcome = json!({"type":"welcome","protocol_version":version,"device_id":"dev","workspaces":[]});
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
                    tool: "list_dirs".into(),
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
        let net = match mcptun_engine::SandboxBackend::detect() {
            mcptun_engine::SandboxBackend::Bubblewrap { net_isolated, .. } => !net_isolated,
            mcptun_engine::SandboxBackend::Landlock { abi: 3.., .. } => true,
            _ => {
                eprintln!("skipping agent wait saturation test (requires exec backend)");
                return;
            }
        };
        let requested = Capabilities {
            net,
            ..Capabilities::read_exec()
        };
        let eng_a = Arc::new(
            mcptun_engine::WorkspaceEngine::open(&temp_a.0, requested)
                .unwrap()
                .with_runtime(Arc::clone(&runtime)),
        );
        let eng_b = Arc::new(
            mcptun_engine::WorkspaceEngine::open(&temp_b.0, requested)
                .unwrap()
                .with_runtime(Arc::clone(&runtime)),
        );
        assert_eq!(eng_a.capabilities(), requested);
        assert_eq!(eng_b.capabilities(), requested);
        let engines = Arc::new(HashMap::from([
            ("ws_a".to_string(), Arc::clone(&eng_a)),
            ("ws_b".to_string(), Arc::clone(&eng_b)),
        ]));

        let start_sleep = |eng: &Arc<mcptun_engine::WorkspaceEngine>| {
            let eng = Arc::clone(eng);
            async move {
                let Some(text) = (eng
                    .call(
                        "jobs",
                        json!({"action":"start","steps":[{"kind":"exec","program":"sleep","args":["20"]}]}),
                    )
                    .await).first_text().map(str::to_owned) else {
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
        async fn send_msg(
            server: &mut WebSocketStream<tokio::io::DuplexStream>,
            msg: RelayMessage,
        ) {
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
                    arguments: json!({"action":"wait","targets":[{"job_id":job_a}],"wait_ms":20000}),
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
                json!({"action":"get","targets":[{"job_id":job_a}]}),
            ),
            (
                "get-b",
                "ws_b",
                json!({"action":"get","targets":[{"job_id":job_b}]}),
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
            send_msg(&mut server, RelayMessage::InvokeTool {
                request_id: key.into(),
                workspace_id: "ws_b".into(),
                scope_id: eng_b.scope_id().into(),
                class: mcptun_protocol::AdmissionClass::Execute,
                remaining_ms: if key == "expire" { 100 } else { 10_000 },
                tool: "run_command".into(),
                arguments: json!({"action":"run","program":"sleep","args":["10"],"request_key":key}),
            }).await;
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
                json!({"action":"wait","targets":[{"job_id":job_b}]}),
                |_| {},
            )
        };
        let permits = || (0..4).map(|_| wait()).collect::<Result<Vec<_>, _>>();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            permits().is_err(),
            "the live foreground call should hold one wait permit"
        );
        let active: Vec<_> = (0..3).map(|_| wait().unwrap()).collect();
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
            let retry = eng_b.call("run_command", json!({"action":"run","program":"sleep","args":["10"],"request_key":key,"wait_ms":0})).await;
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
}
