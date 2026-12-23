use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use mcptun_engine::Mount;
use mcptun_protocol::{
    AgentMessage, FrameEncodeError, MAX_FRAME_BYTES, PROTOCOL_VERSION, ProbeResult, RelayMessage,
    ToolErrorCode, ToolOutcome, WireFrame, WorkspaceRegistration, compress_wire_frame,
    decode_binary_frame, encode_frame,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Semaphore, mpsc};
mod observers;
use observers::Observers;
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

fn bind_mount_state(
    engines: &HashMap<String, Arc<Mount>>,
    relay: &str,
    token: &str,
) -> anyhow::Result<()> {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, token.as_bytes());
    for (id, engine) in engines {
        let scope = serde_json::to_vec(&("worktrees", relay, id, engine.capabilities()))?;
        let owner = ring::hmac::sign(&key, &scope);
        engine.bind_state_owner(&hex::encode(owner.as_ref()))?;
    }
    Ok(())
}

pub(crate) async fn connect_once(
    relay_url: &str,
    device_name: &str,
    pair_token: Option<String>,
    device_token: Option<String>,
    registrations: Vec<WorkspaceRegistration>,
    engines: Arc<HashMap<String, Arc<Mount>>>,
    device: Option<&mut crate::device::Device>,
) -> anyhow::Result<SessionOutcome> {
    let is_initial_pairing = pair_token.is_some() && device_token.is_none();
    if device.is_none()
        && let Some(token) = &device_token
    {
        bind_mount_state(&engines, relay_url, token)?;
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

enum HandshakeOutcome {
    Connected { issued_token: Option<String> },
    Done(SessionOutcome),
}

enum RelayAction {
    Continue,
    Break,
    Exit(AgentExit),
}

async fn perform_handshake<S>(
    ws_tx: &mut SplitSink<WebSocketStream<S>, Message>,
    ws_rx: &mut SplitStream<WebSocketStream<S>>,
    relay_url: &str,
    hello_text: String,
    is_initial_pairing: bool,
    engines: &HashMap<String, Arc<Mount>>,
    device: Option<&mut crate::device::Device>,
) -> anyhow::Result<HandshakeOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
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
            return Ok(HandshakeOutcome::Done(SessionOutcome::Disconnected {
                new_device_token: None,
                connected_for: Duration::ZERO,
            }));
        }
        Some(Err(err)) => return Err(err.into()),
        Some(Ok(_)) => bail!("unexpected control frame during handshake"),
    };
    let welcome_msg = match welcome_msg {
        WelcomeDecode::Message(msg) => msg,
        WelcomeDecode::VersionMismatch(reason) => {
            return Ok(HandshakeOutcome::Done(SessionOutcome::Exit(
                AgentExit::Rejected(reason),
            )));
        }
    };

    match welcome_msg {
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
                return Ok(HandshakeOutcome::Done(SessionOutcome::Exit(
                    AgentExit::Rejected(
                        "Welcome does not match registered workspace scopes or permissions".into(),
                    ),
                )));
            }
            if let Some(device) = device {
                if let Err(error) = device.accept(&device_id, device_token.as_deref(), engines) {
                    return Ok(HandshakeOutcome::Done(SessionOutcome::Exit(
                        AgentExit::Rejected(format!(
                            "cannot save device registration: {error}; check local state and re-pair if needed"
                        )),
                    )));
                }
            } else if let Some(token) = &device_token {
                bind_mount_state(engines, relay_url, token)?;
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
            Ok(HandshakeOutcome::Connected {
                issued_token: device_token,
            })
        }
        RelayMessage::Rejected { reason } => {
            error!(%reason, "relay rejected agent handshake");
            Ok(HandshakeOutcome::Done(SessionOutcome::Exit(
                AgentExit::Rejected(reason),
            )))
        }
        RelayMessage::Revoked { reason } => Ok(HandshakeOutcome::Done(SessionOutcome::Exit(
            AgentExit::Revoked(reason),
        ))),
        _ => bail!("expected Welcome from relay"),
    }
}

fn spawn_outbound_writer<S>(
    mut ws_tx: SplitSink<WebSocketStream<S>, Message>,
    mut out_rx: mpsc::Receiver<AgentMessage>,
    mut write_stop_rx: tokio::sync::oneshot::Receiver<()>,
) -> tokio::task::JoinHandle<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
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
    })
}

fn spawn_access_watchers(
    engines: &HashMap<String, Arc<Mount>>,
    out_tx: &mpsc::Sender<AgentMessage>,
) -> tokio::task::JoinSet<()> {
    let mut review_tasks = tokio::task::JoinSet::new();
    for (workspace_id, engine) in engines {
        let Some(mut changes) = engine.watch_access() else {
            continue;
        };
        let engine = Arc::clone(engine);
        let workspace_id = workspace_id.clone();
        let tx = out_tx.clone();
        review_tasks.spawn(async move {
            loop {
                changes.borrow_and_update();
                let snapshot = AgentMessage::AccessReviews {
                    workspace_id: workspace_id.clone(),
                    scope_id: engine.scope_id().into(),
                    reviews: engine.access_reviews(),
                };
                if tx.send(snapshot).await.is_err() || changes.changed().await.is_err() {
                    break;
                }
            }
        });
    }
    review_tasks
}

async fn handle_relay_message(
    msg: RelayMessage,
    engines: &Arc<HashMap<String, Arc<Mount>>>,
    probes: &Arc<Semaphore>,
    out_tx: &mpsc::Sender<AgentMessage>,
    observers: &mut Observers,
) -> RelayAction {
    match msg {
        RelayMessage::AccessDecision {
            request_id,
            workspace_id,
            scope_id,
            id,
            decision,
        } => {
            let applied = engines.get(&workspace_id).is_some_and(|engine| {
                engine.scope_id() == scope_id && engine.decide_access(&id, decision)
            });
            if out_tx
                .send(AgentMessage::AccessResult {
                    request_id,
                    applied,
                })
                .await
                .is_err()
            {
                return RelayAction::Break;
            }
        }
        RelayMessage::InvokeTool {
            request_id,
            workspace_id,
            scope_id,
            class,
            remaining_ms,
            tool,
            arguments,
        } => {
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
                return if out_tx.send(response).await.is_err() {
                    RelayAction::Break
                } else {
                    RelayAction::Continue
                };
            };
            let mut is_wait = false;
            let call = match engine.admit(&tool, arguments, |actual| {
                is_wait = actual == mcptun_protocol::AdmissionClass::Wait;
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
                    return if out_tx.send(response).await.is_err() {
                        RelayAction::Break
                    } else {
                        RelayAction::Continue
                    };
                }
            };
            let key = (workspace_id.clone(), scope_id.clone(), request_id.clone());
            observers.observe(key, remaining_ms, is_wait, async move {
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
        RelayMessage::Detach {
            request_id,
            workspace_id,
            scope_id,
        } => {
            observers.detach((workspace_id, scope_id, request_id)).await;
        }
        RelayMessage::ProbeWorkspace {
            request_id,
            workspace_id,
            scope_id,
            remaining_ms,
        } => {
            let Ok(permit) = Arc::clone(probes).try_acquire_owned() else {
                let response = AgentMessage::ProbeResult {
                    request_id,
                    workspace_id,
                    scope_id,
                    result: ProbeResult::Err {
                        message: "agent probe busy; retry later".into(),
                    },
                };
                return if out_tx.send(response).await.is_err() {
                    RelayAction::Break
                } else {
                    RelayAction::Continue
                };
            };
            let engines = Arc::clone(engines);
            let key = (workspace_id.clone(), scope_id.clone(), request_id.clone());
            observers.observe(key, remaining_ms, false, async move {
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
        RelayMessage::Superseded { retired_scopes } => {
            for engine in engines.values() {
                if retired_scopes
                    .iter()
                    .any(|scope| scope == engine.scope_id())
                {
                    engine.stop();
                }
            }
            return RelayAction::Exit(AgentExit::Superseded);
        }
        RelayMessage::Revoked { reason } => {
            for engine in engines.values() {
                engine.stop();
            }
            warn!(%reason, "device revoked by relay; shutting down");
            return RelayAction::Exit(AgentExit::Revoked(reason));
        }
        RelayMessage::Rejected { reason } => return RelayAction::Exit(AgentExit::Rejected(reason)),
        RelayMessage::Welcome { .. } => {
            warn!("unexpected Welcome frame after handshake; closing session");
            return RelayAction::Break;
        }
    }
    RelayAction::Continue
}

async fn run_ws_session<S>(
    ws: WebSocketStream<S>,
    relay_url: &str,
    hello_text: String,
    is_initial_pairing: bool,
    engines: Arc<HashMap<String, Arc<Mount>>>,
    device: Option<&mut crate::device::Device>,
) -> anyhow::Result<SessionOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut ws_tx, mut ws_rx) = ws.split();

    let issued_token = match perform_handshake(
        &mut ws_tx,
        &mut ws_rx,
        relay_url,
        hello_text,
        is_initial_pairing,
        &engines,
        device,
    )
    .await?
    {
        HandshakeOutcome::Connected { issued_token } => issued_token,
        HandshakeOutcome::Done(outcome) => return Ok(outcome),
    };

    let connected_at = tokio::time::Instant::now();
    let (out_tx, out_rx) = mpsc::channel::<AgentMessage>(64);
    let (write_stop_tx, write_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let probes = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));

    let write_task = spawn_outbound_writer(ws_tx, out_rx, write_stop_rx);
    let _review_tasks = spawn_access_watchers(&engines, &out_tx);
    let mut exit = None;
    let mut observers = Observers::default();

    loop {
        let frame_res = tokio::select! {
            biased;
            _ = out_tx.closed() => {
                warn!("outbound agent writer closed; ending session");
                break;
            }
            joined = observers.next(), if !observers.is_empty() => {
                match joined {
                    Ok(Some(reply)) => if out_tx.send(reply).await.is_err() { break; },
                    Ok(None) => {},
                    Err(err) => {
                        warn!(%err, "observer failed; closing connection");
                        break;
                    }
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
            Ok(msg) => {
                match handle_relay_message(msg, &engines, &probes, &out_tx, &mut observers).await {
                    RelayAction::Continue => {}
                    RelayAction::Break => break,
                    RelayAction::Exit(reason) => {
                        exit = Some(reason);
                        break;
                    }
                }
            }
            Err(err) => {
                warn!(%err, "corrupt relay frame; closing session to reconnect");
                break;
            }
        }
    }

    let _ = write_stop_tx.send(());
    observers.shutdown().await;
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

pub(crate) fn build_ws_url(relay_url: &str) -> anyhow::Result<Url> {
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
                    outcome: mcptun_runtime::output::unavailable(outcome),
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
mod tests;
