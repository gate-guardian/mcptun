use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use mcptun_protocol::{AgentMessage, MAX_FRAME_BYTES, PROTOCOL_VERSION, RelayMessage};
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};

use crate::state::{AuthError, RelayState};

pub async fn agent_ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<RelayState>>,
) -> Response {
    ws.max_frame_size(MAX_FRAME_BYTES)
        .max_message_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| handle_agent_socket(socket, state))
}

async fn handle_agent_socket(socket: WebSocket, state: Arc<RelayState>) {
    let (mut ws_tx, mut ws_rx) = socket.split();

    let first_msg = tokio::time::timeout(Duration::from_secs(10), ws_rx.next()).await;
    let hello = match first_msg {
        Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str::<AgentMessage>(&text),
        _ => {
            let _ = send_relay_msg(
                &mut ws_tx,
                &RelayMessage::Rejected {
                    reason: "expected Hello message within 10s".into(),
                },
            )
            .await;
            return;
        }
    };

    let Ok(AgentMessage::Hello {
        protocol_version,
        agent_version,
        device_name,
        pair_token,
        device_token,
        workspaces,
    }) = hello
    else {
        let _ = send_relay_msg(
            &mut ws_tx,
            &RelayMessage::Rejected {
                reason: "invalid Hello payload".into(),
            },
        )
        .await;
        return;
    };

    let (out_tx, mut out_rx) = mpsc::channel::<RelayMessage>(64);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let auth = match state
        .authenticate_agent(
            protocol_version,
            agent_version,
            device_name.clone(),
            pair_token,
            device_token,
            workspaces,
            out_tx,
            shutdown_tx,
        )
        .await
    {
        Ok(ok) => ok,
        Err(AuthError::Rejected(reason)) => {
            warn!(%device_name, %reason, "rejected agent connection");
            let _ = send_relay_msg(&mut ws_tx, &RelayMessage::Rejected { reason }).await;
            return;
        }
    };

    let device_id = auth.device_id.clone();
    info!(%device_id, %device_name, workspaces = auth.mounted.len(), "agent connected");

    let welcome = RelayMessage::Welcome {
        protocol_version: PROTOCOL_VERSION,
        device_id: device_id.clone(),
        device_token: auth.issued_device_token,
        workspaces: auth.mounted,
    };

    if send_relay_msg(&mut ws_tx, &welcome).await.is_err() {
        state.disconnect_device(&device_id).await;
        return;
    }

    let mut heartbeat = tokio::time::interval(Duration::from_secs(15));
    heartbeat.tick().await;

    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                let _ = send_relay_msg(
                    &mut ws_tx,
                    &RelayMessage::Revoked {
                        reason: "session terminated by relay".into(),
                    },
                )
                .await;
                let _ = ws_tx.close().await;
                break;
            }
            _ = heartbeat.tick() => {
                if ws_tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
                let ping = RelayMessage::Ping {
                    ts_ms: Utc::now().timestamp_millis(),
                };
                if send_relay_msg(&mut ws_tx, &ping).await.is_err() {
                    break;
                }
            }
            maybe_out = out_rx.recv() => {
                let Some(msg) = maybe_out else {
                    break;
                };
                let is_revoked = matches!(msg, RelayMessage::Revoked { .. });
                if send_relay_msg(&mut ws_tx, &msg).await.is_err() {
                    break;
                }
                if is_revoked {
                    let _ = ws_tx.close().await;
                    break;
                }
            }
            maybe_in = ws_rx.next() => {
                match maybe_in {
                    Some(Ok(Message::Text(text))) => {
                        match serde_json::from_str::<AgentMessage>(&text) {
                            Ok(msg @ AgentMessage::ToolResult { .. }) => {
                                if let AgentMessage::ToolResult { ref request_id, .. } = msg {
                                    let req_id = request_id.clone();
                                    state.mark_device_seen(&device_id).await;
                                    state.complete_tool_call(&req_id, msg).await;
                                }
                            }
                            Ok(AgentMessage::Pong { .. }) => {
                                state.mark_device_seen(&device_id).await;
                            }
                            Ok(AgentMessage::Hello { .. }) => {}
                            Err(err) => {
                                warn!(%device_id, %err, "failed to parse agent frame");
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if ws_tx.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                        break;
                    }
                    Some(Ok(_)) => {}
                }
            }
        }
    }

    state.disconnect_device(&device_id).await;
    info!(%device_id, "agent disconnected");
}

async fn send_relay_msg<S>(sink: &mut S, msg: &RelayMessage) -> Result<(), ()>
where
    S: SinkExt<Message> + Unpin,
{
    let text = serde_json::to_string(msg).map_err(|_| ())?;
    sink.send(Message::Text(text.into())).await.map_err(|_| ())
}
