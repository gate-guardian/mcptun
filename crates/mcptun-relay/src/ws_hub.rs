use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use mcptun_protocol::{AgentMessage, MAX_FRAME_BYTES, RelayMessage, encode_frame};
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

    let (out_tx, mut out_rx) = mpsc::channel::<String>(64);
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
    let conn_id = auth.conn_id;
    info!(%device_id, conn_id, %device_name, workspaces = auth.mounted_count, "agent connected");

    if ws_tx
        .send(Message::Text(auth.welcome_frame.into()))
        .await
        .is_err()
    {
        drop(out_rx);
        state.disconnect_device(&device_id, conn_id).await;
        return;
    }

    let mut heartbeat = tokio::time::interval(Duration::from_secs(15));
    heartbeat.tick().await;

    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                out_rx.close();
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
                let Some(frame) = maybe_out else {
                    break;
                };
                if ws_tx.send(Message::Text(frame.into())).await.is_err() {
                    break;
                }
            }
            maybe_in = ws_rx.next() => {
                match maybe_in {
                    Some(Ok(Message::Text(text))) => {
                        match serde_json::from_str::<AgentMessage>(&text) {
                            Ok(AgentMessage::ToolResult {
                                request_id,
                                workspace_id,
                                outcome,
                            }) => {
                                state.mark_device_seen(&device_id, conn_id).await;
                                state
                                    .complete_tool_response(conn_id, &request_id, &workspace_id, outcome)
                                    .await;
                            }
                            Ok(AgentMessage::ProbeResult {
                                request_id,
                                workspace_id,
                                result,
                            }) => {
                                state.mark_device_seen(&device_id, conn_id).await;
                                state
                                    .complete_probe_response(conn_id, &request_id, &workspace_id, result)
                                    .await;
                            }
                            Ok(AgentMessage::Pong { .. }) => {
                                state.mark_device_seen(&device_id, conn_id).await;
                            }
                            Ok(AgentMessage::Hello { .. }) => {
                                warn!(%device_id, conn_id, "unexpected post-handshake Hello; closing session");
                                break;
                            }
                            Err(err) => {
                                let req_id = serde_json::from_str::<serde_json::Value>(&text)
                                    .ok()
                                    .and_then(|v| {
                                        v.get("request_id")
                                            .and_then(|r| r.as_str())
                                            .map(str::to_string)
                                    })
                                    .filter(|s| !s.is_empty());
                                if let Some(req_id) = req_id
                                    && state
                                        .fail_pending_request_if_present(
                                            conn_id,
                                            &req_id,
                                            format!("corrupt agent response frame: {err}"),
                                        )
                                        .await
                                {
                                    warn!(%device_id, conn_id, %req_id, %err, "failed pending request on corrupt agent frame");
                                } else {
                                    warn!(%device_id, conn_id, %err, "unrecoverable corrupt agent frame; closing session");
                                    break;
                                }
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

    drop(out_rx);
    state.disconnect_device(&device_id, conn_id).await;
    info!(%device_id, conn_id, "agent disconnected");
}

async fn send_relay_msg<S>(sink: &mut S, msg: &RelayMessage) -> Result<(), ()>
where
    S: SinkExt<Message> + Unpin,
{
    let text = encode_frame(msg).map_err(|_| ())?;
    sink.send(Message::Text(text.into())).await.map_err(|_| ())
}
