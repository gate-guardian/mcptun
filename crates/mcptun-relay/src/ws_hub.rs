use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use futures_util::{SinkExt, StreamExt};
use mcptun_protocol::{
    AgentMessage, MAX_FRAME_BYTES, PROTOCOL_VERSION, RelayMessage, WireFrame, compress_wire_frame,
    decode_binary_frame, encode_wire_frame, version_mismatch,
};
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};

use crate::state::{AuthError, RelayState};

const HEARTBEAT_IDLE: Duration = Duration::from_secs(15);
const MAX_OUTBOUND_BATCH: usize = 16;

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
    let first_text = match first_msg {
        Ok(Some(Ok(Message::Text(text)))) => Some(text.to_string()),
        Ok(Some(Ok(Message::Binary(bytes)))) => decode_binary_frame(&bytes).ok(),
        _ => None,
    };
    let hello = match first_text {
        Some(text) => {
            let msg = serde_json::from_str::<AgentMessage>(&text);
            if msg.is_err()
                && let Ok(value) = serde_json::from_str::<serde_json::Value>(&text)
                && let Some(version) = value["protocol_version"]
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                && version != PROTOCOL_VERSION
            {
                let _ = send_relay_msg(
                    &mut ws_tx,
                    &RelayMessage::Rejected {
                        reason: version_mismatch(version),
                    },
                )
                .await;
                return;
            }
            msg
        }
        None => {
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

    let (out_tx, mut out_rx) = mpsc::channel(1);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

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
        Err(AuthError::Revoked) => {
            let _ = send_relay_msg(
                &mut ws_tx,
                &RelayMessage::Revoked {
                    reason: "device revoked by relay administrator".into(),
                },
            )
            .await;
            return;
        }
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
        .send(wire_to_axum(compress_wire_frame(auth.welcome_frame)))
        .await
        .is_err()
    {
        drop(out_rx);
        state.disconnect_device(&device_id, conn_id).await;
        return;
    }

    let Some(mut decisions) = state.network_channel(&device_id, conn_id).await else {
        return;
    };
    let heartbeat = tokio::time::sleep(HEARTBEAT_IDLE);
    tokio::pin!(heartbeat);

    loop {
        tokio::select! {
            Some(msg)=decisions.recv()=>{
                if send_relay_msg(&mut ws_tx,&msg).await.is_err(){break}
            }
            shutdown = &mut shutdown_rx => {
                out_rx.close();
                if let Ok(reason) = shutdown {
                    let _ = send_relay_msg(&mut ws_tx, &reason).await;
                }
                let _ = ws_tx.close().await;
                break;
            }
            () = &mut heartbeat => {
                heartbeat.as_mut().reset(tokio::time::Instant::now() + HEARTBEAT_IDLE);
                if ws_tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
            maybe_out = state.next_frame(conn_id, &mut out_rx) => {
                let Some(first_frame) = maybe_out else {
                    break;
                };
                let mut failed = ws_tx.feed(wire_to_axum(first_frame)).await.is_err();
                if !failed {
                    for _ in 1..MAX_OUTBOUND_BATCH {
                        let Some(next) = state.try_next_frame(conn_id).await else {
                            break;
                        };
                        if ws_tx.feed(wire_to_axum(next)).await.is_err() {
                            failed = true;
                            break;
                        }
                    }
                }
                if failed || ws_tx.flush().await.is_err() {
                    break;
                }
                heartbeat.as_mut().reset(tokio::time::Instant::now() + HEARTBEAT_IDLE);
            }
            maybe_in = ws_rx.next() => {
                match maybe_in {
                    Some(Ok(msg)) => {
                        heartbeat.as_mut().reset(tokio::time::Instant::now() + HEARTBEAT_IDLE);
                        let text = match msg {
                            Message::Text(text) => Some(text.to_string()),
                            Message::Binary(bytes) => match decode_binary_frame(&bytes) {
                                Ok(text) => Some(text),
                                Err(err) => {
                                    warn!(%device_id, conn_id, %err, "failed to decode binary agent frame; closing session");
                                    break;
                                }
                            },
                            Message::Ping(_) | Message::Pong(_) => {
                                state.mark_device_seen(&device_id, conn_id).await;
                                None
                            }
                            Message::Close(_) => break,
                        };
                        let Some(text) = text else {
                            continue;
                        };
                        match serde_json::from_str::<AgentMessage>(&text) {
                            Ok(AgentMessage::NetworkReviews{workspace_id,scope_id,reviews})=>{
                                state.network_snapshot(&device_id,conn_id,&workspace_id,&scope_id,reviews).await;
                            }
                            Ok(AgentMessage::NetworkResult{request_id,applied})=>{
                                state.network_result(&device_id,conn_id,&request_id,applied).await;
                            }
                            Ok(AgentMessage::ToolResult {
                                request_id,
                                workspace_id,
                                scope_id,
                                outcome,
                            }) => {
                                state.mark_device_seen(&device_id, conn_id).await;
                                state
                                    .complete_tool_response(conn_id, &request_id, &workspace_id, &scope_id, outcome)
                                    .await;
                            }
                            Ok(AgentMessage::ProbeResult {
                                request_id,
                                workspace_id,
                                scope_id,
                                result,
                            }) => {
                                state.mark_device_seen(&device_id, conn_id).await;
                                state
                                    .complete_probe_response(conn_id, &request_id, &workspace_id, &scope_id, result)
                                    .await;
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
                    None | Some(Err(_)) => {
                        break;
                    }
                }
            }
        }
    }

    drop(out_rx);
    state.disconnect_device(&device_id, conn_id).await;
    info!(%device_id, conn_id, "agent disconnected");
}

fn wire_to_axum(frame: WireFrame) -> Message {
    match frame {
        WireFrame::Text(text) => Message::Text(text.into()),
        WireFrame::Binary(bytes) => Message::Binary(bytes.into()),
    }
}

async fn send_relay_msg<S>(sink: &mut S, msg: &RelayMessage) -> Result<(), ()>
where
    S: SinkExt<Message> + Unpin,
{
    let frame = encode_wire_frame(msg).map_err(|_| ())?;
    sink.send(wire_to_axum(frame)).await.map_err(|_| ())
}
