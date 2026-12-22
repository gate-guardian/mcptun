use super::*;
impl RelayState {
    pub(crate) async fn complete_tool_response(
        &self,
        conn_id: ConnId,
        request_id: &str,
        workspace_id: &str,
        scope_id: &str,
        outcome: ToolOutcome,
    ) {
        let call = {
            let mut pending = self.lock_pending();
            let Some(conn_map) = pending.get_mut(&conn_id) else {
                return;
            };
            let Some(call) = conn_map.remove_sent(request_id) else {
                return;
            };
            call
        };
        if call.expected_kind != ExpectedResponseKind::Tool
            || call.agent_workspace_id != workspace_id
            || call.scope_id != scope_id
        {
            let _ = call.tx.send(PendingResponse::ProtocolError(format!(
                "mismatched agent response for request '{request_id}'"
            )));
            return;
        }
        let _ = call.tx.send(PendingResponse::Tool(outcome));
    }

    pub(crate) async fn complete_probe_response(
        &self,
        conn_id: ConnId,
        request_id: &str,
        workspace_id: &str,
        scope_id: &str,
        result: ProbeResult,
    ) {
        let call = {
            let mut pending = self.lock_pending();
            let Some(conn_map) = pending.get_mut(&conn_id) else {
                return;
            };
            let Some(call) = conn_map.remove_sent(request_id) else {
                return;
            };
            call
        };
        if call.expected_kind != ExpectedResponseKind::Probe
            || call.agent_workspace_id != workspace_id
            || call.scope_id != scope_id
        {
            let _ = call.tx.send(PendingResponse::ProtocolError(format!(
                "mismatched probe response for request '{request_id}'"
            )));
            return;
        }
        let _ = call.tx.send(PendingResponse::Probe(result));
    }

    pub(crate) async fn fail_pending_request_if_present(
        &self,
        conn_id: ConnId,
        request_id: &str,
        reason: String,
    ) -> bool {
        let call = {
            let mut pending = self.lock_pending();
            let Some(conn_map) = pending.get_mut(&conn_id) else {
                return false;
            };
            let Some(call) = conn_map.remove_sent(request_id) else {
                return false;
            };
            call
        };
        let _ = call.tx.send(PendingResponse::ProtocolError(reason));
        true
    }

    async fn dispatch_pending_request(
        &self,
        conn_id: ConnId,
        tx: &mpsc::Sender<()>,
        msg: RelayMessage,
        timeout: Duration,
    ) -> Result<PendingResponse, DispatchError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let (resp_tx, resp_rx) = oneshot::channel();
        let request_id = {
            let mut pending = self.lock_pending();
            let Some(conn_map) = pending.get_mut(&conn_id) else {
                return Err(DispatchError::Failed(
                    "workspace device connection is closed".into(),
                ));
            };
            if tx.is_closed() {
                return Err(DispatchError::Failed(
                    "agent websocket channel closed".into(),
                ));
            }
            conn_map.enqueue(msg, deadline, resp_tx)?
        };
        let _guard = PendingCallGuard {
            state: self,
            conn_id,
            request_id,
            wake: tx,
        };
        // A full notification channel already has a wakeup pending.
        let _ = tx.try_send(());
        let reply = tokio::time::timeout_at(deadline, resp_rx)
            .await
            .map_err(|_| DispatchError::Timeout)?;
        match reply {
            Ok(PendingResponse::Timeout) => Err(DispatchError::Timeout),
            Ok(PendingResponse::ProtocolError(msg)) => Err(DispatchError::Failed(msg)),
            Ok(resp) => Ok(resp),
            Err(_) => Err(DispatchError::Failed(
                "agent disconnected before replying".into(),
            )),
        }
    }

    pub(crate) async fn invoke_workspace_tool_on_context(
        &self,
        ctx: &AuthorizedWorkspaceContext,
        tool: &str,
        arguments: Value,
    ) -> Result<ToolOutcome, String> {
        let started = Instant::now();
        let (Some(conn_id), Some(tx)) = (ctx.conn_id, ctx.tx.as_ref()) else {
            return Err("workspace device is currently offline".into());
        };
        let request_id = format!("req_{}", Uuid::new_v4());
        let msg = RelayMessage::InvokeTool {
            request_id,
            workspace_id: ctx.agent_workspace_id.clone(),
            scope_id: ctx.scope_id.clone(),
            class: ctx.admission.classify(tool, &arguments),
            remaining_ms: 0,
            tool: tool.to_string(),
            arguments,
        };

        let res = self
            .dispatch_pending_request(conn_id, tx, msg, AGENT_CALL_TIMEOUT)
            .await;
        let duration_ms = started.elapsed().as_millis() as u64;

        match res {
            Ok(PendingResponse::Tool(outcome)) => {
                let (audit_outcome, detail) = match &outcome {
                    ToolOutcome::Report { is_error: true, .. } => ("error", None),
                    ToolOutcome::Report { .. } => ("ok", None),
                    ToolOutcome::Rejected { status, message } => {
                        let tag = match status {
                            ToolErrorCode::PermissionDenied => "denied",
                            ToolErrorCode::Conflict => "conflict",
                            ToolErrorCode::Busy => "busy",
                            ToolErrorCode::InvalidInput => "invalid",
                            ToolErrorCode::IoError
                            | ToolErrorCode::InternalError
                            | ToolErrorCode::OutputTooLarge
                            | ToolErrorCode::Unknown => "error",
                        };
                        (tag, Some(message.clone()))
                    }
                };
                self.record_audit(
                    "mcp",
                    &ctx.mount_id,
                    tool,
                    audit_outcome,
                    duration_ms,
                    detail,
                );
                Ok(outcome)
            }
            Ok(_) => {
                self.record_audit(
                    "mcp",
                    &ctx.mount_id,
                    tool,
                    "error",
                    duration_ms,
                    Some("protocol error".into()),
                );
                Err("unexpected agent response type".into())
            }
            Err(err) => {
                let audit_outcome = err.audit_outcome();
                let busy = matches!(err, DispatchError::Busy(_));
                let message = err.into_message();
                self.record_audit(
                    "mcp",
                    &ctx.mount_id,
                    tool,
                    audit_outcome,
                    duration_ms,
                    Some(message.clone()),
                );
                if busy {
                    Ok(ToolOutcome::Rejected {
                        status: ToolErrorCode::Busy,
                        message,
                    })
                } else {
                    Err(message)
                }
            }
        }
    }

    pub(crate) async fn probe_workspace_for_admin(
        &self,
        mount_id: &str,
    ) -> Result<AdminProbeOutput, (u16, String)> {
        self.probe_workspace_with_timeout(mount_id, PROBE_TIMEOUT)
            .await
    }

    pub(super) async fn probe_workspace_with_timeout(
        &self,
        mount_id: &str,
        timeout: Duration,
    ) -> Result<AdminProbeOutput, (u16, String)> {
        let (agent_workspace_id, scope_id, conn_id, capabilities, tools, tx) = {
            let inner = self.registry.read().await;
            if inner.revoked_mount_ids.contains(mount_id) {
                return Err((403, "device has been revoked".into()));
            }
            let Some(ws) = inner.workspaces.get(mount_id) else {
                return Err((404, format!("workspace '{mount_id}' not found")));
            };
            let Some(dev) = inner.devices.get(&ws.device_id) else {
                return Err((503, "workspace device is missing".into()));
            };
            if dev.revoked {
                return Err((403, "device has been revoked".into()));
            }
            if !dev.online {
                return Err((503, "workspace device is offline".into()));
            }
            let (Some(conn_id), Some(tx)) = (dev.active_conn_id, dev.tx.clone()) else {
                return Err((503, "agent websocket channel unavailable".into()));
            };
            (
                ws.agent_workspace_id.clone(),
                ws.scope_id.clone(),
                conn_id,
                ws.capabilities,
                Arc::clone(&ws.tools),
                tx,
            )
        };

        let started = Instant::now();
        let request_id = format!("probe_{}", Uuid::new_v4());
        let msg = RelayMessage::ProbeWorkspace {
            request_id,
            workspace_id: agent_workspace_id,
            scope_id,
            remaining_ms: 0,
        };
        let res = self
            .dispatch_pending_request(conn_id, &tx, msg, timeout)
            .await;
        let rtt_ms = started.elapsed().as_millis() as u64;

        match res {
            Ok(PendingResponse::Probe(result)) => {
                let (audit_outcome, detail) = match &result {
                    ProbeResult::Ok { sandbox } => ("ok", Some(sandbox.clone())),
                    ProbeResult::Err { message } => ("error", Some(message.clone())),
                };
                self.record_audit(
                    "admin",
                    mount_id,
                    "workspace.probe",
                    audit_outcome,
                    rtt_ms,
                    detail,
                );
                Ok(AdminProbeOutput {
                    capabilities,
                    tools,
                    result,
                    rtt_ms,
                })
            }
            Ok(_) => Err((502, "unexpected probe response type".into())),
            Err(err) => {
                let audit_outcome = err.audit_outcome();
                let code = if matches!(err, DispatchError::Busy(_)) {
                    503
                } else {
                    502
                };
                let message = err.into_message();
                self.record_audit(
                    "admin",
                    mount_id,
                    "workspace.probe",
                    audit_outcome,
                    rtt_ms,
                    Some(message.clone()),
                );
                Err((code, message))
            }
        }
    }
}
