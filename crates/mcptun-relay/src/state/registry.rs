use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use mcptun_protocol::{
    Capabilities, MountedWorkspaceInfo, PROTOCOL_VERSION, ProbeResult, RelayMessage,
    ToolDefinition, ToolErrorCode, ToolOutcome, WorkspaceRegistration, encode_frame,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use super::audit::push_audit;
use super::oauth::invalidate_mounts_locked;
use super::util::{random_hex_token, sha256_hex, short_id};
use super::{
    AuditEvent, AuthError, AuthenticatedAgent, ConnId, ExpectedResponseKind, PendingCall,
    PendingResponse, RelayState,
};

const PAIR_TOKEN_TTL: Duration = Duration::from_secs(600);
const AGENT_CALL_TIMEOUT: Duration = Duration::from_secs(75);
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub(super) struct PairTokenRecord {
    pub(super) expires_at: Instant,
    pub(super) used: bool,
}

#[derive(Debug)]
pub(super) struct DeviceRecord {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) agent_version: String,
    pub(super) token_hash: String,
    pub(super) online: bool,
    pub(super) revoked: bool,
    pub(super) active_conn_id: Option<ConnId>,
    pub(super) connected_at: DateTime<Utc>,
    pub(super) last_seen: DateTime<Utc>,
    pub(super) mount_ids: Vec<String>,
    pub(super) tx: Option<mpsc::Sender<String>>,
    pub(super) shutdown_tx: Option<oneshot::Sender<()>>,
}

#[derive(Debug, Clone)]
pub(super) struct WorkspaceRecord {
    pub(super) mount_id: String,
    pub(super) agent_workspace_id: String,
    pub(super) name: String,
    pub(super) device_id: String,
    pub(super) device_name: String,
    pub(super) root_label: String,
    pub(super) root_fingerprint: String,
    pub(super) capabilities: Capabilities,
    pub(super) tools: Arc<[ToolDefinition]>,
    pub(super) mcp_token: Option<String>,
    pub(super) mcp_token_hash: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuthorizedWorkspaceContext {
    pub mount_id: String,
    pub agent_workspace_id: String,
    pub device_id: String,
    pub conn_id: Option<ConnId>,
    pub capabilities: Capabilities,
    pub tools: Arc<[ToolDefinition]>,
    tx: Option<mpsc::Sender<String>>,
}

#[derive(Debug)]
pub struct AdminProbeOutput {
    pub capabilities: Capabilities,
    pub tools: Arc<[ToolDefinition]>,
    pub result: ProbeResult,
    pub rtt_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MintedPairToken {
    pub pair_token: String,
    pub expires_at: DateTime<Utc>,
    pub relay_url: String,
    pub join_command: String,
}

#[derive(Debug, Clone)]
pub struct McpAuthRejection {
    pub status_code: u16,
    pub message: String,
    pub challenge_bearer: bool,
    pub insufficient_scope: bool,
}

fn is_valid_workspace_id(id: &str) -> bool {
    !id.is_empty()
        && id != "__all__"
        && id != "."
        && id != ".."
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn validate_hello_payload(
    protocol_version: u32,
    agent_version: &str,
    device_name: &str,
    workspaces: &[WorkspaceRegistration],
) -> Result<(), AuthError> {
    if protocol_version != PROTOCOL_VERSION {
        return Err(AuthError::Rejected(format!(
            "unsupported wire protocol version {protocol_version}; expected {PROTOCOL_VERSION}"
        )));
    }
    if agent_version.trim().is_empty() {
        return Err(AuthError::Rejected(
            "agent_version must not be empty".into(),
        ));
    }
    if device_name.trim().is_empty() {
        return Err(AuthError::Rejected("device_name must not be empty".into()));
    }
    if workspaces.is_empty() {
        return Err(AuthError::Rejected(
            "agent must mount at least one workspace".into(),
        ));
    }

    let mut seen_ws_ids = HashSet::with_capacity(workspaces.len());
    for reg in workspaces {
        if !is_valid_workspace_id(&reg.agent_workspace_id) {
            return Err(AuthError::Rejected(format!(
                "invalid agent_workspace_id '{}': must match [A-Za-z0-9._-]+ and not be '.'/'..'/'__all__'",
                reg.agent_workspace_id
            )));
        }
        if !seen_ws_ids.insert(reg.agent_workspace_id.as_str()) {
            return Err(AuthError::Rejected(format!(
                "duplicate workspace id '{}' in Hello",
                reg.agent_workspace_id
            )));
        }
        if reg.name.trim().is_empty() {
            return Err(AuthError::Rejected(format!(
                "workspace '{}' name must not be empty",
                reg.agent_workspace_id
            )));
        }
        if reg.root_label.trim().is_empty() {
            return Err(AuthError::Rejected(format!(
                "workspace '{}' root_label must not be empty",
                reg.agent_workspace_id
            )));
        }
        if reg.root_fingerprint.trim().is_empty() {
            return Err(AuthError::Rejected(format!(
                "workspace '{}' root_fingerprint must not be empty",
                reg.agent_workspace_id
            )));
        }

        let mut seen_tools = HashSet::with_capacity(reg.tools.len());
        for tool in &reg.tools {
            if tool.name.trim().is_empty() {
                return Err(AuthError::Rejected(format!(
                    "workspace '{}' contains a tool with empty name",
                    reg.agent_workspace_id
                )));
            }
            if !seen_tools.insert(tool.name.as_str()) {
                return Err(AuthError::Rejected(format!(
                    "duplicate tool '{}' in workspace '{}'",
                    tool.name, reg.agent_workspace_id
                )));
            }
            if !tool.input_schema.is_object() {
                return Err(AuthError::Rejected(format!(
                    "tool '{}' inputSchema must be a JSON object",
                    tool.name
                )));
            }
            if tool.extra.contains_key("outputSchema") || tool.extra.contains_key("execution") {
                return Err(AuthError::Rejected(format!(
                    "tool '{}' declares unsupported v2 extension field (outputSchema/execution)",
                    tool.name
                )));
            }
        }
    }
    Ok(())
}

struct PendingCallGuard<'a> {
    state: &'a RelayState,
    conn_id: ConnId,
    request_id: String,
    active: bool,
}

impl PendingCallGuard<'_> {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for PendingCallGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut pending = self.state.lock_pending();
            if let Some(conn_map) = pending.get_mut(&self.conn_id) {
                conn_map.remove(&self.request_id);
            }
        }
    }
}

impl RelayState {
    fn lock_pending(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<ConnId, HashMap<String, PendingCall>>> {
        self.pending_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub async fn mint_pair_token(&self) -> MintedPairToken {
        let raw = format!("pair_{}", random_hex_token(16));
        let token_hash = sha256_hex(&raw);
        let now_utc = Utc::now();
        let expires_at = Instant::now() + PAIR_TOKEN_TTL;
        let expires_at_utc = now_utc + chrono::Duration::seconds(PAIR_TOKEN_TTL.as_secs() as i64);

        let mut inner = self.registry.write().await;
        let now_inst = Instant::now();
        inner
            .pair_tokens
            .retain(|_, rec| !rec.used && rec.expires_at > now_inst);

        inner.pair_tokens.insert(
            token_hash,
            PairTokenRecord {
                expires_at,
                used: false,
            },
        );

        let relay_url = inner
            .public_url
            .clone()
            .unwrap_or_else(|| self.config.base_url());
        let join_command = format!("MCPTUN_PAIR_TOKEN={raw} mcptun join {relay_url} .");

        MintedPairToken {
            pair_token: raw,
            expires_at: expires_at_utc,
            relay_url,
            join_command,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn authenticate_agent(
        &self,
        protocol_version: u32,
        agent_version: String,
        device_name: String,
        pair_token: Option<String>,
        device_token: Option<String>,
        workspaces: Vec<WorkspaceRegistration>,
        tx: mpsc::Sender<String>,
        shutdown_tx: oneshot::Sender<()>,
    ) -> Result<AuthenticatedAgent, AuthError> {
        validate_hello_payload(protocol_version, &agent_version, &device_name, &workspaces)?;

        let mut inner = self.registry.write().await;
        let now_utc = Utc::now();
        let now_inst = Instant::now();

        // Phase 1: Validate credentials without mutating state.
        let (device_id, pair_hash_to_consume, issued_device_token, new_dev_tok_hash) = if let Some(
            raw_dev_tok,
        ) =
            device_token
        {
            let tok_hash = sha256_hex(raw_dev_tok.trim());
            let Some(dev) = inner.devices.values().find(|d| d.token_hash == tok_hash) else {
                return Err(AuthError::Rejected("invalid device token".into()));
            };
            if dev.revoked {
                return Err(AuthError::Rejected("device has been revoked".into()));
            }
            (dev.id.clone(), None, None, None)
        } else if let Some(raw_pair) = pair_token {
            let pair_hash = sha256_hex(raw_pair.trim());
            let Some(rec) = inner.pair_tokens.get(&pair_hash) else {
                return Err(AuthError::Rejected("invalid pair token".into()));
            };
            if rec.used {
                return Err(AuthError::Rejected(
                        "pair token already used; mint a new pair token and re-pair if the previous handshake did not receive device credentials"
                            .into(),
                    ));
            }
            if rec.expires_at <= now_inst {
                return Err(AuthError::Rejected("pair token expired".into()));
            }
            let dev_id = format!("dev_{}", short_id());
            let raw_dev_tok = format!("devtok_{}", random_hex_token(24));
            let dev_hash = sha256_hex(&raw_dev_tok);
            (dev_id, Some(pair_hash), Some(raw_dev_tok), Some(dev_hash))
        } else {
            return Err(AuthError::Rejected(
                "missing pair_token or device_token".into(),
            ));
        };

        // Phase 2: Prepare candidate workspace mappings, token decisions, and Welcome frame.
        let existing_by_agent_id: HashMap<String, WorkspaceRecord> = inner
            .workspaces
            .values()
            .filter(|w| w.device_id == device_id)
            .map(|w| (w.agent_workspace_id.clone(), w.clone()))
            .collect();

        // Occupied mount IDs include all other devices' workspaces plus this device's preserved mount IDs.
        let mut occupied_mount_ids: HashSet<String> = inner
            .workspaces
            .values()
            .filter(|w| w.device_id != device_id)
            .map(|w| w.mount_id.clone())
            .collect();

        let mut assigned_mount_ids: Vec<Option<String>> = vec![None; workspaces.len()];
        for (idx, reg) in workspaces.iter().enumerate() {
            if let Some(prev) = existing_by_agent_id.get(&reg.agent_workspace_id) {
                occupied_mount_ids.insert(prev.mount_id.clone());
                assigned_mount_ids[idx] = Some(prev.mount_id.clone());
            }
        }
        for (idx, reg) in workspaces.iter().enumerate() {
            if assigned_mount_ids[idx].is_some() {
                continue;
            }
            let mut candidate = reg.agent_workspace_id.clone();
            if occupied_mount_ids.contains(&candidate) {
                loop {
                    let suffixed = format!("{}-{}", reg.agent_workspace_id, short_id());
                    if !occupied_mount_ids.contains(&suffixed) {
                        candidate = suffixed;
                        break;
                    }
                }
            }
            occupied_mount_ids.insert(candidate.clone());
            assigned_mount_ids[idx] = Some(candidate);
        }

        let mut invalidated_mount_ids: HashSet<String> = HashSet::new();
        let preserved_mount_ids: HashSet<String> = existing_by_agent_id
            .iter()
            .filter(|(agent_id, _)| {
                workspaces
                    .iter()
                    .any(|reg| &reg.agent_workspace_id == *agent_id)
            })
            .map(|(_, prev)| prev.mount_id.clone())
            .collect();

        for prev in existing_by_agent_id.values() {
            if !preserved_mount_ids.contains(&prev.mount_id) {
                invalidated_mount_ids.insert(prev.mount_id.clone());
            }
        }

        let mut mounted = Vec::with_capacity(workspaces.len());
        let mut new_records = Vec::with_capacity(workspaces.len());
        let mut new_mount_ids = Vec::with_capacity(workspaces.len());

        for (idx, reg) in workspaces.into_iter().enumerate() {
            let mount_id = assigned_mount_ids[idx].take().expect("mount_id assigned");
            let prev = existing_by_agent_id.get(&reg.agent_workspace_id);
            let expanded_or_root_changed = prev.is_some_and(|old| {
                reg.capabilities.expands(&old.capabilities)
                    || reg.root_fingerprint != old.root_fingerprint
            });
            if expanded_or_root_changed {
                invalidated_mount_ids.insert(mount_id.clone());
            }

            let raw_mcp_token = if self.config.require_mcp_auth {
                match prev {
                    Some(old) if !expanded_or_root_changed && old.mcp_token.is_some() => {
                        old.mcp_token.clone()
                    }
                    _ => Some(format!("mcp_{}", random_hex_token(16))),
                }
            } else {
                None
            };
            let mcp_token_hash = raw_mcp_token.as_deref().map(sha256_hex);
            let tools: Arc<[ToolDefinition]> = Arc::from(reg.tools);

            new_records.push(WorkspaceRecord {
                mount_id: mount_id.clone(),
                agent_workspace_id: reg.agent_workspace_id.clone(),
                name: reg.name.clone(),
                device_id: device_id.clone(),
                device_name: device_name.clone(),
                root_label: reg.root_label,
                root_fingerprint: reg.root_fingerprint,
                capabilities: reg.capabilities,
                tools,
                mcp_token: raw_mcp_token.clone(),
                mcp_token_hash,
            });
            new_mount_ids.push(mount_id.clone());
            mounted.push(MountedWorkspaceInfo {
                mount_id,
                agent_workspace_id: reg.agent_workspace_id,
                name: reg.name,
                mcp_path: format!("/d/{}/mcp", new_mount_ids.last().expect("mount_id pushed")),
                capabilities: reg.capabilities,
                mcp_token: raw_mcp_token,
            });
        }

        let welcome = RelayMessage::Welcome {
            protocol_version: PROTOCOL_VERSION,
            device_id: device_id.clone(),
            device_token: issued_device_token,
            workspaces: mounted,
        };
        let welcome_frame = encode_frame(&welcome)
            .map_err(|err| AuthError::Rejected(format!("Welcome frame exceeds limit: {err}")))?;

        // Phase 3: Atomic commit under registry -> oauth -> pending_calls with no awaits.
        let (old_shutdown_tx, conn_id, mounted_count) = {
            let mut oauth = self.oauth.write().await;
            let mut pending = self.lock_pending();

            inner.next_conn_id += 1;
            let conn_id = inner.next_conn_id;

            if let Some(pair_hash) = pair_hash_to_consume
                && let Some(rec) = inner.pair_tokens.get_mut(&pair_hash)
            {
                rec.used = true;
            }

            let (old_conn_id, old_shutdown_tx, old_mount_ids) =
                if let Some(dev) = inner.devices.get_mut(&device_id) {
                    let old_conn = dev.active_conn_id.replace(conn_id);
                    let old_shut = dev.shutdown_tx.replace(shutdown_tx);
                    let old_mounts = std::mem::replace(&mut dev.mount_ids, new_mount_ids);
                    dev.name = device_name.clone();
                    dev.agent_version = agent_version;
                    dev.online = true;
                    dev.last_seen = now_utc;
                    dev.tx = Some(tx);
                    (old_conn, old_shut, old_mounts)
                } else {
                    inner.devices.insert(
                        device_id.clone(),
                        DeviceRecord {
                            id: device_id.clone(),
                            name: device_name.clone(),
                            agent_version,
                            token_hash: new_dev_tok_hash.expect("new device token hash"),
                            online: true,
                            revoked: false,
                            active_conn_id: Some(conn_id),
                            connected_at: now_utc,
                            last_seen: now_utc,
                            mount_ids: new_mount_ids,
                            tx: Some(tx),
                            shutdown_tx: Some(shutdown_tx),
                        },
                    );
                    (None, None, Vec::new())
                };

            for old_mount in old_mount_ids {
                inner.workspaces.remove(&old_mount);
            }
            let mounted_count = new_records.len();
            for rec in new_records {
                inner.revoked_mount_ids.remove(&rec.mount_id);
                inner.workspaces.insert(rec.mount_id.clone(), rec);
            }

            invalidate_mounts_locked(&mut oauth, &invalidated_mount_ids);
            if let Some(old_id) = old_conn_id {
                pending.remove(&old_id);
            }
            pending.insert(conn_id, HashMap::new());
            (old_shutdown_tx, conn_id, mounted_count)
        };
        drop(inner);

        if let Some(old_shut) = old_shutdown_tx {
            let _ = old_shut.send(());
        }

        push_audit(
            &mut *self.audit.lock().await,
            AuditEvent {
                id: short_id(),
                timestamp: now_utc,
                actor: device_name,
                workspace_id: "-".into(),
                tool: "agent.connect".into(),
                outcome: "ok".into(),
                duration_ms: 0,
                detail: Some(format!(
                    "device={device_id} conn={conn_id} workspaces={mounted_count}"
                )),
            },
        );

        Ok(AuthenticatedAgent {
            device_id,
            conn_id,
            welcome_frame,
            mounted_count,
        })
    }

    pub async fn mark_device_seen(&self, device_id: &str, conn_id: ConnId) {
        let mut inner = self.registry.write().await;
        if let Some(dev) = inner.devices.get_mut(device_id)
            && dev.active_conn_id == Some(conn_id)
        {
            dev.last_seen = Utc::now();
        }
    }

    /// Cleans up a disconnected connection generation. Callers MUST close/drop
    /// `out_rx` before calling this so no post-cleanup sends can succeed.
    pub async fn disconnect_device(&self, device_id: &str, conn_id: ConnId) {
        let mut inner = self.registry.write().await;
        if let Some(dev) = inner.devices.get_mut(device_id)
            && dev.active_conn_id == Some(conn_id)
        {
            dev.online = false;
            dev.active_conn_id = None;
            dev.tx = None;
            dev.shutdown_tx = None;
            dev.last_seen = Utc::now();
        }
        let mut pending = self.lock_pending();
        pending.remove(&conn_id);
    }

    pub async fn revoke_device(&self, device_id: &str) -> bool {
        let (dev_name, tx, shutdown, revoked_mounts) = {
            let mut inner = self.registry.write().await;
            if !inner.devices.contains_key(device_id) {
                return false;
            }
            let mut oauth = self.oauth.write().await;
            let mut pending = self.lock_pending();

            let dev = inner
                .devices
                .get_mut(device_id)
                .expect("device existence verified under registry write lock");
            dev.revoked = true;
            dev.online = false;
            let old_conn = dev.active_conn_id.take();
            let dev_name = dev.name.clone();
            let tx = dev.tx.take();
            let shutdown = dev.shutdown_tx.take();
            let mount_ids = std::mem::take(&mut dev.mount_ids);

            let mut revoked_set = HashSet::with_capacity(mount_ids.len());
            for mid in mount_ids {
                inner.workspaces.remove(&mid);
                inner.revoked_mount_ids.insert(mid.clone());
                revoked_set.insert(mid);
            }

            invalidate_mounts_locked(&mut oauth, &revoked_set);
            if let Some(cid) = old_conn {
                pending.remove(&cid);
            }
            (dev_name, tx, shutdown, revoked_set.len())
        };

        if let Some(tx) = tx
            && let Ok(frame) = encode_frame(&RelayMessage::Revoked {
                reason: "revoked by relay administrator".into(),
            })
        {
            let _ = tx.try_send(frame);
        }
        if let Some(shutdown) = shutdown {
            let _ = shutdown.send(());
        }

        push_audit(
            &mut *self.audit.lock().await,
            AuditEvent {
                id: short_id(),
                timestamp: Utc::now(),
                actor: "admin".into(),
                workspace_id: "-".into(),
                tool: "device.revoke".into(),
                outcome: "ok".into(),
                duration_ms: 0,
                detail: Some(format!(
                    "revoked {dev_name} ({device_id}, mounts={revoked_mounts})"
                )),
            },
        );
        true
    }

    pub async fn complete_tool_response(
        &self,
        conn_id: ConnId,
        request_id: &str,
        workspace_id: &str,
        outcome: ToolOutcome,
    ) {
        let call = {
            let mut pending = self.lock_pending();
            let Some(conn_map) = pending.get_mut(&conn_id) else {
                return;
            };
            let Some(call) = conn_map.remove(request_id) else {
                return;
            };
            call
        };
        if call.expected_kind != ExpectedResponseKind::Tool
            || call.agent_workspace_id != workspace_id
        {
            let _ = call.tx.send(PendingResponse::ProtocolError(format!(
                "mismatched agent response for request '{request_id}'"
            )));
            return;
        }
        let _ = call.tx.send(PendingResponse::Tool(outcome));
    }

    pub async fn complete_probe_response(
        &self,
        conn_id: ConnId,
        request_id: &str,
        workspace_id: &str,
        result: ProbeResult,
    ) {
        let call = {
            let mut pending = self.lock_pending();
            let Some(conn_map) = pending.get_mut(&conn_id) else {
                return;
            };
            let Some(call) = conn_map.remove(request_id) else {
                return;
            };
            call
        };
        if call.expected_kind != ExpectedResponseKind::Probe
            || call.agent_workspace_id != workspace_id
        {
            let _ = call.tx.send(PendingResponse::ProtocolError(format!(
                "mismatched probe response for request '{request_id}'"
            )));
            return;
        }
        let _ = call.tx.send(PendingResponse::Probe(result));
    }

    pub async fn fail_pending_request_if_present(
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
            let Some(call) = conn_map.remove(request_id) else {
                return false;
            };
            call
        };
        let _ = call.tx.send(PendingResponse::ProtocolError(reason));
        true
    }

    pub async fn get_workspace_for_mcp(
        &self,
        mount_id: &str,
        bearer_token: Option<&str>,
    ) -> Result<AuthorizedWorkspaceContext, McpAuthRejection> {
        let inner = self.registry.read().await;
        if inner.revoked_mount_ids.contains(mount_id) {
            return Err(McpAuthRejection {
                status_code: 403,
                message: "device has been revoked".into(),
                challenge_bearer: false,
                insufficient_scope: false,
            });
        }
        let Some(ws) = inner.workspaces.get(mount_id) else {
            return Err(McpAuthRejection {
                status_code: 404,
                message: format!("workspace '{mount_id}' not found"),
                challenge_bearer: false,
                insufficient_scope: false,
            });
        };
        let Some(dev) = inner.devices.get(&ws.device_id) else {
            return Err(McpAuthRejection {
                status_code: 503,
                message: "workspace device is missing".into(),
                challenge_bearer: false,
                insufficient_scope: false,
            });
        };
        if dev.revoked {
            return Err(McpAuthRejection {
                status_code: 403,
                message: "device has been revoked".into(),
                challenge_bearer: false,
                insufficient_scope: false,
            });
        }
        if let Some(expected_hash) = &ws.mcp_token_hash {
            let Some(supplied) = bearer_token else {
                return Err(McpAuthRejection {
                    status_code: 401,
                    message: "missing Bearer token".into(),
                    challenge_bearer: true,
                    insufficient_scope: false,
                });
            };
            let supplied_hash = sha256_hex(supplied);
            if supplied_hash != *expected_hash {
                let now = Instant::now();
                let oauth = self.oauth.read().await;
                let Some(grant) = oauth
                    .oauth_grants
                    .values()
                    .find(|g| g.access_token_hash == supplied_hash)
                else {
                    return Err(McpAuthRejection {
                        status_code: 401,
                        message: "invalid Bearer token".into(),
                        challenge_bearer: true,
                        insufficient_scope: false,
                    });
                };
                if grant.revoked || grant.access_expires_at <= now {
                    return Err(McpAuthRejection {
                        status_code: 401,
                        message: "OAuth access token expired or revoked".into(),
                        challenge_bearer: true,
                        insufficient_scope: false,
                    });
                }
                if !grant.workspace_ids.iter().any(|id| id == mount_id) {
                    return Err(McpAuthRejection {
                        status_code: 403,
                        message: format!("OAuth grant does not include workspace '{mount_id}'"),
                        challenge_bearer: true,
                        insufficient_scope: true,
                    });
                }
            }
        }

        let (conn_id, tx) = if dev.online {
            (dev.active_conn_id, dev.tx.clone())
        } else {
            (None, None)
        };

        Ok(AuthorizedWorkspaceContext {
            mount_id: ws.mount_id.clone(),
            agent_workspace_id: ws.agent_workspace_id.clone(),
            device_id: ws.device_id.clone(),
            conn_id,
            capabilities: ws.capabilities,
            tools: Arc::clone(&ws.tools),
            tx,
        })
    }

    pub async fn rotate_workspace_mcp_token(&self, mount_id: &str) -> Option<String> {
        let raw = {
            let mut inner = self.registry.write().await;
            let ws = inner.workspaces.get_mut(mount_id)?;
            let raw = format!("mcp_{}", random_hex_token(16));
            ws.mcp_token_hash = Some(sha256_hex(&raw));
            ws.mcp_token = Some(raw.clone());
            raw
        };
        push_audit(
            &mut *self.audit.lock().await,
            AuditEvent {
                id: short_id(),
                timestamp: Utc::now(),
                actor: "admin".into(),
                workspace_id: mount_id.to_string(),
                tool: "workspace.rotate_token".into(),
                outcome: "ok".into(),
                duration_ms: 0,
                detail: Some("rotated MCP bearer token".into()),
            },
        );
        Some(raw)
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_pending_request(
        &self,
        conn_id: ConnId,
        device_id: &str,
        agent_workspace_id: &str,
        tx: &mpsc::Sender<String>,
        request_id: String,
        msg: &RelayMessage,
        expected_kind: ExpectedResponseKind,
        timeout: Duration,
    ) -> Result<PendingResponse, String> {
        let frame = encode_frame(msg).map_err(|e| format!("request exceeds frame limit: {e}"))?;
        let (resp_tx, resp_rx) = oneshot::channel();
        {
            let mut pending = self.lock_pending();
            let Some(conn_map) = pending.get_mut(&conn_id) else {
                return Err("workspace device connection is closed".into());
            };
            if tx.is_closed() {
                return Err("agent websocket channel closed".into());
            }
            conn_map.insert(
                request_id.clone(),
                PendingCall {
                    device_id: device_id.to_string(),
                    agent_workspace_id: agent_workspace_id.to_string(),
                    expected_kind,
                    tx: resp_tx,
                },
            );
        }
        let mut guard = PendingCallGuard {
            state: self,
            conn_id,
            request_id,
            active: true,
        };

        let deadline = tokio::time::Instant::now() + timeout;
        match tokio::time::timeout_at(deadline, tx.send(frame)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err("failed to send request to agent".into()),
            Err(_) => return Err("agent request timed out".into()),
        }

        match tokio::time::timeout_at(deadline, resp_rx).await {
            Ok(Ok(PendingResponse::ProtocolError(msg))) => {
                guard.disarm();
                Err(msg)
            }
            Ok(Ok(resp)) => {
                guard.disarm();
                Ok(resp)
            }
            Ok(Err(_)) => {
                guard.disarm();
                Err("agent disconnected before replying".into())
            }
            Err(_) => Err("agent request timed out".into()),
        }
    }

    pub async fn invoke_workspace_tool_on_context(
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
            request_id: request_id.clone(),
            workspace_id: ctx.agent_workspace_id.clone(),
            tool: tool.to_string(),
            arguments,
        };

        let res = self
            .dispatch_pending_request(
                conn_id,
                &ctx.device_id,
                &ctx.agent_workspace_id,
                tx,
                request_id,
                &msg,
                ExpectedResponseKind::Tool,
                AGENT_CALL_TIMEOUT,
            )
            .await;
        let duration_ms = started.elapsed().as_millis() as u64;

        match res {
            Ok(PendingResponse::Tool(outcome)) => {
                let (audit_outcome, detail) = match &outcome {
                    ToolOutcome::Ok { .. } => ("ok", None),
                    ToolOutcome::Err { status, message } => {
                        let tag = match status {
                            ToolErrorCode::PermissionDenied => "denied",
                            ToolErrorCode::Conflict => "conflict",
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
                )
                .await;
                Ok(outcome)
            }
            Ok(PendingResponse::Probe(_)) | Ok(PendingResponse::ProtocolError(_)) => {
                self.record_audit(
                    "mcp",
                    &ctx.mount_id,
                    tool,
                    "error",
                    duration_ms,
                    Some("protocol error".into()),
                )
                .await;
                Err("unexpected agent response type".into())
            }
            Err(err) => {
                let audit_outcome = if err.contains("timed out") {
                    "timeout"
                } else {
                    "error"
                };
                self.record_audit(
                    "mcp",
                    &ctx.mount_id,
                    tool,
                    audit_outcome,
                    duration_ms,
                    Some(err.clone()),
                )
                .await;
                Err(err)
            }
        }
    }

    pub async fn probe_workspace_for_admin(
        &self,
        mount_id: &str,
    ) -> Result<AdminProbeOutput, (u16, String)> {
        self.probe_workspace_with_timeout(mount_id, PROBE_TIMEOUT)
            .await
    }

    async fn probe_workspace_with_timeout(
        &self,
        mount_id: &str,
        timeout: Duration,
    ) -> Result<AdminProbeOutput, (u16, String)> {
        let (device_id, agent_workspace_id, conn_id, capabilities, tools, tx) = {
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
                ws.device_id.clone(),
                ws.agent_workspace_id.clone(),
                conn_id,
                ws.capabilities,
                Arc::clone(&ws.tools),
                tx,
            )
        };

        let started = Instant::now();
        let request_id = format!("probe_{}", Uuid::new_v4());
        let msg = RelayMessage::ProbeWorkspace {
            request_id: request_id.clone(),
            workspace_id: agent_workspace_id.clone(),
        };
        let res = self
            .dispatch_pending_request(
                conn_id,
                &device_id,
                &agent_workspace_id,
                &tx,
                request_id,
                &msg,
                ExpectedResponseKind::Probe,
                timeout,
            )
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
                )
                .await;
                Ok(AdminProbeOutput {
                    capabilities,
                    tools,
                    result,
                    rtt_ms,
                })
            }
            Ok(_) => Err((502, "unexpected probe response type".into())),
            Err(err) => {
                self.record_audit(
                    "admin",
                    mount_id,
                    "workspace.probe",
                    "error",
                    rtt_ms,
                    Some(err.clone()),
                )
                .await;
                Err((502, err))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::RelayConfig;

    fn test_state() -> Arc<RelayState> {
        RelayState::new(RelayConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            admin_listen: "127.0.0.1:0".parse().unwrap(),
            public_url: None,
            admin_token: "t".into(),
            require_mcp_auth: false,
            bootstrap_pair: false,
        })
    }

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
            agent_workspace_id: id.into(),
            name: id.into(),
            root_label: "/tmp/ws".into(),
            root_fingerprint: "fp1".into(),
            capabilities: Capabilities::read_only(),
            tools: vec![ToolDefinition {
                name: "list_dir".into(),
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
            let mut map_a = HashMap::new();
            map_a.insert(
                "req_a".into(),
                PendingCall {
                    device_id: "dev_a".into(),
                    agent_workspace_id: "ws".into(),
                    expected_kind: ExpectedResponseKind::Tool,
                    tx: tx_a,
                },
            );
            let mut map_b = HashMap::new();
            map_b.insert(
                "req_b".into(),
                PendingCall {
                    device_id: "dev_b".into(),
                    agent_workspace_id: "ws".into(),
                    expected_kind: ExpectedResponseKind::Tool,
                    tx: tx_b,
                },
            );
            pending.insert(1, map_a);
            pending.insert(2, map_b);
        }

        state.disconnect_device("dev_a", 1).await;

        assert!(rx_a.await.is_err());
        state
            .complete_tool_response(2, "req_b", "ws", ToolOutcome::Ok { text: "ok".into() })
            .await;
        assert!(matches!(
            rx_b.await,
            Ok(PendingResponse::Tool(ToolOutcome::Ok { .. }))
        ));
    }

    #[tokio::test]
    async fn retired_generation_rejects_registration_and_stale_disconnect_does_not_offline_new() {
        let state = test_state();
        let pair = state.mint_pair_token().await;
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
            mount_id: "ws".into(),
            agent_workspace_id: "ws".into(),
            device_id: auth1.device_id.clone(),
            conn_id: Some(auth1.conn_id),
            capabilities: Capabilities::read_only(),
            tools: Arc::from(vec![]),
            tx: Some(mpsc::channel(1).0),
        };
        let err = state
            .invoke_workspace_tool_on_context(&retired_ctx, "list_dir", Value::Null)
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
        let pair1 = state.mint_pair_token().await;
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
        let pair2 = state.mint_pair_token().await;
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
        let pair = state.mint_pair_token().await;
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
        let pair = state.mint_pair_token().await;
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
                .invoke_workspace_tool_on_context(&ctx, "list_dir", Value::Null)
                .await
        });

        let _outbound = rx.recv().await.unwrap();
        assert_eq!(state.pending_call_count(), 1);
        handle.abort();
        let _ = handle.await;
        assert_eq!(state.pending_call_count(), 0);
    }

    #[tokio::test]
    async fn stale_reply_cannot_complete_new_generation_and_revoked_device_rejects_registration() {
        let state = test_state();
        let pair = state.mint_pair_token().await;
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
                .invoke_workspace_tool_on_context(&ctx2, "list_dir", Value::Null)
                .await
        });

        let outbound = rx2.recv().await.unwrap();
        let RelayMessage::InvokeTool {
            request_id,
            workspace_id,
            ..
        } = serde_json::from_str(&outbound).unwrap()
        else {
            panic!("expected InvokeTool");
        };

        // Reply claiming the retired conn_id must be ignored and not resolve the active request
        state
            .complete_tool_response(
                auth1.conn_id,
                &request_id,
                &workspace_id,
                ToolOutcome::Ok {
                    text: "stale".into(),
                },
            )
            .await;
        assert_eq!(state.pending_call_count(), 1);

        // Revoking the device drains waiters immediately and blocks retired conn_id registration
        assert!(state.revoke_device(&auth2.device_id).await);
        let res = call_task.await.unwrap();
        assert!(res.unwrap_err().contains("disconnected"));
        assert_eq!(state.pending_call_count(), 0);

        let stale_ctx = AuthorizedWorkspaceContext {
            mount_id: "ws".into(),
            agent_workspace_id: "ws".into(),
            device_id: auth2.device_id.clone(),
            conn_id: Some(auth2.conn_id),
            capabilities: Capabilities::read_only(),
            tools: Arc::from(vec![]),
            tx: Some(tx2),
        };
        let err = state
            .invoke_workspace_tool_on_context(&stale_ctx, "list_dir", Value::Null)
            .await
            .unwrap_err();
        assert!(err.contains("closed"));
        assert_eq!(state.pending_call_count(), 0);
    }

    #[tokio::test]
    async fn oversized_welcome_rejected_before_commit_preserving_state() {
        let state = test_state();
        let pair1 = state.mint_pair_token().await;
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

        let pair2 = state.mint_pair_token().await;
        // Build enough workspaces with long names so Welcome exceeds MAX_FRAME_BYTES (> 1 MiB)
        let huge_workspaces: Vec<WorkspaceRegistration> = (0..600)
            .map(|i| WorkspaceRegistration {
                agent_workspace_id: format!("ws-{i}"),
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
    async fn review_timeout_covers_queue_wait() {
        let state = test_state();
        let pair = state.mint_pair_token().await;
        let (tx, _rx) = mpsc::channel(1);
        tx.try_send("busy".into()).unwrap();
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
    async fn review_cancelled_registration_keeps_registry_consistent() {
        let state = test_state();
        let pair = state.mint_pair_token().await;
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
        let pair = state.mint_pair_token().await;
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

        assert!(state.revoke_device(&auth.device_id).await);
        let snap_after = state.status_snapshot().await;
        assert_eq!(snap_after.online_devices, 0);
        assert_eq!(snap_after.total_workspaces, 0);
        assert!(!state.lock_pending().contains_key(&auth.conn_id));
    }

    #[tokio::test]
    async fn probe_invalidated_on_reconnect_and_respects_timeout() {
        assert_eq!(PROBE_TIMEOUT, Duration::from_secs(5));

        let state = test_state();
        let pair = state.mint_pair_token().await;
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
        let _probe_frame = rx1.recv().await.unwrap();
        assert_eq!(state.pending_call_count(), 1);
        let err = timed_probe.await.unwrap().unwrap_err();
        assert_eq!(err.0, 502);
        assert!(err.1.contains("timed out"));
        assert_eq!(state.pending_call_count(), 0);

        // Switching connection while a probe is in flight invalidates the old probe immediately
        let state_p = Arc::clone(&state);
        let inflight_probe = tokio::spawn(async move {
            state_p
                .probe_workspace_with_timeout("ws", Duration::from_secs(5))
                .await
        });
        let _probe_frame2 = rx1.recv().await.unwrap();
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
}
