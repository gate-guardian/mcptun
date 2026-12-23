use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use mcptun_protocol::{
    AdmissionClass, AdmissionRules, Capabilities, MountedWorkspaceInfo, PROTOCOL_VERSION,
    ProbeResult, RelayMessage, ToolDefinition, ToolErrorCode, ToolOutcome, WorkspaceRegistration,
    encode_frame,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use super::StorageError;
use super::util::{random_hex_token, sha256_hex, short_id};
use super::{
    AuditEvent, AuthError, AuthenticatedAgent, ConnId, ExpectedResponseKind, PendingResponse,
    RegistryInner, RelayState,
};

mod access;
mod dispatch;
mod queue;
mod reviews;
pub(super) use queue::ConnectionQueue;
use queue::PendingCallGuard;

const PAIR_TOKEN_TTL: Duration = Duration::from_secs(600);
const AGENT_CALL_TIMEOUT: Duration = Duration::from_secs(75);
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PENDING_PER_CONNECTION: usize = 64;

enum DispatchError {
    Busy(AdmissionClass),
    Timeout,
    Failed(String),
}

impl DispatchError {
    fn audit_outcome(&self) -> &'static str {
        match self {
            Self::Busy(_) => "busy",
            Self::Timeout => "timeout",
            Self::Failed(_) => "error",
        }
    }

    fn into_message(self) -> String {
        match self {
            Self::Busy(class) => format!(
                "relay busy: {} quota exhausted; retry later",
                class.as_str()
            ),
            Self::Timeout => "agent request timed out".into(),
            Self::Failed(message) => message,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct PairTokenRecord {
    pub(super) expires_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct DeviceRecord {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) agent_version: String,
    pub(super) token_hash: String,
    #[serde(skip)]
    pub(super) online: bool,
    pub(super) revoked: bool,
    #[serde(skip)]
    pub(super) active_conn_id: Option<ConnId>,
    #[serde(skip)]
    pub(super) access: reviews::AccessInbox,
    pub(super) connected_at: DateTime<Utc>,
    pub(super) last_seen: DateTime<Utc>,
    pub(super) mount_ids: Vec<String>,
    #[serde(skip)]
    pub(super) tx: Option<mpsc::Sender<()>>,
    #[serde(skip)]
    pub(super) shutdown_tx: Option<oneshot::Sender<RelayMessage>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct WorkspaceRecord {
    pub(super) mount_id: String,
    pub(super) agent_workspace_id: String,
    pub(super) name: String,
    pub(super) device_id: String,
    pub(super) device_name: String,
    pub(super) root_label: String,
    pub(super) root_fingerprint: String,
    scope_id: String,
    admission: Arc<AdmissionRules>,
    pub(super) capabilities: Capabilities,
    pub(super) extensions: mcptun_protocol::ExtensionGrants,
    pub(super) tools: Arc<[ToolDefinition]>,
    pub(super) mcp_token_hash: String,
}

#[derive(Debug, Clone)]
pub struct AuthorizedWorkspaceContext {
    pub mount_id: String,
    pub agent_workspace_id: String,
    pub device_id: String,
    pub conn_id: Option<ConnId>,
    pub capabilities: Capabilities,
    pub tools: Arc<[ToolDefinition]>,
    pub scope_id: String,
    admission: Arc<AdmissionRules>,
    tx: Option<mpsc::Sender<()>>,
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

use mcptun_protocol::valid_identifier as is_valid_workspace_id;

fn validate_hello_payload(
    protocol_version: u32,
    agent_version: &str,
    device_name: &str,
    workspaces: &[WorkspaceRegistration],
) -> Result<(), AuthError> {
    if protocol_version != PROTOCOL_VERSION {
        return Err(AuthError::Rejected(mcptun_protocol::version_mismatch(
            protocol_version,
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
    let mut scopes = HashSet::new();
    for reg in workspaces {
        if reg.capabilities.is_full_access() && reg.capabilities != Capabilities::full_access() {
            return Err(AuthError::Rejected(
                "full-access requires all capabilities".into(),
            ));
        }
        reg.extensions
            .validate()
            .map_err(|err| AuthError::Rejected(err.into()))?;
        if !is_valid_workspace_id(&reg.scope_id) || !scopes.insert(&reg.scope_id) {
            return Err(AuthError::Rejected(
                "invalid or duplicate workspace scope_id".into(),
            ));
        }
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
                    "tool '{}' declares unsupported extension field (outputSchema/execution)",
                    tool.name
                )));
            }
        }
        if reg
            .admission
            .0
            .keys()
            .any(|name| !seen_tools.contains(name.as_str()))
        {
            return Err(AuthError::Rejected(
                "admission rule for unregistered tool".into(),
            ));
        }
    }
    Ok(())
}

impl RelayState {
    fn lock_pending(&self) -> std::sync::MutexGuard<'_, HashMap<ConnId, ConnectionQueue>> {
        self.pending_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub async fn mint_pair_token(&self) -> Result<MintedPairToken, StorageError> {
        let raw = format!("pair_{}", random_hex_token(16));
        let token_hash = sha256_hex(&raw);
        let mut inner = self.registry.write().await;
        let now = Utc::now();
        let expires_at = now + PAIR_TOKEN_TTL;
        let record = PairTokenRecord { expires_at };
        self.store.commit(|rows| {
            for (hash, rec) in &inner.pair_tokens {
                if rec.expires_at <= now {
                    rows.delete("pair", hash)?;
                }
            }
            rows.put("pair", &token_hash, &record)
        })?;
        inner.pair_tokens.retain(|_, rec| rec.expires_at > now);
        inner.pair_tokens.insert(token_hash, record);

        let relay_url = self.config.base_url();
        let join_command = format!("MCPTUN_PAIR_TOKEN={raw} mcptun join {relay_url} .");

        Ok(MintedPairToken {
            pair_token: raw,
            expires_at,
            relay_url,
            join_command,
        })
    }
}

pub(crate) struct AgentAuthRequest {
    pub(crate) protocol_version: u32,
    pub(crate) agent_version: String,
    pub(crate) device_name: String,
    pub(crate) pair_token: Option<String>,
    pub(crate) device_token: Option<String>,
    pub(crate) workspaces: Vec<WorkspaceRegistration>,
    pub(crate) tx: mpsc::Sender<()>,
    pub(crate) shutdown_tx: oneshot::Sender<RelayMessage>,
}

struct ResolvedCredentials {
    device_id: String,
    pair_hash_to_consume: Option<String>,
    issued_device_token: Option<String>,
    new_dev_tok_hash: Option<String>,
}

struct PreparedRegistration {
    existing_by_agent_id: HashMap<String, WorkspaceRecord>,
    preserved_mount_ids: HashSet<String>,
    invalidated_mount_ids: HashSet<String>,
    new_records: Vec<WorkspaceRecord>,
    new_mount_ids: Vec<String>,
    welcome_frame: String,
    retired_scopes: Vec<String>,
}

struct CommitContext {
    device_name: String,
    agent_version: String,
    now_utc: DateTime<Utc>,
    tx: mpsc::Sender<()>,
    shutdown_tx: oneshot::Sender<RelayMessage>,
}

struct CommittedRegistration {
    old_shutdown_tx: Option<oneshot::Sender<RelayMessage>>,
    conn_id: ConnId,
    mounted_count: usize,
    welcome_frame: String,
    retired_scopes: Vec<String>,
}

fn resolve_agent_credentials(
    inner: &RegistryInner,
    pair_token: Option<String>,
    device_token: Option<String>,
    now_utc: DateTime<Utc>,
) -> Result<ResolvedCredentials, AuthError> {
    if let Some(raw_dev_tok) = device_token {
        let tok_hash = sha256_hex(raw_dev_tok.trim());
        let Some(dev) = inner.devices.values().find(|d| d.token_hash == tok_hash) else {
            return Err(AuthError::Rejected(
                "invalid device token; mint a new pair token and run join with --pair-token".into(),
            ));
        };
        if dev.revoked {
            return Err(AuthError::Revoked);
        }
        return Ok(ResolvedCredentials {
            device_id: dev.id.clone(),
            pair_hash_to_consume: None,
            issued_device_token: None,
            new_dev_tok_hash: None,
        });
    }
    let Some(raw_pair) = pair_token else {
        return Err(AuthError::Rejected(
            "missing pair_token or device_token".into(),
        ));
    };
    let pair_hash = sha256_hex(raw_pair.trim());
    let Some(rec) = inner.pair_tokens.get(&pair_hash) else {
        return Err(AuthError::Rejected(
            "invalid or already used pair token; mint a new pair token".into(),
        ));
    };
    if rec.expires_at <= now_utc {
        return Err(AuthError::Rejected("pair token expired".into()));
    }
    let dev_id = format!("dev_{}", Uuid::new_v4().simple());
    let raw_dev_tok = format!("devtok_{}", random_hex_token(24));
    let dev_hash = sha256_hex(&raw_dev_tok);
    Ok(ResolvedCredentials {
        device_id: dev_id,
        pair_hash_to_consume: Some(pair_hash),
        issued_device_token: Some(raw_dev_tok),
        new_dev_tok_hash: Some(dev_hash),
    })
}

fn assign_mount_ids(
    inner: &RegistryInner,
    device_id: &str,
    existing_by_agent_id: &HashMap<String, WorkspaceRecord>,
    workspaces: &[WorkspaceRegistration],
) -> Vec<String> {
    // Occupied mount IDs include all other devices' workspaces plus this device's preserved mount IDs.
    let mut occupied: HashSet<String> = inner
        .workspaces
        .values()
        .filter(|w| w.device_id != device_id)
        .map(|w| w.mount_id.clone())
        .collect();

    let mut assigned: Vec<Option<String>> = vec![None; workspaces.len()];
    for (idx, reg) in workspaces.iter().enumerate() {
        if let Some(prev) = existing_by_agent_id.get(&reg.agent_workspace_id) {
            occupied.insert(prev.mount_id.clone());
            assigned[idx] = Some(prev.mount_id.clone());
        }
    }
    for (idx, reg) in workspaces.iter().enumerate() {
        if assigned[idx].is_some() {
            continue;
        }
        let mut candidate = reg.agent_workspace_id.clone();
        if occupied.contains(&candidate) {
            loop {
                let suffixed = format!("{}-{}", reg.agent_workspace_id, short_id());
                if !occupied.contains(&suffixed) {
                    candidate = suffixed;
                    break;
                }
            }
        }
        occupied.insert(candidate.clone());
        assigned[idx] = Some(candidate);
    }
    assigned
        .into_iter()
        .map(|id| id.expect("mount_id assigned"))
        .collect()
}

fn prepare_workspace_registration(
    inner: &RegistryInner,
    device_id: &str,
    device_name: &str,
    issued_device_token: Option<String>,
    workspaces: Vec<WorkspaceRegistration>,
) -> Result<PreparedRegistration, AuthError> {
    let existing_by_agent_id: HashMap<String, WorkspaceRecord> = inner
        .workspaces
        .values()
        .filter(|w| w.device_id == device_id)
        .map(|w| (w.agent_workspace_id.clone(), w.clone()))
        .collect();

    let assigned_mount_ids = assign_mount_ids(inner, device_id, &existing_by_agent_id, &workspaces);

    let preserved_mount_ids: HashSet<String> = existing_by_agent_id
        .iter()
        .filter(|(agent_id, _)| {
            workspaces
                .iter()
                .any(|reg| &reg.agent_workspace_id == *agent_id)
        })
        .map(|(_, prev)| prev.mount_id.clone())
        .collect();

    let mut invalidated_mount_ids: HashSet<String> = existing_by_agent_id
        .values()
        .filter(|prev| !preserved_mount_ids.contains(&prev.mount_id))
        .map(|prev| prev.mount_id.clone())
        .collect();

    let mut mounted = Vec::with_capacity(workspaces.len());
    let mut new_records = Vec::with_capacity(workspaces.len());
    let mut new_mount_ids = Vec::with_capacity(workspaces.len());

    for (mount_id, reg) in assigned_mount_ids.into_iter().zip(workspaces) {
        let prev = existing_by_agent_id.get(&reg.agent_workspace_id);
        if inner.workspaces.values().any(|old| {
            old.scope_id == reg.scope_id
                && (old.device_id != device_id
                    || old.agent_workspace_id != reg.agent_workspace_id
                    || old.root_fingerprint != reg.root_fingerprint
                    || old.capabilities != reg.capabilities
                    || old.extensions != reg.extensions)
        }) {
            return Err(AuthError::Rejected(
                "scope_id must change with workspace ownership, root or permissions".into(),
            ));
        }
        let expanded_or_root_changed = prev.is_some_and(|old| {
            reg.capabilities.expands(&old.capabilities)
                || reg.extensions.expands(&old.extensions)
                || reg.root_fingerprint != old.root_fingerprint
        });
        if expanded_or_root_changed {
            invalidated_mount_ids.insert(mount_id.clone());
        }

        let (mcp_token_hash, raw_mcp_token) = match prev.filter(|_| !expanded_or_root_changed) {
            Some(old) => (old.mcp_token_hash.clone(), None),
            None => {
                let token = format!("mcp_{}", random_hex_token(16));
                (sha256_hex(&token), Some(token))
            }
        };
        let tools = mcptun_mcp::prepare_catalog(reg.tools);

        new_records.push(WorkspaceRecord {
            mount_id: mount_id.clone(),
            agent_workspace_id: reg.agent_workspace_id.clone(),
            name: reg.name.clone(),
            device_id: device_id.to_string(),
            device_name: device_name.to_string(),
            root_label: reg.root_label,
            root_fingerprint: reg.root_fingerprint,
            scope_id: reg.scope_id.clone(),
            admission: Arc::new(reg.admission),
            capabilities: reg.capabilities,
            extensions: reg.extensions.clone(),
            tools,
            mcp_token_hash,
        });
        new_mount_ids.push(mount_id.clone());
        mounted.push(MountedWorkspaceInfo {
            mcp_path: format!("/d/{mount_id}/mcp"),
            mount_id,
            agent_workspace_id: reg.agent_workspace_id,
            scope_id: reg.scope_id,
            name: reg.name,
            capabilities: reg.capabilities,
            extensions: reg.extensions,
            mcp_token: raw_mcp_token,
        });
    }

    let welcome = RelayMessage::Welcome {
        protocol_version: PROTOCOL_VERSION,
        device_id: device_id.to_string(),
        device_token: issued_device_token,
        workspaces: mounted,
    };
    let welcome_frame = encode_frame(&welcome)
        .map_err(|err| AuthError::Rejected(format!("Welcome frame exceeds limit: {err}")))?;
    let retired_scopes = existing_by_agent_id
        .values()
        .filter(|old| !new_records.iter().any(|new| new.scope_id == old.scope_id))
        .map(|old| old.scope_id.clone())
        .collect();

    Ok(PreparedRegistration {
        existing_by_agent_id,
        preserved_mount_ids,
        invalidated_mount_ids,
        new_records,
        new_mount_ids,
        welcome_frame,
        retired_scopes,
    })
}

impl RelayState {
    pub(crate) async fn authenticate_agent(
        &self,
        req: AgentAuthRequest,
    ) -> Result<AuthenticatedAgent, AuthError> {
        let AgentAuthRequest {
            protocol_version,
            agent_version,
            device_name,
            pair_token,
            device_token,
            workspaces,
            tx,
            shutdown_tx,
        } = req;
        validate_hello_payload(protocol_version, &agent_version, &device_name, &workspaces)?;

        let mut inner = self.registry.write().await;
        let now_utc = Utc::now();

        // Phase 1: Validate credentials without mutating state.
        let creds = resolve_agent_credentials(&inner, pair_token, device_token, now_utc)?;
        let device_id = creds.device_id.clone();

        // Phase 2: Prepare candidate workspace mappings, token decisions, and Welcome frame.
        let prepared = prepare_workspace_registration(
            &inner,
            &device_id,
            &device_name,
            creds.issued_device_token.clone(),
            workspaces,
        )?;

        // Phase 3: Commit the validated registration before replacing the live generation.
        let committed = self
            .commit_agent_registration(
                &mut inner,
                creds,
                prepared,
                CommitContext {
                    device_name: device_name.clone(),
                    agent_version,
                    now_utc,
                    tx,
                    shutdown_tx,
                },
            )
            .await?;
        drop(inner);

        if let Some(old_shut) = committed.old_shutdown_tx {
            let _ = old_shut.send(RelayMessage::Superseded {
                retired_scopes: committed.retired_scopes,
            });
        }

        self.push_audit(AuditEvent {
            id: short_id(),
            timestamp: now_utc,
            actor: device_name,
            workspace_id: "-".into(),
            tool: "agent.connect".into(),
            outcome: "ok".into(),
            duration_ms: 0,
            detail: Some(format!(
                "device={device_id} conn={} workspaces={}",
                committed.conn_id, committed.mounted_count
            )),
        });

        Ok(AuthenticatedAgent {
            device_id,
            conn_id: committed.conn_id,
            welcome_frame: committed.welcome_frame,
            mounted_count: committed.mounted_count,
        })
    }

    async fn commit_agent_registration(
        &self,
        inner: &mut RegistryInner,
        creds: ResolvedCredentials,
        prepared: PreparedRegistration,
        ctx: CommitContext,
    ) -> Result<CommittedRegistration, AuthError> {
        let mut oauth = self.oauth.write().await;
        let conn_id = inner.next_conn_id + 1;
        let device = DeviceRecord {
            id: creds.device_id.clone(),
            name: ctx.device_name,
            agent_version: ctx.agent_version,
            token_hash: creds
                .new_dev_tok_hash
                .unwrap_or_else(|| inner.devices[&creds.device_id].token_hash.clone()),
            online: true,
            revoked: false,
            access: Default::default(),
            active_conn_id: Some(conn_id),
            connected_at: ctx.now_utc,
            last_seen: ctx.now_utc,
            mount_ids: prepared.new_mount_ids,
            tx: Some(ctx.tx),
            shutdown_tx: Some(ctx.shutdown_tx),
        };
        self.commit_mount_change(&mut oauth, &prepared.invalidated_mount_ids, |rows| {
            if let Some(hash) = &creds.pair_hash_to_consume {
                rows.delete("pair", hash)?;
            }
            rows.put("device", &creds.device_id, &device)?;
            for prev in prepared.existing_by_agent_id.values() {
                if !prepared.preserved_mount_ids.contains(&prev.mount_id) {
                    rows.delete("mount", &prev.mount_id)?;
                }
            }
            for rec in &prepared.new_records {
                rows.delete("revoked", &rec.mount_id)?;
                rows.put("mount", &rec.mount_id, rec)?;
            }
            Ok(())
        })
        .map_err(|err| AuthError::Rejected(err.to_string()))?;

        let mut pending = self.lock_pending();
        inner.next_conn_id = conn_id;
        if let Some(hash) = creds.pair_hash_to_consume {
            inner.pair_tokens.remove(&hash);
        }
        let old_device = inner.devices.insert(creds.device_id, device);
        if let Some(old) = &old_device {
            if let Some(id) = old.active_conn_id {
                pending.remove(&id);
            }
            for mid in &old.mount_ids {
                inner.workspaces.remove(mid);
            }
        }
        let mounted_count = prepared.new_records.len();
        for rec in prepared.new_records {
            inner.revoked_mount_ids.remove(&rec.mount_id);
            inner.workspaces.insert(rec.mount_id.clone(), rec);
        }

        pending.insert(conn_id, ConnectionQueue::default());
        Ok(CommittedRegistration {
            old_shutdown_tx: old_device.and_then(|d| d.shutdown_tx),
            conn_id,
            mounted_count,
            welcome_frame: prepared.welcome_frame,
            retired_scopes: prepared.retired_scopes,
        })
    }

    pub(crate) async fn mark_device_seen(&self, device_id: &str, conn_id: ConnId) {
        let mut inner = self.registry.write().await;
        if let Some(dev) = inner.devices.get_mut(device_id)
            && dev.active_conn_id == Some(conn_id)
        {
            dev.last_seen = Utc::now();
        }
    }

    /// Cleans up a disconnected connection generation. Callers MUST close/drop
    /// `out_rx` before calling this so no post-cleanup sends can succeed.
    pub(crate) async fn disconnect_device(&self, device_id: &str, conn_id: ConnId) {
        let mut inner = self.registry.write().await;
        if let Some(dev) = inner.devices.get_mut(device_id)
            && dev.active_conn_id == Some(conn_id)
        {
            dev.online = false;
            dev.access = Default::default();
            dev.active_conn_id = None;
            dev.tx = None;
            dev.shutdown_tx = None;
            dev.last_seen = Utc::now();
        }
        let mut pending = self.lock_pending();
        pending.remove(&conn_id);
    }

    pub async fn revoke_device(&self, device_id: &str) -> Result<bool, StorageError> {
        let (dev_name, shutdown, revoked_mounts) = {
            let mut inner = self.registry.write().await;
            let Some(old) = inner.devices.get(device_id) else {
                return Ok(false);
            };
            let revoked_set: HashSet<_> = old.mount_ids.iter().cloned().collect();
            let mut oauth = self.oauth.write().await;
            let revoked = DeviceRecord {
                id: old.id.clone(),
                name: old.name.clone(),
                agent_version: old.agent_version.clone(),
                token_hash: old.token_hash.clone(),
                revoked: true,
                online: false,
                access: Default::default(),
                active_conn_id: None,
                connected_at: old.connected_at,
                last_seen: old.last_seen,
                mount_ids: Vec::new(),
                tx: None,
                shutdown_tx: None,
            };
            self.commit_mount_change(&mut oauth, &revoked_set, |rows| {
                rows.put("device", device_id, &revoked)?;
                for mid in &revoked_set {
                    rows.delete("mount", mid)?;
                    rows.put("revoked", mid, &())?;
                }
                Ok(())
            })?;
            let old = inner
                .devices
                .insert(device_id.into(), revoked)
                .expect("existing device");
            let mut pending = self.lock_pending();
            for mid in old.mount_ids {
                inner.workspaces.remove(&mid);
                inner.revoked_mount_ids.insert(mid);
            }
            if let Some(cid) = old.active_conn_id {
                pending.remove(&cid);
            }
            (old.name, old.shutdown_tx, revoked_set.len())
        };

        if let Some(shutdown) = shutdown {
            let _ = shutdown.send(RelayMessage::Revoked {
                reason: "revoked by relay administrator".into(),
            });
        }

        self.push_audit(AuditEvent {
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
        });
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
