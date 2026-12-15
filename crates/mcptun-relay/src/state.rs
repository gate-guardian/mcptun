use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use mcptun_protocol::{
    AgentMessage, Capabilities, MountedWorkspaceInfo, PROTOCOL_VERSION, RelayMessage, ToolStatus,
    WorkspaceRegistration,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::{RwLock, mpsc, oneshot};
use uuid::Uuid;

const PAIR_TOKEN_TTL: Duration = Duration::from_secs(600);
const MAX_AUDIT_ENTRIES: usize = 500;
const AGENT_CALL_TIMEOUT: Duration = Duration::from_secs(75);
const OAUTH_PENDING_TTL: Duration = Duration::from_secs(300);
const OAUTH_CODE_TTL: Duration = Duration::from_secs(120);
const OAUTH_ACCESS_TTL: Duration = Duration::from_secs(3600);
const OAUTH_REFRESH_TTL: Duration = Duration::from_secs(30 * 24 * 3600);
const MAX_OAUTH_CLIENTS: usize = 256;
const MAX_OAUTH_GRANTS: usize = 512;

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub listen: SocketAddr,
    pub admin_listen: SocketAddr,
    pub public_url: Option<String>,
    pub admin_token: String,
    pub require_mcp_auth: bool,
    pub bootstrap_pair: bool,
}

impl RelayConfig {
    #[must_use]
    pub fn base_url(&self) -> String {
        if let Some(url) = &self.public_url {
            return url.trim_end_matches('/').to_string();
        }
        let host = if self.listen.ip().is_unspecified() {
            "127.0.0.1".to_string()
        } else if self.listen.is_ipv6() {
            format!("[{}]", self.listen.ip())
        } else {
            self.listen.ip().to_string()
        };
        format!("http://{host}:{}", self.listen.port())
    }

    #[must_use]
    pub fn is_loopback(&self) -> bool {
        self.listen.ip().is_loopback()
    }

    #[must_use]
    pub fn is_admin_loopback(&self) -> bool {
        self.admin_listen.ip().is_loopback()
    }
}

#[derive(Debug)]
struct PairTokenRecord {
    expires_at: Instant,
    used: bool,
}

#[derive(Debug)]
struct DeviceRecord {
    id: String,
    name: String,
    agent_version: String,
    token_hash: String,
    online: bool,
    revoked: bool,
    connected_at: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    workspace_ids: Vec<String>,
    tx: Option<mpsc::Sender<RelayMessage>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

#[derive(Debug, Clone)]
struct WorkspaceRecord {
    id: String,
    name: String,
    device_id: String,
    device_name: String,
    root_label: String,
    capabilities: Capabilities,
    mcp_token: Option<String>,
    mcp_token_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub workspace_id: String,
    pub tool: String,
    pub outcome: String,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceSummary {
    pub id: String,
    pub name: String,
    pub agent_version: String,
    pub online: bool,
    pub revoked: bool,
    pub connected_at: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub workspace_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceSummary {
    pub id: String,
    pub name: String,
    pub device_id: String,
    pub device_name: String,
    pub online: bool,
    pub revoked: bool,
    pub root_label: String,
    pub capabilities: Capabilities,
    pub mcp_path: String,
    pub mcp_url: String,
    pub requires_mcp_token: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClientSummary {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub auth_method: String,
    pub source: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedStaticClient {
    pub client_id: String,
    pub client_secret: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthGrantSummary {
    pub id: String,
    pub client_id: String,
    pub client_name: String,
    pub workspace_ids: Vec<String>,
    pub scope: String,
    pub revoked: bool,
    pub created_at: DateTime<Utc>,
    pub access_expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct OAuthClientRecord {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub client_secret_hash: Option<String>,
    pub auth_method: String,
    pub source: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct OAuthPendingAuth {
    pub csrf_token: String,
    pub client_id: String,
    pub client_name: String,
    pub client_source: String,
    pub redirect_uri: String,
    pub code_challenge: Option<String>,
    pub state: Option<String>,
    pub scope: String,
    pub resource: Option<String>,
    pub requested_workspace_id: Option<String>,
    pub expires_at: Instant,
}

#[derive(Debug, Clone)]
struct OAuthAuthCode {
    client_id: String,
    client_name: String,
    redirect_uri: String,
    code_challenge: Option<String>,
    scope: String,
    resource: Option<String>,
    workspace_ids: Vec<String>,
    expires_at: Instant,
    used: bool,
}

#[derive(Debug, Clone)]
struct OAuthGrantRecord {
    id: String,
    client_id: String,
    client_name: String,
    workspace_ids: Vec<String>,
    scope: String,
    access_token_hash: String,
    access_expires_at: Instant,
    access_expires_at_utc: DateTime<Utc>,
    refresh_token_hash: String,
    refresh_expires_at: Instant,
    revoked: bool,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct OAuthWorkspaceOption {
    pub id: String,
    pub name: String,
    pub online: bool,
    pub capabilities: Capabilities,
}

#[derive(Debug, Clone)]
pub struct OAuthTokenPair {
    pub access_token: String,
    pub expires_in: u64,
    pub refresh_token: String,
    pub scope: String,
}

#[derive(Debug, Clone)]
pub struct OAuthTokenError {
    pub error: &'static str,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct McpAuthRejection {
    pub status_code: u16,
    pub message: String,
    pub challenge_bearer: bool,
    pub insufficient_scope: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub base_url: String,
    pub require_mcp_auth: bool,
    pub online_devices: usize,
    pub total_devices: usize,
    pub total_workspaces: usize,
    pub devices: Vec<DeviceSummary>,
    pub workspaces: Vec<WorkspaceSummary>,
    #[serde(default)]
    pub oauth_clients: Vec<OAuthClientSummary>,
    #[serde(default)]
    pub oauth_grants: Vec<OAuthGrantSummary>,
    pub audit_log: Vec<AuditEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MintedPairToken {
    pub pair_token: String,
    pub expires_at: DateTime<Utc>,
    pub relay_url: String,
    pub join_command: String,
}

struct RelayInner {
    public_url: Option<String>,
    pair_tokens: HashMap<String, PairTokenRecord>,
    devices: HashMap<String, DeviceRecord>,
    workspaces: HashMap<String, WorkspaceRecord>,
    oauth_clients: HashMap<String, OAuthClientRecord>,
    oauth_pending: HashMap<String, OAuthPendingAuth>,
    oauth_codes: HashMap<String, OAuthAuthCode>,
    oauth_grants: HashMap<String, OAuthGrantRecord>,
    pending_calls: HashMap<String, oneshot::Sender<AgentMessage>>,
    audit_log: VecDeque<AuditEvent>,
}

pub struct RelayState {
    pub config: RelayConfig,
    inner: RwLock<RelayInner>,
}

pub struct AuthenticatedAgent {
    pub device_id: String,
    pub issued_device_token: Option<String>,
    pub mounted: Vec<MountedWorkspaceInfo>,
}

pub enum AuthError {
    Rejected(String),
}

impl RelayState {
    #[must_use]
    pub fn new(config: RelayConfig) -> Arc<Self> {
        let initial_public_url = config
            .public_url
            .as_deref()
            .map(|u| u.trim_end_matches('/').to_string());
        Arc::new(Self {
            config,
            inner: RwLock::new(RelayInner {
                public_url: initial_public_url,
                pair_tokens: HashMap::new(),
                devices: HashMap::new(),
                workspaces: HashMap::new(),
                oauth_clients: HashMap::new(),
                oauth_pending: HashMap::new(),
                oauth_codes: HashMap::new(),
                oauth_grants: HashMap::new(),
                pending_calls: HashMap::new(),
                audit_log: VecDeque::with_capacity(MAX_AUDIT_ENTRIES),
            }),
        })
    }

    pub async fn set_public_url(&self, url: String) {
        let mut inner = self.inner.write().await;
        inner.public_url = Some(url.trim_end_matches('/').to_string());
    }

    pub async fn public_base_url(&self) -> String {
        let inner = self.inner.read().await;
        inner
            .public_url
            .clone()
            .unwrap_or_else(|| self.config.base_url())
    }

    pub async fn mint_pair_token(&self) -> MintedPairToken {
        let raw = format!("pair_{}", random_hex_token(16));
        let token_hash = sha256_hex(&raw);
        let now_utc = Utc::now();
        let expires_at = Instant::now() + PAIR_TOKEN_TTL;
        let expires_at_utc = now_utc + chrono::Duration::seconds(PAIR_TOKEN_TTL.as_secs() as i64);

        let mut inner = self.inner.write().await;
        // Prune expired tokens opportunistically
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
        tx: mpsc::Sender<RelayMessage>,
        shutdown_tx: oneshot::Sender<()>,
    ) -> Result<AuthenticatedAgent, AuthError> {
        if protocol_version != PROTOCOL_VERSION {
            return Err(AuthError::Rejected(format!(
                "unsupported wire protocol version {protocol_version}; expected {PROTOCOL_VERSION}"
            )));
        }
        if workspaces.is_empty() {
            return Err(AuthError::Rejected(
                "agent must mount at least one workspace".into(),
            ));
        }

        let mut inner = self.inner.write().await;
        let now_utc = Utc::now();
        let now_inst = Instant::now();

        let (device_id, issued_device_token) = if let Some(raw_dev_tok) = device_token {
            let tok_hash = sha256_hex(raw_dev_tok.trim());
            let found_id = inner
                .devices
                .values()
                .find(|d| d.token_hash == tok_hash)
                .map(|d| d.id.clone());

            let Some(dev_id) = found_id else {
                return Err(AuthError::Rejected("invalid device token".into()));
            };

            let dev = inner.devices.get_mut(&dev_id).expect("device exists");
            if dev.revoked {
                return Err(AuthError::Rejected("device has been revoked".into()));
            }
            if let Some(old_shutdown) = dev.shutdown_tx.take() {
                let _ = old_shutdown.send(());
            }
            dev.name = device_name.clone();
            dev.agent_version = agent_version.clone();
            dev.online = true;
            dev.last_seen = now_utc;
            dev.tx = Some(tx);
            dev.shutdown_tx = Some(shutdown_tx);
            (dev_id, None)
        } else if let Some(raw_pair) = pair_token {
            let pair_hash = sha256_hex(raw_pair.trim());
            let Some(rec) = inner.pair_tokens.get_mut(&pair_hash) else {
                return Err(AuthError::Rejected("invalid pair token".into()));
            };
            if rec.used {
                return Err(AuthError::Rejected("pair token already used".into()));
            }
            if rec.expires_at <= now_inst {
                return Err(AuthError::Rejected("pair token expired".into()));
            }
            rec.used = true;

            let dev_id = format!("dev_{}", short_id());
            let raw_dev_tok = format!("devtok_{}", random_hex_token(24));
            let dev_hash = sha256_hex(&raw_dev_tok);

            inner.devices.insert(
                dev_id.clone(),
                DeviceRecord {
                    id: dev_id.clone(),
                    name: device_name.clone(),
                    agent_version: agent_version.clone(),
                    token_hash: dev_hash,
                    online: true,
                    revoked: false,
                    connected_at: now_utc,
                    last_seen: now_utc,
                    workspace_ids: Vec::new(),
                    tx: Some(tx),
                    shutdown_tx: Some(shutdown_tx),
                },
            );
            (dev_id, Some(raw_dev_tok))
        } else {
            return Err(AuthError::Rejected(
                "missing pair_token or device_token".into(),
            ));
        };

        // Remove stale workspaces from earlier connection of same device
        if let Some(dev) = inner.devices.get(&device_id) {
            for old_ws_id in dev.workspace_ids.clone() {
                inner.workspaces.remove(&old_ws_id);
            }
        }

        let mut mounted = Vec::with_capacity(workspaces.len());
        let mut ws_ids = Vec::with_capacity(workspaces.len());
        for reg in workspaces {
            // Reclaim workspace ID if the previous holder device has already been revoked
            let stale_revoked_owner = inner
                .workspaces
                .get(&reg.id)
                .and_then(|existing| inner.devices.get(&existing.device_id))
                .is_some_and(|d| d.revoked);
            if stale_revoked_owner {
                inner.workspaces.remove(&reg.id);
            }

            // Ensure workspace IDs cannot collide across active devices
            let ws_id = if let Some(existing) = inner.workspaces.get(&reg.id)
                && existing.device_id != device_id
            {
                format!("{}-{}", reg.id, short_id())
            } else {
                reg.id.clone()
            };

            let raw_mcp_token = if self.config.require_mcp_auth {
                Some(format!("mcp_{}", random_hex_token(16)))
            } else {
                None
            };
            let mcp_token_hash = raw_mcp_token.as_deref().map(sha256_hex);

            inner.workspaces.insert(
                ws_id.clone(),
                WorkspaceRecord {
                    id: ws_id.clone(),
                    name: reg.name.clone(),
                    device_id: device_id.clone(),
                    device_name: device_name.clone(),
                    root_label: reg.root_label.clone(),
                    capabilities: reg.capabilities,
                    mcp_token: raw_mcp_token.clone(),
                    mcp_token_hash,
                },
            );
            ws_ids.push(ws_id.clone());
            mounted.push(MountedWorkspaceInfo {
                id: ws_id.clone(),
                name: reg.name,
                mcp_path: format!("/d/{ws_id}/mcp"),
                capabilities: reg.capabilities,
                mcp_token: raw_mcp_token,
            });
        }

        if let Some(dev) = inner.devices.get_mut(&device_id) {
            dev.workspace_ids = ws_ids;
        }

        push_audit(
            &mut inner.audit_log,
            AuditEvent {
                id: short_id(),
                timestamp: now_utc,
                actor: device_name,
                workspace_id: "-".into(),
                tool: "agent.connect".into(),
                outcome: "ok".into(),
                duration_ms: 0,
                detail: Some(format!("device={device_id} workspaces={}", mounted.len())),
            },
        );

        Ok(AuthenticatedAgent {
            device_id,
            issued_device_token,
            mounted,
        })
    }

    pub async fn mark_device_seen(&self, device_id: &str) {
        let mut inner = self.inner.write().await;
        if let Some(dev) = inner.devices.get_mut(device_id) {
            dev.last_seen = Utc::now();
        }
    }

    pub async fn disconnect_device(&self, device_id: &str) {
        let mut inner = self.inner.write().await;
        if let Some(dev) = inner.devices.get_mut(device_id) {
            dev.online = false;
            dev.tx = None;
            dev.shutdown_tx = None;
            dev.last_seen = Utc::now();
        }
    }

    pub async fn revoke_device(&self, device_id: &str) -> bool {
        let mut inner = self.inner.write().await;
        let Some(dev) = inner.devices.get_mut(device_id) else {
            return false;
        };
        dev.revoked = true;
        dev.online = false;
        let dev_name = dev.name.clone();
        if let Some(tx) = dev.tx.take() {
            let _ = tx.try_send(RelayMessage::Revoked {
                reason: "revoked by relay administrator".into(),
            });
        }
        if let Some(shutdown) = dev.shutdown_tx.take() {
            let _ = shutdown.send(());
        }

        push_audit(
            &mut inner.audit_log,
            AuditEvent {
                id: short_id(),
                timestamp: Utc::now(),
                actor: "admin".into(),
                workspace_id: "-".into(),
                tool: "device.revoke".into(),
                outcome: "ok".into(),
                duration_ms: 0,
                detail: Some(format!("revoked {dev_name} ({device_id})")),
            },
        );
        true
    }

    pub async fn complete_tool_call(&self, request_id: &str, msg: AgentMessage) {
        let mut inner = self.inner.write().await;
        if let Some(tx) = inner.pending_calls.remove(request_id) {
            let _ = tx.send(msg);
        }
    }

    pub async fn get_workspace_for_mcp(
        &self,
        workspace_id: &str,
        bearer_token: Option<&str>,
    ) -> Result<(Capabilities, bool), McpAuthRejection> {
        let inner = self.inner.read().await;
        let Some(ws) = inner.workspaces.get(workspace_id) else {
            return Err(McpAuthRejection {
                status_code: 404,
                message: format!("workspace '{workspace_id}' not found"),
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
            if supplied_hash == *expected_hash {
                return Ok((ws.capabilities, dev.online));
            }
            let now = Instant::now();
            if let Some(grant) = inner
                .oauth_grants
                .values()
                .find(|g| g.access_token_hash == supplied_hash)
            {
                if grant.revoked || grant.access_expires_at <= now {
                    return Err(McpAuthRejection {
                        status_code: 401,
                        message: "OAuth access token expired or revoked".into(),
                        challenge_bearer: true,
                        insufficient_scope: false,
                    });
                }
                if !grant.workspace_ids.iter().any(|id| id == workspace_id) {
                    return Err(McpAuthRejection {
                        status_code: 403,
                        message: format!(
                            "OAuth grant does not include workspace '{workspace_id}'"
                        ),
                        challenge_bearer: true,
                        insufficient_scope: true,
                    });
                }
                return Ok((ws.capabilities, dev.online));
            }
            return Err(McpAuthRejection {
                status_code: 401,
                message: "invalid Bearer token".into(),
                challenge_bearer: true,
                insufficient_scope: false,
            });
        }
        Ok((ws.capabilities, dev.online))
    }

    pub async fn register_dcr_client(
        &self,
        client_name: String,
        redirect_uris: Vec<String>,
        auth_method: String,
    ) -> Result<(OAuthClientRecord, Option<String>), String> {
        let mut inner = self.inner.write().await;
        if inner.oauth_clients.len() >= MAX_OAUTH_CLIENTS {
            // Evict oldest DCR/CIMD client so registration cannot grow unbounded
            let oldest = inner
                .oauth_clients
                .values()
                .filter(|c| c.source != "static")
                .min_by_key(|c| c.created_at)
                .map(|c| c.client_id.clone());
            if let Some(id) = oldest {
                inner.oauth_clients.remove(&id);
            } else {
                return Err("OAuth client registry limit reached".into());
            }
        }
        let client_id = format!("dcr_{}", random_hex_token(12));
        let raw_secret = if auth_method == "none" {
            None
        } else {
            Some(format!("sec_{}", random_hex_token(20)))
        };
        let rec = OAuthClientRecord {
            client_id: client_id.clone(),
            client_name: client_name.clone(),
            redirect_uris,
            client_secret_hash: raw_secret.as_deref().map(sha256_hex),
            auth_method,
            source: "dcr".into(),
            created_at: Utc::now(),
        };
        inner.oauth_clients.insert(client_id.clone(), rec.clone());
        push_audit(
            &mut inner.audit_log,
            AuditEvent {
                id: short_id(),
                timestamp: Utc::now(),
                actor: "oauth".into(),
                workspace_id: "-".into(),
                tool: "oauth.register".into(),
                outcome: "ok".into(),
                duration_ms: 0,
                detail: Some(format!("dcr client={client_name} ({client_id})")),
            },
        );
        Ok((rec, raw_secret))
    }

    pub async fn create_static_oauth_client(
        &self,
        client_name: String,
        redirect_uri: String,
    ) -> CreatedStaticClient {
        let mut inner = self.inner.write().await;
        let client_id = format!("cli_{}", random_hex_token(12));
        let client_secret = format!("sec_{}", random_hex_token(20));
        let rec = OAuthClientRecord {
            client_id: client_id.clone(),
            client_name: client_name.clone(),
            redirect_uris: vec![redirect_uri.clone()],
            client_secret_hash: Some(sha256_hex(&client_secret)),
            auth_method: "client_secret_post".into(),
            source: "static".into(),
            created_at: Utc::now(),
        };
        inner.oauth_clients.insert(client_id.clone(), rec);
        push_audit(
            &mut inner.audit_log,
            AuditEvent {
                id: short_id(),
                timestamp: Utc::now(),
                actor: "admin".into(),
                workspace_id: "-".into(),
                tool: "oauth.create_client".into(),
                outcome: "ok".into(),
                duration_ms: 0,
                detail: Some(format!("static client={client_name} ({client_id})")),
            },
        );
        CreatedStaticClient {
            client_id,
            client_secret,
            client_name,
            redirect_uris: vec![redirect_uri],
        }
    }

    pub async fn upsert_cimd_client(
        &self,
        client_id: String,
        client_name: String,
        redirect_uris: Vec<String>,
    ) -> OAuthClientRecord {
        let mut inner = self.inner.write().await;
        if inner.oauth_clients.len() >= MAX_OAUTH_CLIENTS && !inner.oauth_clients.contains_key(&client_id) {
            let oldest = inner
                .oauth_clients
                .values()
                .filter(|c| c.source != "static")
                .min_by_key(|c| c.created_at)
                .map(|c| c.client_id.clone());
            if let Some(id) = oldest {
                inner.oauth_clients.remove(&id);
            }
        }
        let rec = OAuthClientRecord {
            client_id: client_id.clone(),
            client_name,
            redirect_uris,
            client_secret_hash: None,
            auth_method: "none".into(),
            source: "cimd".into(),
            created_at: Utc::now(),
        };
        inner.oauth_clients.insert(client_id, rec.clone());
        rec
    }

    pub async fn get_oauth_client(&self, client_id: &str) -> Option<OAuthClientRecord> {
        let inner = self.inner.read().await;
        inner.oauth_clients.get(client_id).cloned()
    }

    pub async fn list_workspace_options(&self) -> Vec<OAuthWorkspaceOption> {
        let inner = self.inner.read().await;
        let mut out: Vec<OAuthWorkspaceOption> = inner
            .workspaces
            .values()
            .filter_map(|w| {
                let dev = inner.devices.get(&w.device_id)?;
                if dev.revoked {
                    return None;
                }
                Some(OAuthWorkspaceOption {
                    id: w.id.clone(),
                    name: w.name.clone(),
                    online: dev.online,
                    capabilities: w.capabilities,
                })
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_pending_auth(
        &self,
        client_id: String,
        client_name: String,
        client_source: String,
        redirect_uri: String,
        code_challenge: Option<String>,
        state: Option<String>,
        scope: String,
        resource: Option<String>,
        requested_workspace_id: Option<String>,
    ) -> OAuthPendingAuth {
        let csrf_token = format!("csrf_{}", random_hex_token(16));
        let pending = OAuthPendingAuth {
            csrf_token: csrf_token.clone(),
            client_id,
            client_name,
            client_source,
            redirect_uri,
            code_challenge,
            state,
            scope,
            resource,
            requested_workspace_id,
            expires_at: Instant::now() + OAUTH_PENDING_TTL,
        };
        let mut inner = self.inner.write().await;
        let now = Instant::now();
        inner.oauth_pending.retain(|_, p| p.expires_at > now);
        inner.oauth_pending.insert(csrf_token, pending.clone());
        pending
    }

    pub async fn take_pending_auth(&self, csrf_token: &str) -> Option<OAuthPendingAuth> {
        let mut inner = self.inner.write().await;
        let rec = inner.oauth_pending.remove(csrf_token)?;
        if rec.expires_at <= Instant::now() {
            return None;
        }
        Some(rec)
    }

    pub async fn reinsert_pending_auth(&self, mut pending: OAuthPendingAuth) -> OAuthPendingAuth {
        let new_csrf = format!("csrf_{}", random_hex_token(16));
        pending.csrf_token = new_csrf.clone();
        pending.expires_at = Instant::now() + OAUTH_PENDING_TTL;
        let mut inner = self.inner.write().await;
        inner.oauth_pending.insert(new_csrf, pending.clone());
        pending
    }

    pub async fn issue_auth_code(
        &self,
        pending: &OAuthPendingAuth,
        workspace_ids: Vec<String>,
    ) -> String {
        let raw_code = format!("code_{}", random_hex_token(20));
        let code_hash = sha256_hex(&raw_code);
        let mut inner = self.inner.write().await;
        let now = Instant::now();
        inner
            .oauth_codes
            .retain(|_, c| !c.used && c.expires_at > now);
        inner.oauth_codes.insert(
            code_hash,
            OAuthAuthCode {
                client_id: pending.client_id.clone(),
                client_name: pending.client_name.clone(),
                redirect_uri: pending.redirect_uri.clone(),
                code_challenge: pending.code_challenge.clone(),
                scope: pending.scope.clone(),
                resource: pending.resource.clone(),
                workspace_ids: workspace_ids.clone(),
                expires_at: now + OAUTH_CODE_TTL,
                used: false,
            },
        );
        push_audit(
            &mut inner.audit_log,
            AuditEvent {
                id: short_id(),
                timestamp: Utc::now(),
                actor: "admin".into(),
                workspace_id: workspace_ids.join(","),
                tool: "oauth.approve".into(),
                outcome: "ok".into(),
                duration_ms: 0,
                detail: Some(format!("client={}", pending.client_name)),
            },
        );
        raw_code
    }

    pub async fn exchange_auth_code(
        &self,
        code: &str,
        client_id: &str,
        client_secret: Option<&str>,
        redirect_uri: &str,
        code_verifier: Option<&str>,
        resource: Option<&str>,
    ) -> Result<OAuthTokenPair, OAuthTokenError> {
        let mut inner = self.inner.write().await;
        let code_hash = sha256_hex(code.trim());
        let now = Instant::now();

        let (
            stored_client_id,
            stored_client_name,
            stored_redirect,
            stored_challenge,
            stored_scope,
            workspace_ids,
        ) = {
            let Some(rec) = inner.oauth_codes.get_mut(&code_hash) else {
                return Err(OAuthTokenError {
                    error: "invalid_grant",
                    description: "authorization code not found".into(),
                });
            };
            if rec.used {
                return Err(OAuthTokenError {
                    error: "invalid_grant",
                    description: "authorization code already used".into(),
                });
            }
            if rec.expires_at <= now {
                return Err(OAuthTokenError {
                    error: "invalid_grant",
                    description: "authorization code expired".into(),
                });
            }
            if rec.client_id != client_id {
                return Err(OAuthTokenError {
                    error: "invalid_grant",
                    description: "client_id mismatch".into(),
                });
            }
            if rec.redirect_uri != redirect_uri {
                return Err(OAuthTokenError {
                    error: "invalid_grant",
                    description: "redirect_uri mismatch".into(),
                });
            }
            if let (Some(req_res), Some(auth_res)) = (resource, rec.resource.as_deref())
                && req_res.trim_end_matches('/') != auth_res.trim_end_matches('/')
            {
                return Err(OAuthTokenError {
                    error: "invalid_target",
                    description: "resource parameter mismatch".into(),
                });
            }
            rec.used = true;
            (
                rec.client_id.clone(),
                rec.client_name.clone(),
                rec.redirect_uri.clone(),
                rec.code_challenge.clone(),
                rec.scope.clone(),
                rec.workspace_ids.clone(),
            )
        };
        let _ = stored_redirect;

        // Verify confidential client secret if registered with one
        let is_confidential = if let Some(client_rec) = inner.oauth_clients.get(&stored_client_id)
            && let Some(expected_secret_hash) = &client_rec.client_secret_hash
        {
            let Some(supplied_secret) = client_secret else {
                return Err(OAuthTokenError {
                    error: "invalid_client",
                    description: "missing client_secret".into(),
                });
            };
            if sha256_hex(supplied_secret) != *expected_secret_hash {
                return Err(OAuthTokenError {
                    error: "invalid_client",
                    description: "invalid client_secret".into(),
                });
            }
            true
        } else {
            false
        };

        // Verify PKCE S256 if code_challenge was issued (always mandatory for public clients)
        if let Some(challenge) = &stored_challenge {
            let Some(verifier) = code_verifier else {
                return Err(OAuthTokenError {
                    error: "invalid_grant",
                    description: "missing PKCE code_verifier".into(),
                });
            };
            if !verify_pkce_s256(verifier, challenge) {
                return Err(OAuthTokenError {
                    error: "invalid_grant",
                    description: "PKCE code_verifier verification failed".into(),
                });
            }
        } else if !is_confidential {
            return Err(OAuthTokenError {
                error: "invalid_grant",
                description: "PKCE code_verifier required for public client".into(),
            });
        }

        if inner.oauth_grants.len() >= MAX_OAUTH_GRANTS {
            let oldest = inner
                .oauth_grants
                .values()
                .min_by_key(|g| g.created_at)
                .map(|g| g.id.clone());
            if let Some(id) = oldest {
                inner.oauth_grants.remove(&id);
            }
        }

        let access_token = format!("oat_{}", random_hex_token(24));
        let refresh_token = format!("ort_{}", random_hex_token(24));
        let grant_id = format!("grant_{}", short_id());
        let now_utc = Utc::now();
        let access_expires_at_utc =
            now_utc + chrono::Duration::seconds(OAUTH_ACCESS_TTL.as_secs() as i64);

        inner.oauth_grants.insert(
            grant_id,
            OAuthGrantRecord {
                id: format!("grant_{}", short_id()),
                client_id: stored_client_id,
                client_name: stored_client_name.clone(),
                workspace_ids: workspace_ids.clone(),
                scope: stored_scope.clone(),
                access_token_hash: sha256_hex(&access_token),
                access_expires_at: now + OAUTH_ACCESS_TTL,
                access_expires_at_utc,
                refresh_token_hash: sha256_hex(&refresh_token),
                refresh_expires_at: now + OAUTH_REFRESH_TTL,
                revoked: false,
                created_at: now_utc,
            },
        );

        // Fix grant record id to match map key cleanly
        let last_key = inner
            .oauth_grants
            .iter()
            .find(|(_, g)| g.access_token_hash == sha256_hex(&access_token))
            .map(|(k, _)| k.clone());
        if let Some(k) = last_key
            && let Some(g) = inner.oauth_grants.get_mut(&k)
        {
            g.id = k;
        }

        push_audit(
            &mut inner.audit_log,
            AuditEvent {
                id: short_id(),
                timestamp: now_utc,
                actor: "oauth".into(),
                workspace_id: workspace_ids.join(","),
                tool: "oauth.token".into(),
                outcome: "ok".into(),
                duration_ms: 0,
                detail: Some(format!("issued token for {stored_client_name}")),
            },
        );

        Ok(OAuthTokenPair {
            access_token,
            expires_in: OAUTH_ACCESS_TTL.as_secs(),
            refresh_token,
            scope: stored_scope,
        })
    }

    pub async fn exchange_refresh_token(
        &self,
        refresh_token: &str,
        client_id: Option<&str>,
        client_secret: Option<&str>,
    ) -> Result<OAuthTokenPair, OAuthTokenError> {
        let mut inner = self.inner.write().await;
        let rt_hash = sha256_hex(refresh_token.trim());
        let now = Instant::now();

        let grant_key = inner
            .oauth_grants
            .iter()
            .find(|(_, g)| g.refresh_token_hash == rt_hash)
            .map(|(k, _)| k.clone());

        let Some(key) = grant_key else {
            return Err(OAuthTokenError {
                error: "invalid_grant",
                description: "refresh token not found".into(),
            });
        };

        let grant_client_id = inner.oauth_grants[&key].client_id.clone();
        if let Some(cid) = client_id
            && cid != grant_client_id
        {
            return Err(OAuthTokenError {
                error: "invalid_grant",
                description: "client_id mismatch on refresh".into(),
            });
        }
        if let Some(client_rec) = inner.oauth_clients.get(&grant_client_id)
            && let Some(expected_secret_hash) = &client_rec.client_secret_hash
        {
            let Some(supplied_secret) = client_secret else {
                return Err(OAuthTokenError {
                    error: "invalid_client",
                    description: "missing client_secret".into(),
                });
            };
            if sha256_hex(supplied_secret) != *expected_secret_hash {
                return Err(OAuthTokenError {
                    error: "invalid_client",
                    description: "invalid client_secret".into(),
                });
            }
        }

        let grant = inner.oauth_grants.get_mut(&key).expect("grant exists");
        if grant.revoked || grant.refresh_expires_at <= now {
            return Err(OAuthTokenError {
                error: "invalid_grant",
                description: "refresh token expired or revoked".into(),
            });
        }

        let new_access = format!("oat_{}", random_hex_token(24));
        let new_refresh = format!("ort_{}", random_hex_token(24));
        let now_utc = Utc::now();
        grant.access_token_hash = sha256_hex(&new_access);
        grant.access_expires_at = now + OAUTH_ACCESS_TTL;
        grant.access_expires_at_utc =
            now_utc + chrono::Duration::seconds(OAUTH_ACCESS_TTL.as_secs() as i64);
        grant.refresh_token_hash = sha256_hex(&new_refresh);
        grant.refresh_expires_at = now + OAUTH_REFRESH_TTL;

        let scope = grant.scope.clone();
        let ws_list = grant.workspace_ids.join(",");
        let client_name = grant.client_name.clone();

        push_audit(
            &mut inner.audit_log,
            AuditEvent {
                id: short_id(),
                timestamp: now_utc,
                actor: "oauth".into(),
                workspace_id: ws_list,
                tool: "oauth.refresh".into(),
                outcome: "ok".into(),
                duration_ms: 0,
                detail: Some(format!("rotated tokens for {client_name}")),
            },
        );

        Ok(OAuthTokenPair {
            access_token: new_access,
            expires_in: OAUTH_ACCESS_TTL.as_secs(),
            refresh_token: new_refresh,
            scope,
        })
    }

    pub async fn revoke_oauth_token(&self, raw_token: &str) {
        let mut inner = self.inner.write().await;
        let tok_hash = sha256_hex(raw_token.trim());
        let mut target_info = None;
        for g in inner.oauth_grants.values_mut() {
            if g.access_token_hash == tok_hash || g.refresh_token_hash == tok_hash {
                g.revoked = true;
                target_info = Some((g.id.clone(), g.client_name.clone(), g.workspace_ids.join(",")));
            }
        }
        if let Some((gid, cname, ws_list)) = target_info {
            push_audit(
                &mut inner.audit_log,
                AuditEvent {
                    id: short_id(),
                    timestamp: Utc::now(),
                    actor: "oauth".into(),
                    workspace_id: ws_list,
                    tool: "oauth.revoke".into(),
                    outcome: "ok".into(),
                    duration_ms: 0,
                    detail: Some(format!("revoked grant={gid} client={cname}")),
                },
            );
        }
    }

    pub async fn revoke_oauth_grant(&self, grant_id: &str) -> bool {
        let mut inner = self.inner.write().await;
        let Some(g) = inner.oauth_grants.get_mut(grant_id) else {
            return false;
        };
        g.revoked = true;
        let cname = g.client_name.clone();
        let ws_list = g.workspace_ids.join(",");
        push_audit(
            &mut inner.audit_log,
            AuditEvent {
                id: short_id(),
                timestamp: Utc::now(),
                actor: "admin".into(),
                workspace_id: ws_list,
                tool: "oauth.revoke".into(),
                outcome: "ok".into(),
                duration_ms: 0,
                detail: Some(format!("revoked grant={grant_id} client={cname}")),
            },
        );
        true
    }

    pub async fn get_workspace_for_admin(
        &self,
        workspace_id: &str,
    ) -> Result<(Capabilities, bool), (u16, String)> {
        let inner = self.inner.read().await;
        let Some(ws) = inner.workspaces.get(workspace_id) else {
            return Err((404, format!("workspace '{workspace_id}' not found")));
        };
        let Some(dev) = inner.devices.get(&ws.device_id) else {
            return Err((503, "workspace device is missing".into()));
        };
        if dev.revoked {
            return Err((403, "device has been revoked".into()));
        }
        Ok((ws.capabilities, dev.online))
    }

    pub async fn rotate_workspace_mcp_token(&self, workspace_id: &str) -> Option<String> {
        let mut inner = self.inner.write().await;
        let ws = inner.workspaces.get_mut(workspace_id)?;
        let raw = format!("mcp_{}", random_hex_token(16));
        ws.mcp_token_hash = Some(sha256_hex(&raw));
        ws.mcp_token = Some(raw.clone());
        push_audit(
            &mut inner.audit_log,
            AuditEvent {
                id: short_id(),
                timestamp: Utc::now(),
                actor: "admin".into(),
                workspace_id: workspace_id.to_string(),
                tool: "workspace.rotate_token".into(),
                outcome: "ok".into(),
                duration_ms: 0,
                detail: Some("rotated MCP bearer token".into()),
            },
        );
        Some(raw)
    }

    pub async fn invoke_workspace_tool(
        &self,
        workspace_id: &str,
        tool: &str,
        arguments: Value,
    ) -> Result<(ToolStatus, Option<Value>, Option<String>), String> {
        let started = Instant::now();
        let request_id = format!("req_{}", Uuid::new_v4());
        let (rx, tx) = {
            let mut inner = self.inner.write().await;
            let Some(ws) = inner.workspaces.get(workspace_id).cloned() else {
                return Err(format!("workspace '{workspace_id}' not found"));
            };
            let Some(dev) = inner.devices.get(&ws.device_id) else {
                return Err("workspace device not found".into());
            };
            if dev.revoked {
                return Err("device has been revoked".into());
            }
            if !dev.online {
                return Err("device is currently offline".into());
            }
            let Some(agent_tx) = dev.tx.clone() else {
                return Err("agent websocket channel unavailable".into());
            };

            let (resp_tx, resp_rx) = oneshot::channel();
            inner.pending_calls.insert(request_id.clone(), resp_tx);
            (resp_rx, agent_tx)
        };

        let send_res = tx
            .send(RelayMessage::InvokeTool {
                request_id: request_id.clone(),
                workspace_id: workspace_id.to_string(),
                tool: tool.to_string(),
                arguments,
            })
            .await;

        if send_res.is_err() {
            let mut inner = self.inner.write().await;
            inner.pending_calls.remove(&request_id);
            self.record_audit(
                "mcp",
                workspace_id,
                tool,
                "error",
                started.elapsed().as_millis() as u64,
                Some("agent channel closed".into()),
            )
            .await;
            return Err("failed to send request to agent".into());
        }

        let waited = tokio::time::timeout(AGENT_CALL_TIMEOUT, rx).await;
        let duration_ms = started.elapsed().as_millis() as u64;

        match waited {
            Ok(Ok(AgentMessage::ToolResult {
                status,
                result,
                error,
                ..
            })) => {
                let outcome = match status {
                    ToolStatus::Ok => "ok",
                    ToolStatus::PermissionDenied => "denied",
                    ToolStatus::Conflict => "conflict",
                    ToolStatus::InvalidInput => "invalid",
                    ToolStatus::IoError | ToolStatus::InternalError => "error",
                };
                self.record_audit(
                    "mcp",
                    workspace_id,
                    tool,
                    outcome,
                    duration_ms,
                    error.clone(),
                )
                .await;
                Ok((status, result, error))
            }
            Ok(Ok(_)) => Err("unexpected agent response type".into()),
            Ok(Err(_)) => {
                self.record_audit(
                    "mcp",
                    workspace_id,
                    tool,
                    "error",
                    duration_ms,
                    Some("agent disconnected before replying".into()),
                )
                .await;
                Err("agent disconnected before replying".into())
            }
            Err(_) => {
                let mut inner = self.inner.write().await;
                inner.pending_calls.remove(&request_id);
                drop(inner);
                self.record_audit(
                    "mcp",
                    workspace_id,
                    tool,
                    "timeout",
                    duration_ms,
                    Some("agent call timed out".into()),
                )
                .await;
                Err("agent tool invocation timed out".into())
            }
        }
    }

    pub async fn record_audit(
        &self,
        actor: &str,
        workspace_id: &str,
        tool: &str,
        outcome: &str,
        duration_ms: u64,
        detail: Option<String>,
    ) {
        let mut inner = self.inner.write().await;
        push_audit(
            &mut inner.audit_log,
            AuditEvent {
                id: short_id(),
                timestamp: Utc::now(),
                actor: actor.to_string(),
                workspace_id: workspace_id.to_string(),
                tool: tool.to_string(),
                outcome: outcome.to_string(),
                duration_ms,
                detail,
            },
        );
    }

    pub async fn status_snapshot(&self) -> StatusSnapshot {
        let inner = self.inner.read().await;
        let base_url = inner
            .public_url
            .clone()
            .unwrap_or_else(|| self.config.base_url());

        let mut devices: Vec<DeviceSummary> = inner
            .devices
            .values()
            .map(|d| DeviceSummary {
                id: d.id.clone(),
                name: d.name.clone(),
                agent_version: d.agent_version.clone(),
                online: d.online,
                revoked: d.revoked,
                connected_at: d.connected_at,
                last_seen: d.last_seen,
                workspace_count: d.workspace_ids.len(),
            })
            .collect();
        devices.sort_by(|a, b| a.connected_at.cmp(&b.connected_at));

        let mut workspaces: Vec<WorkspaceSummary> = inner
            .workspaces
            .values()
            .map(|w| {
                let (online, revoked) = inner
                    .devices
                    .get(&w.device_id)
                    .map_or((false, false), |d| (d.online, d.revoked));
                let mcp_path = format!("/d/{}/mcp", w.id);
                let mcp_url = format!("{base_url}{mcp_path}");
                WorkspaceSummary {
                    id: w.id.clone(),
                    name: w.name.clone(),
                    device_id: w.device_id.clone(),
                    device_name: w.device_name.clone(),
                    online,
                    revoked,
                    root_label: w.root_label.clone(),
                    capabilities: w.capabilities,
                    mcp_path,
                    mcp_url,
                    requires_mcp_token: w.mcp_token_hash.is_some(),
                    mcp_token: w.mcp_token.clone(),
                }
            })
            .collect();
        workspaces.sort_by(|a, b| a.id.cmp(&b.id));

        let mut oauth_clients: Vec<OAuthClientSummary> = inner
            .oauth_clients
            .values()
            .map(|c| OAuthClientSummary {
                client_id: c.client_id.clone(),
                client_name: c.client_name.clone(),
                redirect_uris: c.redirect_uris.clone(),
                auth_method: c.auth_method.clone(),
                source: c.source.clone(),
                created_at: c.created_at,
            })
            .collect();
        oauth_clients.sort_by(|a, b| b.created_at.cmp(&a.created_at));

        let mut oauth_grants: Vec<OAuthGrantSummary> = inner
            .oauth_grants
            .values()
            .map(|g| OAuthGrantSummary {
                id: g.id.clone(),
                client_id: g.client_id.clone(),
                client_name: g.client_name.clone(),
                workspace_ids: g.workspace_ids.clone(),
                scope: g.scope.clone(),
                revoked: g.revoked,
                created_at: g.created_at,
                access_expires_at: g.access_expires_at_utc,
            })
            .collect();
        oauth_grants.sort_by(|a, b| b.created_at.cmp(&a.created_at));

        let online_devices = devices.iter().filter(|d| d.online).count();
        let audit_log: Vec<AuditEvent> = inner.audit_log.iter().rev().cloned().collect();

        StatusSnapshot {
            base_url,
            require_mcp_auth: self.config.require_mcp_auth,
            online_devices,
            total_devices: devices.len(),
            total_workspaces: workspaces.len(),
            devices,
            workspaces,
            oauth_clients,
            oauth_grants,
            audit_log,
        }
    }
}

fn push_audit(log: &mut VecDeque<AuditEvent>, ev: AuditEvent) {
    if log.len() >= MAX_AUDIT_ENTRIES {
        log.pop_front();
    }
    log.push_back(ev);
}

#[must_use]
pub fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

#[must_use]
pub fn random_hex_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

fn short_id() -> String {
    let u = Uuid::new_v4().simple().to_string();
    u[..8].to_string()
}

#[must_use]
pub fn verify_pkce_s256(code_verifier: &str, code_challenge: &str) -> bool {
    if code_verifier.len() < 43 || code_verifier.len() > 128 {
        return false;
    }
    let digest = Sha256::digest(code_verifier.as_bytes());
    let computed = URL_SAFE_NO_PAD.encode(digest);
    constant_time_eq_bytes(computed.as_bytes(), code_challenge.trim().as_bytes())
}

#[must_use]
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
