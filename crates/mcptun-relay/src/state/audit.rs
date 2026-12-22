use std::collections::{BTreeMap, BTreeSet, VecDeque};

use chrono::{DateTime, Utc};
use mcptun_protocol::{Capabilities, ExtensionGrants, WorkspaceMode};
use serde::{Deserialize, Serialize};

use super::RelayState;
use super::util::short_id;

pub(super) const MAX_AUDIT_ENTRIES: usize = 500;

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
pub struct ExtensionSummary {
    pub mcp: BTreeMap<String, BTreeSet<String>>,
    pub agents: BTreeMap<String, BTreeSet<WorkspaceMode>>,
}

impl From<&ExtensionGrants> for ExtensionSummary {
    fn from(grants: &ExtensionGrants) -> Self {
        Self {
            mcp: grants
                .mcp
                .iter()
                .map(|(name, grant)| (name.clone(), grant.tools.clone()))
                .collect(),
            agents: grants
                .agents
                .iter()
                .map(|(name, grant)| (name.clone(), grant.workspaces.clone()))
                .collect(),
        }
    }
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
    pub extensions: ExtensionSummary,
    pub tool_count: usize,
    pub mcp_path: String,
    pub mcp_url: String,
    pub network_reviews: Vec<mcptun_protocol::NetworkReview>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub base_url: String,
    pub online_devices: usize,
    pub total_devices: usize,
    pub total_workspaces: usize,
    pub devices: Vec<DeviceSummary>,
    pub workspaces: Vec<WorkspaceSummary>,
    pub oauth_clients: Vec<OAuthClientSummary>,
    pub oauth_grants: Vec<OAuthGrantSummary>,
    pub audit_log: Vec<AuditEvent>,
}

impl RelayState {
    fn audit_log(&self) -> std::sync::MutexGuard<'_, VecDeque<AuditEvent>> {
        self.audit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    // No suspension between committing a registration and returning its connection.
    pub(super) fn push_audit(&self, event: AuditEvent) {
        let mut log = self.audit_log();
        if log.len() >= MAX_AUDIT_ENTRIES {
            log.pop_front();
        }
        log.push_back(event);
    }

    pub(crate) fn record_audit(
        &self,
        actor: &str,
        workspace_id: &str,
        tool: &str,
        outcome: &str,
        duration_ms: u64,
        detail: Option<String>,
    ) {
        self.push_audit(AuditEvent {
            id: short_id(),
            timestamp: Utc::now(),
            actor: actor.to_string(),
            workspace_id: workspace_id.to_string(),
            tool: tool.to_string(),
            outcome: outcome.to_string(),
            duration_ms,
            detail,
        });
    }

    pub async fn status_snapshot(&self) -> StatusSnapshot {
        let reg = self.registry.read().await;
        let base_url = self.config.base_url();

        let mut devices: Vec<DeviceSummary> = reg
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
                workspace_count: d.mount_ids.len(),
            })
            .collect();
        devices.sort_by_key(|d| d.connected_at);

        let mut workspaces: Vec<WorkspaceSummary> = reg
            .workspaces
            .values()
            .map(|w| {
                let (online, revoked) = reg
                    .devices
                    .get(&w.device_id)
                    .map_or((false, false), |d| (d.online, d.revoked));
                let mcp_path = format!("/d/{}/mcp", w.mount_id);
                let mcp_url = format!("{base_url}{mcp_path}");
                WorkspaceSummary {
                    id: w.mount_id.clone(),
                    name: w.name.clone(),
                    device_id: w.device_id.clone(),
                    device_name: w.device_name.clone(),
                    online,
                    revoked,
                    root_label: w.root_label.clone(),
                    capabilities: w.capabilities,
                    extensions: ExtensionSummary::from(&w.extensions),
                    tool_count: w.tools.len(),
                    mcp_path,
                    mcp_url,
                    network_reviews: reg
                        .devices
                        .get(&w.device_id)
                        .and_then(|d| d.network.rows.get(&w.mount_id))
                        .cloned()
                        .unwrap_or_default(),
                }
            })
            .collect();
        workspaces.sort_by(|a, b| a.id.cmp(&b.id));
        drop(reg);

        let oauth = self.oauth.read().await;
        let mut oauth_clients: Vec<OAuthClientSummary> = oauth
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
        oauth_clients.sort_by_key(|c| std::cmp::Reverse(c.created_at));

        let mut oauth_grants: Vec<OAuthGrantSummary> = oauth
            .oauth_grants
            .values()
            .map(|g| OAuthGrantSummary {
                id: g.id.clone(),
                client_id: g.client_id.clone(),
                client_name: g.client_name.clone(),
                workspace_ids: g.workspace_ids.clone(),
                scope: super::TOOLS_SCOPE.into(),
                revoked: g.revoked,
                created_at: g.created_at,
                access_expires_at: g.access_expires_at,
            })
            .collect();
        oauth_grants.sort_by_key(|g| std::cmp::Reverse(g.created_at));

        drop(oauth);

        let online_devices = devices.iter().filter(|d| d.online).count();
        let audit_log = self.audit_log().iter().rev().cloned().collect();

        StatusSnapshot {
            base_url,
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
