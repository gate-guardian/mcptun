mod clients;
mod tokens;
use std::collections::HashSet;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use mcptun_protocol::Capabilities;
use serde::{Deserialize, Serialize};

use super::store::Rows;
use super::util::{random_hex_token, sha256_hex, short_id, verify_pkce_s256};
use super::{AuditEvent, RelayState};
use super::{OauthInner, RegistryInner, StorageError};

const OAUTH_PENDING_TTL: Duration = Duration::from_secs(300);
const OAUTH_CODE_TTL: Duration = Duration::from_secs(120);
const OAUTH_ACCESS_TTL: Duration = Duration::from_secs(3600);
const OAUTH_REFRESH_TTL: Duration = Duration::from_secs(30 * 24 * 3600);
const MAX_OAUTH_CLIENTS: usize = 256;
const MAX_PENDING_AUTH: usize = 256;
const MAX_OAUTH_GRANTS: usize = 512;
pub(crate) const TOOLS_SCOPE: &str = "mcp:tools";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedStaticClient {
    pub client_id: String,
    pub client_secret: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
pub struct OAuthWorkspaceSnapshot {
    pub mount_id: String,
    pub name: String,
    pub online: bool,
    pub capabilities: Capabilities,
    pub extensions: mcptun_protocol::ExtensionGrants,
    pub root_fingerprint: String,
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
    pub resource: Option<String>,
    pub requested_workspace_id: Option<String>,
    pub workspace_snapshots: Vec<OAuthWorkspaceSnapshot>,
    pub invalidated: bool,
    pub expires_at: Instant,
}

#[derive(Debug, Clone)]
pub(super) struct OAuthAuthCode {
    pub(super) client_id: String,
    pub(super) client_name: String,
    pub(super) redirect_uri: String,
    pub(super) code_challenge: Option<String>,
    pub(super) resource: Option<String>,
    pub(super) workspace_ids: Vec<String>,
    pub(super) expires_at: Instant,
    pub(super) invalidated: bool,
}

#[derive(Debug)]
pub enum OAuthApprovalOutcome {
    Expired,
    SnapshotChanged {
        pending: OAuthPendingAuth,
        reason: String,
    },
    Approved {
        pending: OAuthPendingAuth,
        code: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct OAuthGrantRecord {
    pub(super) id: String,
    pub(super) client_id: String,
    pub(super) client_name: String,
    pub(super) workspace_ids: Vec<String>,
    pub(super) access_token_hash: String,
    pub(super) access_expires_at: DateTime<Utc>,
    pub(super) refresh_token_hash: String,
    pub(super) refresh_expires_at: DateTime<Utc>,
    pub(super) revoked: bool,
    pub(super) created_at: DateTime<Utc>,
}

impl RelayState {
    pub(super) fn commit_mount_change(
        &self,
        oauth: &mut OauthInner,
        invalidated: &HashSet<String>,
        write: impl FnOnce(&Rows<'_>) -> anyhow::Result<()>,
    ) -> Result<(), StorageError> {
        let changed: Vec<_> = oauth
            .oauth_grants
            .values()
            .filter(|g| g.workspace_ids.iter().any(|id| invalidated.contains(id)))
            .cloned()
            .map(|mut grant| {
                grant.workspace_ids.retain(|id| !invalidated.contains(id));
                grant.revoked |= grant.workspace_ids.is_empty();
                grant
            })
            .collect();
        self.store.commit(|rows| {
            write(&rows)?;
            for grant in &changed {
                rows.put("grant", &grant.id, grant)?;
            }
            Ok(())
        })?;
        for grant in changed {
            oauth.oauth_grants.insert(grant.id.clone(), grant);
        }
        invalidate_pending(oauth, invalidated);
        Ok(())
    }
}

fn invalidate_pending(oauth: &mut OauthInner, invalidated_mount_ids: &HashSet<String>) {
    for code in oauth.oauth_codes.values_mut() {
        if code
            .workspace_ids
            .iter()
            .any(|id| invalidated_mount_ids.contains(id))
        {
            code.invalidated = true;
        }
    }
    for pending in oauth.oauth_pending.values_mut() {
        let touches_snapshot = pending
            .workspace_snapshots
            .iter()
            .any(|w| invalidated_mount_ids.contains(&w.mount_id));
        let touches_requested = pending
            .requested_workspace_id
            .as_ref()
            .is_some_and(|id| invalidated_mount_ids.contains(id));
        if touches_snapshot || touches_requested {
            pending.invalidated = true;
        }
    }
}

fn snapshot_workspaces_from_registry(reg: &RegistryInner) -> Vec<OAuthWorkspaceSnapshot> {
    let mut out: Vec<OAuthWorkspaceSnapshot> = reg
        .workspaces
        .values()
        .filter_map(|w| {
            let dev = reg.devices.get(&w.device_id)?;
            if dev.revoked {
                return None;
            }
            Some(OAuthWorkspaceSnapshot {
                mount_id: w.mount_id.clone(),
                name: w.name.clone(),
                online: dev.online,
                capabilities: w.capabilities,
                extensions: w.extensions.clone(),
                root_fingerprint: w.root_fingerprint.clone(),
            })
        })
        .collect();
    out.sort_by(|a, b| a.mount_id.cmp(&b.mount_id));
    out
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

impl From<StorageError> for OAuthTokenError {
    fn from(error: StorageError) -> Self {
        Self {
            error: "server_error",
            description: error.to_string(),
        }
    }
}

impl RelayState {
    pub(crate) async fn create_pending_auth(
        &self,
        client: OAuthClientRecord,
        redirect_uri: String,
        code_challenge: Option<String>,
        state: Option<String>,
        resource: Option<String>,
        requested_workspace_id: Option<String>,
    ) -> Option<OAuthPendingAuth> {
        let csrf_token = format!("csrf_{}", random_hex_token(16));
        let reg = self.registry.read().await;
        let mut inner = self.oauth.write().await;
        let now = Instant::now();
        inner.oauth_pending.retain(|_, p| p.expires_at > now);
        if inner.oauth_pending.len() >= MAX_PENDING_AUTH {
            return None;
        }
        let pending = OAuthPendingAuth {
            csrf_token: csrf_token.clone(),
            client_id: client.client_id,
            client_name: client.client_name,
            client_source: client.source,
            redirect_uri,
            code_challenge,
            state,
            resource,
            requested_workspace_id,
            workspace_snapshots: snapshot_workspaces_from_registry(&reg),
            invalidated: false,
            expires_at: now + OAUTH_PENDING_TTL,
        };
        inner.oauth_pending.insert(csrf_token, pending.clone());
        Some(pending)
    }

    pub(crate) async fn take_pending_auth(&self, csrf_token: &str) -> Option<OAuthPendingAuth> {
        let mut inner = self.oauth.write().await;
        let rec = inner.oauth_pending.remove(csrf_token)?;
        if rec.expires_at <= Instant::now() {
            return None;
        }
        Some(rec)
    }

    pub(crate) async fn retry_pending_auth(&self, csrf: &str) -> Option<OAuthPendingAuth> {
        let mut inner = self.oauth.write().await;
        let mut pending = inner.oauth_pending.remove(csrf)?;
        if pending.expires_at <= Instant::now() {
            return None;
        }
        pending.csrf_token = format!("csrf_{}", random_hex_token(16));
        inner
            .oauth_pending
            .insert(pending.csrf_token.clone(), pending.clone());
        Some(pending)
    }

    /// Atomically verifies that the workspace(s) selected during consent match the
    /// exact capability and root-identity snapshot presented to the user, consuming
    /// the pending auth and issuing an authorization code in one critical section.
    pub(crate) async fn approve_pending_auth(
        &self,
        csrf_token: &str,
        chosen_workspace_id: Option<&str>,
    ) -> OAuthApprovalOutcome {
        let reg = self.registry.read().await;
        let mut inner = self.oauth.write().await;
        let now = Instant::now();

        let Some(pending) = inner.oauth_pending.remove(csrf_token) else {
            return OAuthApprovalOutcome::Expired;
        };
        if pending.expires_at <= now {
            return OAuthApprovalOutcome::Expired;
        }

        let live_snapshots = snapshot_workspaces_from_registry(&reg);
        let chosen = chosen_workspace_id.map(str::trim).filter(|s| !s.is_empty());

        let (selected_ids, snapshot_matches) = if chosen == Some("__all__")
            || (chosen.is_none() && pending.requested_workspace_id.is_none())
        {
            let matches = !pending.workspace_snapshots.is_empty()
                && pending.workspace_snapshots.len() == live_snapshots.len()
                && pending
                    .workspace_snapshots
                    .iter()
                    .zip(live_snapshots.iter())
                    .all(|(shown, live)| {
                        shown.mount_id == live.mount_id
                            && shown.capabilities == live.capabilities
                            && shown.extensions == live.extensions
                            && shown.root_fingerprint == live.root_fingerprint
                    });
            let ids: Vec<String> = pending
                .workspace_snapshots
                .iter()
                .map(|w| w.mount_id.clone())
                .collect();
            (ids, matches)
        } else {
            let target_id = chosen
                .or(pending.requested_workspace_id.as_deref())
                .unwrap_or_default();
            let shown = pending
                .workspace_snapshots
                .iter()
                .find(|w| w.mount_id == target_id);
            let live = live_snapshots.iter().find(|w| w.mount_id == target_id);
            let matches = match (shown, live) {
                (Some(s), Some(l)) => {
                    s.capabilities == l.capabilities
                        && s.extensions == l.extensions
                        && s.root_fingerprint == l.root_fingerprint
                }
                _ => false,
            };
            (vec![target_id.to_string()], matches)
        };

        if pending.invalidated || !snapshot_matches || selected_ids.is_empty() {
            let reason = if live_snapshots.is_empty() {
                "No active workspace available to authorize. Run `mcptun join` first.".to_string()
            } else {
                "Workspace permissions or availability changed while approving; review and confirm again.".to_string()
            };
            let new_csrf = format!("csrf_{}", random_hex_token(16));
            let refreshed = OAuthPendingAuth {
                csrf_token: new_csrf.clone(),
                workspace_snapshots: live_snapshots,
                invalidated: false,
                expires_at: now + OAUTH_PENDING_TTL,
                ..pending
            };
            inner.oauth_pending.insert(new_csrf, refreshed.clone());
            return OAuthApprovalOutcome::SnapshotChanged {
                pending: refreshed,
                reason,
            };
        }

        let raw_code = format!("code_{}", random_hex_token(20));
        let code_hash = sha256_hex(&raw_code);
        inner
            .oauth_codes
            .retain(|_, c| !c.invalidated && c.expires_at > now);
        inner.oauth_codes.insert(
            code_hash,
            OAuthAuthCode {
                client_id: pending.client_id.clone(),
                client_name: pending.client_name.clone(),
                redirect_uri: pending.redirect_uri.clone(),
                code_challenge: pending.code_challenge.clone(),
                resource: pending.resource.clone(),
                workspace_ids: selected_ids.clone(),
                expires_at: now + OAUTH_CODE_TTL,
                invalidated: false,
            },
        );
        self.push_audit(AuditEvent {
            id: short_id(),
            timestamp: Utc::now(),
            actor: "admin".into(),
            workspace_id: selected_ids.join(","),
            tool: "oauth.approve".into(),
            outcome: "ok".into(),
            duration_ms: 0,
            detail: Some(format!("client={}", pending.client_name)),
        });
        OAuthApprovalOutcome::Approved {
            pending,
            code: raw_code,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn pending_limit_preserves_active_approvals_and_reclaims_expired_slots() {
        let state = crate::state::test_state();
        let redirect = "https://client.example/callback";
        let (client, _) = state
            .register_dcr_client("client".into(), vec![redirect.into()], "none".into())
            .await
            .unwrap();
        let create =
            || state.create_pending_auth(client.clone(), redirect.into(), None, None, None, None);
        let first = create().await.unwrap();
        for _ in 1..MAX_PENDING_AUTH {
            create().await.unwrap();
        }
        assert!(create().await.is_none());
        let retry = state.retry_pending_auth(&first.csrf_token).await.unwrap();
        assert_eq!(retry.expires_at, first.expires_at);
        assert!(state.take_pending_auth(&first.csrf_token).await.is_none());
        assert!(create().await.is_none());
        state
            .oauth
            .write()
            .await
            .oauth_pending
            .get_mut(&retry.csrf_token)
            .unwrap()
            .expires_at = Instant::now();
        create().await.unwrap();
        assert!(create().await.is_none());
    }
}
