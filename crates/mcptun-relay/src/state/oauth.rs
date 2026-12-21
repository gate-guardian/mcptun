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

#[tokio::test]
async fn pending_limit_preserves_active_approvals_and_reclaims_expired_slots() {
    let state = super::test_state();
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
    async fn save_client(&self, rec: &OAuthClientRecord) -> Result<(), String> {
        let mut inner = self.oauth.write().await;
        let evict = if inner.oauth_clients.len() >= MAX_OAUTH_CLIENTS
            && !inner.oauth_clients.contains_key(&rec.client_id)
        {
            let now = Utc::now();
            let candidate = inner
                .oauth_clients
                .values()
                .filter(|c| {
                    c.source != "static"
                        && !inner.oauth_grants.values().any(|g| {
                            g.client_id == c.client_id && !g.revoked && g.refresh_expires_at > now
                        })
                })
                .min_by_key(|c| c.created_at)
                .ok_or("OAuth client registry limit reached")?;
            Some(candidate.client_id.clone())
        } else {
            None
        };
        self.store
            .commit(|rows| {
                if let Some(id) = &evict {
                    rows.delete("client", id)?;
                }
                rows.put("client", &rec.client_id, rec)
            })
            .map_err(|e| e.to_string())?;
        if let Some(id) = evict {
            inner.oauth_clients.remove(&id);
        }
        inner
            .oauth_clients
            .insert(rec.client_id.clone(), rec.clone());
        Ok(())
    }

    pub async fn register_dcr_client(
        &self,
        client_name: String,
        redirect_uris: Vec<String>,
        auth_method: String,
    ) -> Result<(OAuthClientRecord, Option<String>), String> {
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
        self.save_client(&rec).await?;
        self.push_audit(AuditEvent {
            id: short_id(),
            timestamp: Utc::now(),
            actor: "oauth".into(),
            workspace_id: "-".into(),
            tool: "oauth.register".into(),
            outcome: "ok".into(),
            duration_ms: 0,
            detail: Some(format!("dcr client={client_name} ({client_id})")),
        });
        Ok((rec, raw_secret))
    }

    pub async fn create_static_oauth_client(
        &self,
        client_name: String,
        redirect_uri: String,
    ) -> Result<CreatedStaticClient, String> {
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
        self.save_client(&rec).await?;
        self.push_audit(AuditEvent {
            id: short_id(),
            timestamp: Utc::now(),
            actor: "admin".into(),
            workspace_id: "-".into(),
            tool: "oauth.create_client".into(),
            outcome: "ok".into(),
            duration_ms: 0,
            detail: Some(format!("static client={client_name} ({client_id})")),
        });
        Ok(CreatedStaticClient {
            client_id,
            client_secret,
            client_name,
            redirect_uris: vec![redirect_uri],
        })
    }

    pub async fn upsert_cimd_client(
        &self,
        client_id: String,
        client_name: String,
        redirect_uris: Vec<String>,
    ) -> Result<OAuthClientRecord, String> {
        let rec = OAuthClientRecord {
            client_id: client_id.clone(),
            client_name,
            redirect_uris,
            client_secret_hash: None,
            auth_method: "none".into(),
            source: "cimd".into(),
            created_at: Utc::now(),
        };
        self.save_client(&rec).await?;
        Ok(rec)
    }

    pub async fn get_oauth_client(&self, client_id: &str) -> Option<OAuthClientRecord> {
        let inner = self.oauth.read().await;
        inner.oauth_clients.get(client_id).cloned()
    }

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

    pub async fn take_pending_auth(&self, csrf_token: &str) -> Option<OAuthPendingAuth> {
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
    pub async fn approve_pending_auth(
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

    pub async fn exchange_auth_code(
        &self,
        code: &str,
        client_id: &str,
        client_secret: Option<&str>,
        redirect_uri: &str,
        code_verifier: Option<&str>,
        resource: Option<&str>,
    ) -> Result<OAuthTokenPair, OAuthTokenError> {
        let mut inner = self.oauth.write().await;
        let code_hash = sha256_hex(code.trim());
        let now = Instant::now();

        {
            let Some(rec) = inner.oauth_codes.get(&code_hash) else {
                return Err(OAuthTokenError {
                    error: "invalid_grant",
                    description: "authorization code not found".into(),
                });
            };
            if rec.invalidated {
                return Err(OAuthTokenError {
                    error: "invalid_grant",
                    description: "authorization code invalidated due to workspace change".into(),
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
        }
        // A matching redemption attempt consumes the code even if proof fails.
        let rec = inner
            .oauth_codes
            .remove(&code_hash)
            .expect("code checked under lock");

        // Verify confidential client secret if registered with one
        let client_rec =
            inner
                .oauth_clients
                .get(&rec.client_id)
                .ok_or_else(|| OAuthTokenError {
                    error: "invalid_client",
                    description: "client registration no longer exists".into(),
                })?;
        let is_confidential = if let Some(expected_secret_hash) = &client_rec.client_secret_hash {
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
        if let Some(challenge) = &rec.code_challenge {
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

        let evict = if inner.oauth_grants.len() >= MAX_OAUTH_GRANTS {
            inner
                .oauth_grants
                .values()
                .min_by_key(|g| g.created_at)
                .map(|g| g.id.clone())
        } else {
            None
        };

        let access_token = format!("oat_{}", random_hex_token(24));
        let refresh_token = format!("ort_{}", random_hex_token(24));
        let grant_id = format!("grant_{}", random_hex_token(16));
        let now_utc = Utc::now();
        let grant = OAuthGrantRecord {
            id: grant_id.clone(),
            client_id: rec.client_id,
            client_name: rec.client_name.clone(),
            workspace_ids: rec.workspace_ids.clone(),
            access_token_hash: sha256_hex(&access_token),
            access_expires_at: now_utc + OAUTH_ACCESS_TTL,
            refresh_token_hash: sha256_hex(&refresh_token),
            refresh_expires_at: now_utc + OAUTH_REFRESH_TTL,
            revoked: false,
            created_at: now_utc,
        };
        self.store.commit(|rows| {
            if let Some(id) = &evict {
                rows.delete("grant", id)?;
            }
            rows.put("grant", &grant_id, &grant)
        })?;
        if let Some(id) = evict {
            inner.oauth_grants.remove(&id);
        }
        inner.oauth_grants.insert(grant_id, grant);

        self.push_audit(AuditEvent {
            id: short_id(),
            timestamp: now_utc,
            actor: "oauth".into(),
            workspace_id: rec.workspace_ids.join(","),
            tool: "oauth.token".into(),
            outcome: "ok".into(),
            duration_ms: 0,
            detail: Some(format!("issued token for {}", rec.client_name)),
        });

        Ok(OAuthTokenPair {
            access_token,
            expires_in: OAUTH_ACCESS_TTL.as_secs(),
            refresh_token,
            scope: TOOLS_SCOPE.into(),
        })
    }

    pub async fn exchange_refresh_token(
        &self,
        refresh_token: &str,
        client_id: Option<&str>,
        client_secret: Option<&str>,
    ) -> Result<OAuthTokenPair, OAuthTokenError> {
        let mut inner = self.oauth.write().await;
        let rt_hash = sha256_hex(refresh_token.trim());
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
        let client_rec =
            inner
                .oauth_clients
                .get(&grant_client_id)
                .ok_or_else(|| OAuthTokenError {
                    error: "invalid_client",
                    description: "client registration no longer exists".into(),
                })?;
        if let Some(expected_secret_hash) = &client_rec.client_secret_hash {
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

        let mut grant = inner.oauth_grants[&key].clone();
        let now_utc = Utc::now();
        if grant.revoked || grant.refresh_expires_at <= now_utc {
            return Err(OAuthTokenError {
                error: "invalid_grant",
                description: "refresh token expired or revoked".into(),
            });
        }

        let new_access = format!("oat_{}", random_hex_token(24));
        let new_refresh = format!("ort_{}", random_hex_token(24));
        grant.access_token_hash = sha256_hex(&new_access);
        grant.access_expires_at = now_utc + OAUTH_ACCESS_TTL;
        grant.refresh_token_hash = sha256_hex(&new_refresh);
        grant.refresh_expires_at = now_utc + OAUTH_REFRESH_TTL;

        let ws_list = grant.workspace_ids.join(",");
        let client_name = grant.client_name.clone();
        self.store.commit(|rows| rows.put("grant", &key, &grant))?;
        inner.oauth_grants.insert(key, grant);

        self.push_audit(AuditEvent {
            id: short_id(),
            timestamp: now_utc,
            actor: "oauth".into(),
            workspace_id: ws_list,
            tool: "oauth.refresh".into(),
            outcome: "ok".into(),
            duration_ms: 0,
            detail: Some(format!("rotated tokens for {client_name}")),
        });

        Ok(OAuthTokenPair {
            access_token: new_access,
            expires_in: OAUTH_ACCESS_TTL.as_secs(),
            refresh_token: new_refresh,
            scope: TOOLS_SCOPE.into(),
        })
    }

    pub async fn revoke_oauth_token(&self, raw_token: &str) -> Result<(), StorageError> {
        let mut inner = self.oauth.write().await;
        let tok_hash = sha256_hex(raw_token.trim());
        if let Some(g) = inner
            .oauth_grants
            .values_mut()
            .find(|g| g.access_token_hash == tok_hash || g.refresh_token_hash == tok_hash)
        {
            self.revoke_grant(g, "oauth")?;
        }
        Ok(())
    }

    pub async fn revoke_oauth_grant(&self, grant_id: &str) -> Result<bool, StorageError> {
        let mut inner = self.oauth.write().await;
        let Some(g) = inner.oauth_grants.get_mut(grant_id) else {
            return Ok(false);
        };
        self.revoke_grant(g, "admin")?;
        Ok(true)
    }

    fn revoke_grant(&self, g: &mut OAuthGrantRecord, actor: &str) -> Result<(), StorageError> {
        let revoked = OAuthGrantRecord {
            revoked: true,
            ..g.clone()
        };
        self.store
            .commit(|rows| rows.put("grant", &g.id, &revoked))?;
        *g = revoked;
        let grant_id = &g.id;
        let cname = g.client_name.clone();
        let ws_list = g.workspace_ids.join(",");
        self.push_audit(AuditEvent {
            id: short_id(),
            timestamp: Utc::now(),
            actor: actor.into(),
            workspace_id: ws_list,
            tool: "oauth.revoke".into(),
            outcome: "ok".into(),
            duration_ms: 0,
            detail: Some(format!("revoked grant={grant_id} client={cname}")),
        });
        Ok(())
    }
}
