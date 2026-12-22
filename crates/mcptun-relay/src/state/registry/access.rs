use super::*;
impl RelayState {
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
        let Some(supplied) = bearer_token else {
            return Err(McpAuthRejection {
                status_code: 401,
                message: "missing Bearer token".into(),
                challenge_bearer: true,
                insufficient_scope: false,
            });
        };
        let supplied_hash = sha256_hex(supplied);
        if supplied_hash != ws.mcp_token_hash {
            let now = Utc::now();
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
            scope_id: ws.scope_id.clone(),
            admission: Arc::clone(&ws.admission),
            tx,
        })
    }

    pub async fn rotate_workspace_mcp_token(
        &self,
        mount_id: &str,
    ) -> Result<Option<String>, StorageError> {
        let raw = {
            let mut inner = self.registry.write().await;
            let Some(ws) = inner.workspaces.get_mut(mount_id) else {
                return Ok(None);
            };
            let raw = format!("mcp_{}", random_hex_token(16));
            let mut updated = ws.clone();
            updated.mcp_token_hash = sha256_hex(&raw);
            self.store
                .commit(|rows| rows.put("mount", mount_id, &updated))?;
            *ws = updated;
            raw
        };
        self.push_audit(AuditEvent {
            id: short_id(),
            timestamp: Utc::now(),
            actor: "admin".into(),
            workspace_id: mount_id.to_string(),
            tool: "workspace.rotate_token".into(),
            outcome: "ok".into(),
            duration_ms: 0,
            detail: Some("rotated MCP bearer token".into()),
        });
        Ok(Some(raw))
    }
}
