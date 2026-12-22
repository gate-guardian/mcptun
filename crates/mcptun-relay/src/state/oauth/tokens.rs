use super::*;
impl RelayState {
    pub(crate) async fn exchange_auth_code(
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

    pub(crate) async fn exchange_refresh_token(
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

    pub(crate) async fn revoke_oauth_token(&self, raw_token: &str) -> Result<(), StorageError> {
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

    pub(crate) async fn revoke_oauth_grant(&self, grant_id: &str) -> Result<bool, StorageError> {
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
