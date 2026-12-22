use super::*;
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

    pub(crate) async fn register_dcr_client(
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

    pub(crate) async fn create_static_oauth_client(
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

    pub(crate) async fn upsert_cimd_client(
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

    pub(crate) async fn get_oauth_client(&self, client_id: &str) -> Option<OAuthClientRecord> {
        let inner = self.oauth.read().await;
        inner.oauth_clients.get(client_id).cloned()
    }
}
