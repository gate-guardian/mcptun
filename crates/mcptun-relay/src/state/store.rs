//! Durable authorization records. A single Relay owns the database and publishes
//! each change to its in-memory indexes only after the SQLite commit succeeds.

use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, params};
use serde::Serialize;
use tokio::runtime::{Handle, RuntimeFlavor};

use super::{OauthInner, RegistryInner, sha256_hex};

#[cfg(test)]
mod tests;

const DATABASE_BYTES: i64 = 256 * 1024 * 1024;

#[derive(Default)]
pub(super) struct Store(Option<Mutex<Connection>>);

#[derive(Debug)]
pub struct StorageError;

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("relay state commit failed; check Relay storage and retry")
    }
}

impl std::error::Error for StorageError {}

pub(super) struct Rows<'a>(&'a Connection);

impl Rows<'_> {
    pub fn put(&self, kind: &str, id: &str, record: &impl Serialize) -> Result<()> {
        let data = serde_json::to_string(record)?;
        self.0.execute(
            "INSERT OR REPLACE INTO records(kind,id,data,checksum) VALUES(?,?,?,?)",
            params![kind, id, data, checksum(kind, id, &data)],
        )?;
        Ok(())
    }

    pub fn delete(&self, kind: &str, id: &str) -> Result<()> {
        self.0
            .execute("DELETE FROM records WHERE kind=? AND id=?", [kind, id])?;
        Ok(())
    }
}

fn checksum(kind: &str, id: &str, data: &str) -> String {
    sha256_hex(&format!("{kind}\0{id}\0{data}"))
}

impl Store {
    pub fn open(
        path: &Path,
        require_auth: bool,
        registry: &mut RegistryInner,
        oauth: &mut OauthInner,
    ) -> Result<Self> {
        let parent = path.parent().context("missing Relay state directory")?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        let fresh = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => true,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                let meta = path.symlink_metadata()?;
                ensure!(
                    meta.is_file() && meta.len() > 0,
                    "invalid or empty Relay database"
                );
                ensure!(
                    meta.permissions().mode() & 0o077 == 0,
                    "Relay database must be private (chmod 600)"
                );
                false
            }
            Err(e) => return Err(e.into()),
        };
        let mut db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(Duration::ZERO)?;
        db.execute_batch("PRAGMA locking_mode=EXCLUSIVE; PRAGMA synchronous=FULL;")?;
        let page_size: i64 = db.query_row("PRAGMA page_size", [], |row| row.get(0))?;
        let pages = DATABASE_BYTES / page_size;
        let limit: i64 = db.query_row(&format!("PRAGMA max_page_count={pages}"), [], |row| {
            row.get(0)
        })?;
        ensure!(limit <= pages, "Relay database exceeds 256 MiB");
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Exclusive)
            .context("cannot lock Relay database; check for another running Relay")?;
        if fresh {
            tx.execute_batch(
                "CREATE TABLE records (
                    kind TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL, checksum TEXT NOT NULL,
                    PRIMARY KEY(kind,id)
                ) WITHOUT ROWID;
                PRAGMA user_version=1;",
            )?;
            Rows(&tx).put("config", "require_mcp_auth", &require_auth)?;
        }
        let version: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        ensure!(version == 1, "unsupported Relay database version {version}");
        let check: String = tx.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        ensure!(check == "ok", "corrupt Relay database: {check}");
        Self::load(&tx, require_auth, registry, oauth)?;
        tx.commit()?;
        Ok(Self(Some(Mutex::new(db))))
    }

    fn load(
        db: &Connection,
        require_auth: bool,
        registry: &mut RegistryInner,
        oauth: &mut OauthInner,
    ) -> Result<()> {
        let mut configured = false;
        let mut stmt = db.prepare("SELECT kind,id,data,checksum FROM records")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let kind: String = row.get(0)?;
            let id: String = row.get(1)?;
            let data: String = row.get(2)?;
            let hash: String = row.get(3)?;
            ensure!(
                hash == checksum(&kind, &id, &data),
                "corrupt Relay {kind} record"
            );
            match kind.as_str() {
                "config" if id == "require_mcp_auth" => {
                    ensure!(
                        serde_json::from_str::<bool>(&data)? == require_auth,
                        "Relay authentication mode changed; use the original mode or a separate MCPTUN_HOME"
                    );
                    configured = true;
                }
                "pair" => {
                    registry
                        .pair_tokens
                        .insert(id, serde_json::from_str(&data)?);
                }
                "device" => {
                    registry.devices.insert(id, serde_json::from_str(&data)?);
                }
                "mount" => {
                    registry.workspaces.insert(id, serde_json::from_str(&data)?);
                }
                "revoked" => {
                    registry.revoked_mount_ids.insert(id);
                }
                "client" => {
                    oauth.oauth_clients.insert(id, serde_json::from_str(&data)?);
                }
                "grant" => {
                    oauth.oauth_grants.insert(id, serde_json::from_str(&data)?);
                }
                _ => anyhow::bail!("unknown Relay database record"),
            }
        }
        ensure!(configured, "missing Relay database configuration");
        for (id, dev) in &registry.devices {
            ensure!(
                id == &dev.id
                    && dev.mount_ids.iter().all(|m| {
                        registry
                            .workspaces
                            .get(m)
                            .is_some_and(|ws| &ws.device_id == id)
                    }),
                "inconsistent device registration"
            );
        }
        for (id, ws) in &registry.workspaces {
            ensure!(
                id == &ws.mount_id
                    && (!require_auth || ws.mcp_token_hash.is_some())
                    && !registry.revoked_mount_ids.contains(id)
                    && registry
                        .devices
                        .get(&ws.device_id)
                        .is_some_and(|d| !d.revoked && d.mount_ids.contains(id)),
                "inconsistent workspace registration"
            );
        }
        for grant in oauth
            .oauth_grants
            .values()
            .filter(|g| !g.revoked && g.refresh_expires_at > chrono::Utc::now())
        {
            ensure!(
                oauth.oauth_clients.contains_key(&grant.client_id)
                    && !grant.workspace_ids.is_empty()
                    && grant
                        .workspace_ids
                        .iter()
                        .all(|id| registry.workspaces.contains_key(id)),
                "orphaned OAuth grant"
            );
        }
        Ok(())
    }

    /// Keep the disk commit and the caller's publication in one non-yielding
    /// critical section, even if the HTTP request or WS handshake is cancelled.
    pub fn commit(&self, write: impl FnOnce(Rows<'_>) -> Result<()>) -> Result<(), StorageError> {
        let Some(db) = &self.0 else { return Ok(()) };
        let commit = || -> Result<()> {
            let mut conn = db
                .lock()
                .map_err(|_| anyhow::anyhow!("Relay database lock poisoned"))?;
            let tx = conn.transaction()?;
            write(Rows(&tx))?;
            tx.commit()?;
            Ok(())
        };
        let result = match Handle::current().runtime_flavor() {
            RuntimeFlavor::MultiThread => tokio::task::block_in_place(commit),
            _ => commit(),
        };
        result.map_err(|err| {
            tracing::error!(%err, "cannot commit Relay authorization changes");
            StorageError
        })
    }
}
