//! The local side of a pairing. Credentials and mount bindings change together on Welcome.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use mcptun_engine::WorkspaceEngine;
use ring::{digest, hmac};
use serde::{Deserialize, Serialize};

use crate::{AgentConfig, LocalWorkspaceSpec, MountBuilder, build_ws_url};

#[cfg(test)]
mod tests;

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Binding {
    scope_id: String,
    signature: String,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Identity {
    version: u32,
    relay: String,
    device_id: String,
    device_token: String,
    fingerprint_key: [u8; 32],
    mounts: BTreeMap<String, Binding>,
}

pub(crate) struct Device {
    home: PathBuf,
    dir: PathBuf,
    lock: File,
    relay: String,
    key: [u8; 32],
    saved: Option<Identity>,
}

pub fn check_state_location(home: &Path, mounts: &[LocalWorkspaceSpec]) -> Result<()> {
    ensure!(home.is_absolute(), "MCPTUN_HOME must be an absolute path");
    let existing = home
        .ancestors()
        .find(|p| p.exists())
        .context("missing state directory ancestor")?;
    let resolved = existing.canonicalize()?.join(home.strip_prefix(existing)?);
    for mount in mounts {
        let root = mount.path.canonicalize()?;
        ensure!(
            !resolved.starts_with(&root) && !root.starts_with(&resolved),
            "set MCPTUN_HOME to a private directory outside mount '{}'",
            mount.id
        );
    }
    Ok(())
}

impl Device {
    pub fn open(home: &Path, config: &AgentConfig) -> Result<Self> {
        let url = build_ws_url(&config.relay_url)?;
        ensure!(
            url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "use a Relay URL without credentials, query or fragment"
        );
        let relay = url.to_string();
        let hash = digest::digest(&digest::SHA256, relay.as_bytes());
        check_state_location(home, &config.workspaces)?;
        let dir = home.join("agents").join(hex::encode(hash.as_ref()));
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        let dir = dir.canonicalize()?;
        check_state_location(&dir, &config.workspaces)?;
        let lock = File::open(&dir)?;
        lock.try_lock()
            .context("cannot lock device state; check for another join to this Relay")?;
        let path = dir.join("identity.json");
        let saved = if config.pair_token.is_some() {
            None
        } else {
            match path.symlink_metadata() {
                Ok(meta) => {
                    ensure!(
                        meta.is_file() && meta.permissions().mode() & 0o077 == 0,
                        "device identity must be a private regular file (chmod 600)"
                    );
                    let data: Identity =
                        serde_json::from_slice(&fs::read(&path)?).map_err(|_| {
                            anyhow::anyhow!(
                                "invalid device identity; supply a new --pair-token to re-pair"
                            )
                        })?;
                    ensure!(
                        data.version == 1
                            && data.relay == relay
                            && !data.device_token.is_empty()
                            && !data.device_id.is_empty(),
                        "invalid or mismatched device identity; supply a new --pair-token to re-pair"
                    );
                    Some(data)
                }
                Err(err) if err.kind() == ErrorKind::NotFound => None,
                Err(err) => return Err(err.into()),
            }
        };
        let key = saved
            .as_ref()
            .map_or_else(rand::random, |id| id.fingerprint_key);
        Ok(Self {
            home: home.to_owned(),
            dir,
            lock,
            relay,
            key,
            saved,
        })
    }

    pub fn token(&self) -> Option<String> {
        self.saved.as_ref().map(|id| id.device_token.clone())
    }

    pub fn builder(&self) -> MountBuilder {
        MountBuilder::with_key(&self.key)
    }

    fn binding(
        &self,
        device_id: &str,
        id: &str,
        scope: &str,
        engine: &WorkspaceEngine,
    ) -> Result<Binding> {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.key);
        let data = serde_json::to_vec(&(
            "mount",
            &self.relay,
            device_id,
            id,
            scope,
            engine.root_fingerprint(),
            engine.capabilities(),
            engine.extensions(),
        ))?;
        Ok(Binding {
            scope_id: scope.to_owned(),
            signature: hex::encode(hmac::sign(&key, &data).as_ref()),
        })
    }

    pub fn attach_history(&self, id: &str, engine: WorkspaceEngine) -> Result<WorkspaceEngine> {
        let mut scope = None;
        if let Some(saved) = &self.saved
            && let Some(old) = saved.mounts.get(id)
            && *old == self.binding(&saved.device_id, id, &old.scope_id, &engine)?
        {
            scope = Some(old.scope_id.as_str());
        }
        Ok(engine.with_scoped_state_dir(&self.dir, id, scope)?)
    }

    pub fn accept(
        &mut self,
        device_id: &str,
        issued: Option<&str>,
        engines: &HashMap<String, Arc<WorkspaceEngine>>,
    ) -> Result<()> {
        ensure!(
            !device_id.is_empty()
                && self
                    .saved
                    .as_ref()
                    .is_none_or(|id| id.device_id == device_id),
            "Relay returned a different device ID"
        );
        let Some(token) = issued
            .or_else(|| self.saved.as_ref().map(|id| id.device_token.as_str()))
            .filter(|value| !value.is_empty())
        else {
            bail!("missing device credential in Welcome; mint a new pair token");
        };
        let mut mounts = BTreeMap::new();
        for (id, engine) in engines {
            let binding = self.binding(device_id, id, engine.scope_id(), engine)?;
            engine.bind_worktree_owner_at(&self.home, &binding.signature)?;
            mounts.insert(id.clone(), binding);
        }
        let identity = Identity {
            version: 1,
            relay: self.relay.clone(),
            device_id: device_id.to_owned(),
            device_token: token.to_owned(),
            fingerprint_key: self.key,
            mounts,
        };
        if self.saved.as_ref() != Some(&identity) {
            let mut file = tempfile::NamedTempFile::new_in(&self.dir)?;
            file.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
            serde_json::to_writer(&mut file, &identity)?;
            file.flush()?;
            file.as_file().sync_all()?;
            file.persist(self.dir.join("identity.json"))?;
            self.lock.sync_all()?;
            self.saved = Some(identity);
            if let Err(err) = WorkspaceEngine::reclaim_inactive_histories(&self.dir) {
                tracing::warn!(%err, "could not reclaim inactive job histories");
            }
        }
        Ok(())
    }

    pub fn forget_revoked(&self) -> Result<()> {
        if self.saved.is_some() {
            fs::remove_file(self.dir.join("identity.json"))?;
            self.lock.sync_all()?;
        }
        Ok(())
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = self.lock.unlock();
    }
}
