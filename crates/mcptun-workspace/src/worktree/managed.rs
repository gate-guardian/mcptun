//! The state directory is never an addressable workspace. IDs select a single verified checkout.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Mutex;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::delivery::Review;
use super::snapshot::{self, Files, Version, blocking, digest};
use super::{WorkspaceError, WorkspaceRoot, WorktreeHost, validate_rev};
use crate::FileLease;
use crate::repository::{git, git_cmd, records, require_repo};

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Base {
    #[default]
    Head,
    Current,
}

#[derive(Serialize)]
pub struct Start {
    pub base: Base,
    pub rev: String,
    pub include_untracked: BTreeSet<String>,
}

impl Start {
    pub fn new(
        base: Option<Base>,
        rev: Option<String>,
        include: Option<Vec<String>>,
    ) -> Result<Self, WorkspaceError> {
        let base = base.unwrap_or_default();
        let rev = rev.unwrap_or_else(|| "HEAD".into());
        validate_rev(&rev)?;
        let include = include.unwrap_or_default();
        if include.len() > 256 || (base != Base::Current && !include.is_empty()) {
            return Err(WorkspaceError::InvalidInput(
                "include_untracked accepts up to 256 literal paths with base=current".into(),
            ));
        }
        for path in &include {
            snapshot::validate_path(path)?;
        }
        Ok(Self {
            base,
            rev,
            include_untracked: include.into_iter().collect(),
        })
    }
}

#[derive(Default, Debug)]
pub struct Store {
    pub(super) reviews: Mutex<VecDeque<Review>>,
    pub(super) operation: tokio::sync::Mutex<()>,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    owner: String,
    parent: String,
    project: Option<String>,
    root: String,
    git_link: String,
    id: String,
    commit: String,
    base: Base,
    overlay: BTreeMap<String, Option<Version>>,
    baseline: String,
}

pub struct Checkout {
    pub parent: WorkspaceRoot,
    pub root: WorkspaceRoot,
    state: WorkspaceRoot,
    manifest: Manifest,
    // Readers, including the entire ACP conversation, exclude removal across processes.
    _lease: FileLease,
}

fn invalid() -> WorkspaceError {
    WorkspaceError::Conflict("unknown worktree or unverifiable checkout identity/baseline on this mount; inspect local state".into())
}

fn valid_id(id: &str) -> bool {
    id.strip_prefix("wt_")
        .is_some_and(|s| s.len() == 32 && s.bytes().all(|c| c.is_ascii_hexdigit()))
}

fn fingerprint(files: &Files) -> String {
    let versions: BTreeMap<_, _> = files
        .iter()
        .map(|(path, blob)| (path, &blob.version))
        .collect();
    digest(&serde_json::to_vec(&versions).expect("serializable versions"))
}

fn git_link(root: &WorkspaceRoot) -> Result<String, WorkspaceError> {
    root.read_text(&root.root().join(".git"), 8192)
        .filter(|s| s.starts_with("gitdir: "))
        .ok_or_else(invalid)
}

impl Store {
    fn directory(host: &impl WorktreeHost) -> Result<&Path, WorkspaceError> {
        let dir = host.directory()?;
        let ancestor = dir.ancestors().find(|p| p.exists()).ok_or_else(invalid)?;
        if dir.starts_with(host.root_path())
            || ancestor.canonicalize()?.starts_with(host.root_path())
        {
            return Err(WorkspaceError::PermissionDenied(
                "set MCPTUN_HOME outside the workspace".into(),
            ));
        }
        Ok(dir)
    }

    pub fn ids(&self, host: &impl WorktreeHost) -> Result<Vec<String>, WorkspaceError> {
        if !host.directory()?.exists() {
            return Ok(Vec::new());
        }
        let mut ids = Vec::new();
        for entry in fs::read_dir(Self::directory(host)?)? {
            let name = entry?.file_name();
            if let Some(id) = name.to_str().filter(|s| valid_id(s)) {
                ids.push(id.to_owned());
            }
        }
        ids.sort();
        Ok(ids)
    }

    pub fn open(
        &self,
        host: &impl WorktreeHost,
        id: &str,
        exclusive: bool,
    ) -> Result<Checkout, WorkspaceError> {
        host.check_root_live()?;
        if !valid_id(id) {
            return Err(invalid());
        }
        let dir = Self::directory(host)?;
        let path = dir.join(id);
        let state = WorkspaceRoot::open(&path).map_err(|_| invalid())?;
        if state.root() != path {
            return Err(invalid());
        }
        let lease = state
            .open_file(&path.join("manifest"))
            .map_err(|_| invalid())?;
        if exclusive {
            lease.try_lock()
        } else {
            lease.try_lock_shared()
        }
        .map_err(|_| {
            WorkspaceError::Busy(
                "worktree in use; close the agent and finish active operations first".into(),
            )
        })?;
        let mut lease = FileLease(lease);
        let mut bytes = Vec::new();
        (&mut lease.0)
            .take(8 * 1024 * 1024)
            .read_to_end(&mut bytes)?;
        let (checksum, data) = bytes.split_at_checked(64).ok_or_else(invalid)?;
        if digest(data).as_bytes() != checksum {
            return Err(invalid());
        }
        let manifest: Manifest = serde_json::from_slice(data).map_err(|_| invalid())?;
        let root = WorkspaceRoot::open(path.join("tree")).map_err(|_| invalid())?;
        if manifest.id != id
            || manifest.parent != host.root_fingerprint()
            || Some(manifest.owner.as_str()) != dir.file_name().and_then(|s| s.to_str())
            || root.root() != path.join("tree")
            || root.root_fingerprint() != manifest.root
            || git_link(&root)? != manifest.git_link
        {
            return Err(invalid());
        }
        Ok(Checkout {
            parent: host.project_root(manifest.project.as_deref().unwrap_or(""))?,
            root,
            state,
            manifest,
            _lease: lease,
        })
    }

    pub async fn create(
        &self,
        host: &impl WorktreeHost,
        id: &str,
        start: &Start,
        project: &str,
    ) -> Result<Checkout, WorkspaceError> {
        let _creating = self.operation.lock().await;
        host.check_root_live()?;
        let parent = &host.project_root(project)?;
        require_repo(parent)?;
        if !host.access().edit || !valid_id(id) {
            return Err(WorkspaceError::PermissionDenied(
                "managed worktrees require edit".into(),
            ));
        }
        if self.ids(host)?.len() >= 16 {
            return Err(WorkspaceError::Busy(
                "16 retained worktrees; deliver and remove unused copies first".into(),
            ));
        }

        let path = &host.git_path();
        let commit = snapshot::resolve(path, parent, &start.rev).await?;
        let head = if start.base == Base::Current {
            Some(snapshot::resolve(path, parent, "HEAD").await?)
        } else {
            None
        };
        let mut files = snapshot::committed(path, parent, &commit).await?;
        let changes = snapshot::overlay(path, parent, start).await?;
        let dir = Self::directory(host)?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        if dir.canonicalize()? != dir {
            return Err(invalid());
        }
        let state = dir.join(id);
        fs::DirBuilder::new().mode(0o700).create(&state)?;
        let tree = state.join("tree");
        let result = async {
            host.check_root_live()?;
            let mut cmd = git_cmd(path, parent)?;
            cmd.args(["worktree", "add", "--detach", "--no-checkout", "--"])
                .arg(&tree)
                .arg(&commit);
            records(&mut cmd, "worktree add").await.map_err(|_| {
                WorkspaceError::Conflict(
                    "could not register a detached worktree; check repository state".into(),
                )
            })?;
            let root = WorkspaceRoot::open(&tree)?;
            git(path, &root, &["read-tree", &commit]).await?;
            let metadata = state.clone();
            let (baseline, root, overlay) = blocking(move || {
                let mut overlay = BTreeMap::new();
                for (path, blob) in &changes {
                    if let Some(file) = blob {
                        fs::write(metadata.join(&file.version.sha256), &file.bytes)?;
                    }
                    overlay.insert(path.clone(), blob.as_ref().map(|f| f.version.clone()));
                }
                snapshot::merge(&mut files, changes)?;
                for (path, blob) in &files {
                    let target = root.resolve_for_write(path)?;
                    fs::create_dir_all(target.target_path.parent().unwrap())?;
                    File::options()
                        .create_new(true)
                        .write(true)
                        .mode(if blob.version.executable {
                            0o755
                        } else {
                            0o644
                        })
                        .open(target.target_path)?
                        .write_all(&blob.bytes)?;
                }
                Ok((fingerprint(&files), root, overlay))
            })
            .await?;
            let current = snapshot::overlay(path, parent, start).await?;
            let moved = if let Some(head) = head {
                snapshot::resolve(path, parent, "HEAD").await? != head
            } else {
                false
            };
            if moved
                || current.len() != overlay.len()
                || current.iter().any(|(path, b)| {
                    overlay.get(path).map(|v| v.as_ref()) != Some(b.as_ref().map(|f| &f.version))
                })
            {
                return Err(WorkspaceError::Conflict(
                    "workspace changed during checkout; retry with a new request_key".into(),
                ));
            }
            host.check_root_live()?;
            root.verify_root()?;
            let manifest = Manifest {
                owner: dir.file_name().unwrap().to_str().unwrap().into(),
                parent: host.root_fingerprint().into(),
                project: (!project.is_empty()).then(|| project.to_owned()),
                root: root.root_fingerprint().into(),
                git_link: git_link(&root)?,
                id: id.into(),
                commit,
                base: start.base,
                overlay,
                baseline,
            };
            let data = serde_json::to_vec(&manifest).map_err(|_| invalid())?;
            let mut file = tempfile::NamedTempFile::new_in(&state)?;
            file.write_all(digest(&data).as_bytes())?;
            file.write_all(&data)?;
            file.as_file().sync_all()?;
            file.persist_noclobber(state.join("manifest"))
                .map_err(|e| e.error)?;
            Ok(())
        }
        .await;
        if let Err(error) = result {
            // No harness has seen this fresh directory. Never clean up published checkouts here.
            if !tree.exists() || unregister(path, parent, &tree).await.is_ok() {
                let _ = fs::remove_dir_all(&state);
            }
            return Err(error);
        }
        self.open(host, id, false)
    }
}

pub(super) async fn unregister(
    path: &std::ffi::OsStr,
    parent: &WorkspaceRoot,
    tree: &Path,
) -> Result<(), WorkspaceError> {
    let mut cmd = git_cmd(path, parent)?;
    cmd.args(["worktree", "remove", "--force", "--"]).arg(tree);
    records(&mut cmd, "worktree remove").await.map_err(|_| {
        WorkspaceError::Conflict(
            "could not remove registered checkout; inspect local Git state".into(),
        )
    })?;
    Ok(())
}

impl Checkout {
    pub fn project(&self) -> &str {
        self.manifest.project.as_deref().unwrap_or(".")
    }
    pub fn commit(&self) -> &str {
        &self.manifest.commit
    }
    pub fn base(&self) -> Base {
        self.manifest.base
    }
    pub fn state(&self) -> &WorkspaceRoot {
        &self.state
    }

    pub(super) fn clear_metadata(&self) -> Result<(), WorkspaceError> {
        use rustix::fs::{AtFlags, unlinkat};
        self.state.verify_root()?;
        let names: BTreeSet<_> = self
            .manifest
            .overlay
            .values()
            .flatten()
            .map(|v| v.sha256.as_str())
            .collect();
        for name in names {
            unlinkat(&self.state, name, AtFlags::empty())?;
        }
        match fs::remove_dir_all(self.state.root().join("home")) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            result => result?,
        }
        unlinkat(&self.state, "manifest", AtFlags::empty())?;
        match fs::remove_dir(self.state.root()) {
            Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => Ok(()),
            result => Ok(result?),
        }
    }

    pub(super) async fn baseline(
        &self,
        path: &std::ffi::OsStr,
        parent: &WorkspaceRoot,
    ) -> Result<Files, WorkspaceError> {
        self.state.verify_root()?;
        self.root.verify_root()?;
        let mut files = snapshot::committed(path, parent, &self.manifest.commit).await?;
        let state = self.state.clone();
        let versions = self.manifest.overlay.clone();
        let expected = self.manifest.baseline.clone();
        blocking(move || {
            let mut overlay = snapshot::Overlay::new();
            for (path, version) in &versions {
                snapshot::validate_path(path)?;
                let file = if let Some(version) = version {
                    if version.sha256.len() != 64
                        || !version.sha256.bytes().all(|c| c.is_ascii_hexdigit())
                    {
                        return Err(invalid());
                    }
                    let mut blob = snapshot::read(&state, &version.sha256)?.ok_or_else(invalid)?;
                    if blob.version.sha256 != version.sha256 {
                        return Err(invalid());
                    }
                    blob.version.executable = version.executable;
                    Some(blob)
                } else {
                    None
                };
                overlay.insert(path.clone(), file);
            }
            snapshot::merge(&mut files, overlay)?;
            if fingerprint(&files) != expected {
                return Err(invalid());
            }
            Ok(files)
        })
        .await
    }
}
