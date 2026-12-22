use crate::WorkspaceError;
use crate::worktree::managed::Checkout;
use crate::{WorkspaceRoot, validate_relative_components};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

const MAX_PROJECTS: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Collection {
    parent: String,
    members: BTreeMap<String, String>,
}

impl Collection {
    pub fn discover(path: &Path) -> Result<Self, WorkspaceError> {
        let root = WorkspaceRoot::open(path)?;
        let mut members = BTreeMap::new();
        for entry in root.read_dir(root.root())? {
            let entry = entry?;
            let Some(name) = entry.name.to_str() else {
                continue;
            };
            if name == ".worktrees" {
                return Err(WorkspaceError::Conflict(".worktrees is reserved for managed checkouts; rename it before sharing the collection".into()));
            }
            if name.starts_with('.')
                || name.contains(['\\', '\n', '\r', '\t'])
                || entry.kind != rustix::fs::FileType::Directory
            {
                continue;
            }
            if members.len() >= MAX_PROJECTS {
                return Err(WorkspaceError::InvalidInput(format!(
                    "share at most {MAX_PROJECTS} projects per collection"
                )));
            }
            let path = root.root().join(name);
            let child = WorkspaceRoot::open(&path)?;
            if child.root() != path {
                return Err(replaced(name));
            }
            members.insert(name.to_owned(), child.root_fingerprint().to_owned());
        }
        root.verify_root()?;
        Ok(Self {
            parent: root.root_fingerprint().into(),
            members,
        })
    }
    pub fn storage_key(path: &Path) -> Result<String, WorkspaceError> {
        Ok(WorkspaceRoot::open(path)?.root_fingerprint().into())
    }
    pub fn digest(&self) -> String {
        hex::encode(Sha256::digest(
            serde_json::to_vec(self).expect("string map"),
        ))
    }
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.members.keys().map(String::as_str)
    }
}

fn replaced(name: &str) -> WorkspaceError {
    WorkspaceError::Conflict(format!(
        "project '{name}' changed identity; inspect the collection on the Agent host and approve it again"
    ))
}

pub struct WorkspaceHandle {
    pub root: WorkspaceRoot,
    pub prefix: String,
    pub checkout: Option<Checkout>,
}
impl WorkspaceHandle {
    pub fn approval_root(&self) -> &WorkspaceRoot {
        self.checkout
            .as_ref()
            .map_or(&self.root, |tree| &tree.parent)
    }
    pub fn verify(&self) -> Result<(), WorkspaceError> {
        self.root.verify_root()?;
        if let Some(tree) = &self.checkout {
            tree.parent.verify_root()?;
        }
        Ok(())
    }
    pub fn display(&self, path: &Path) -> String {
        let local = self.root.display_rel(path);
        if self.prefix.is_empty() {
            local
        } else if local == "." {
            self.prefix.clone()
        } else {
            format!("{}/{local}", self.prefix)
        }
    }
}

pub struct Projects {
    fingerprint: String,
    members: Option<BTreeMap<String, String>>,
    root: WorkspaceRoot,
}
impl std::fmt::Debug for Projects {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Projects")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}
impl Projects {
    pub fn new(
        root: &WorkspaceRoot,
        collection: Option<Collection>,
    ) -> Result<Self, WorkspaceError> {
        if root.root().join(".worktrees").try_exists()?
            || root.root().join(".worktrees").is_symlink()
        {
            return Err(WorkspaceError::Conflict(
                ".worktrees is reserved; rename the existing entry before mounting".into(),
            ));
        }
        let (fingerprint, members) = if let Some(collection) = collection {
            if collection.members.len() > MAX_PROJECTS
                || collection.parent != root.root_fingerprint()
            {
                return Err(replaced("."));
            }
            for name in collection.members.keys() {
                if name.is_empty() || name.starts_with('.') || name.contains(['/', '\\']) {
                    return Err(replaced(name));
                }
            }
            let mut collection = collection;
            collection.members.retain(|name, fp| {
                let path = root.root().join(name);
                WorkspaceRoot::open(&path)
                    .is_ok_and(|child| child.root() == path && child.root_fingerprint() == fp)
            });
            (collection.digest(), Some(collection.members))
        } else {
            (root.root_fingerprint().to_owned(), None)
        };
        Ok(Self {
            fingerprint,
            members,
            root: root.clone(),
        })
    }
    pub fn mount_root(&self) -> &WorkspaceRoot {
        &self.root
    }
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
    pub fn is_collection(&self) -> bool {
        self.members.is_some()
    }
    pub fn project_names(&self) -> Option<Vec<&str>> {
        self.members
            .as_ref()
            .map(|m| m.keys().map(String::as_str).collect())
    }
    pub fn collection_root(&self, path: &str) -> Result<bool, WorkspaceError> {
        Ok(self.is_collection() && validate_relative_components(path)?.as_os_str().is_empty())
    }
    pub fn project_root(&self, key: &str) -> Result<WorkspaceRoot, WorkspaceError> {
        let Some(members) = &self.members else {
            if !key.is_empty() {
                return Err(replaced(key));
            }
            self.root.verify_root()?;
            return Ok(self.root.clone());
        };
        let expected = members.get(key).ok_or_else(|| replaced(key))?;
        let path = self.root.root().join(key);
        let opened = WorkspaceRoot::open(&path).map_err(|_| replaced(key))?;
        if opened.root() != path || opened.root_fingerprint() != expected {
            return Err(replaced(key));
        }
        Ok(opened)
    }
    pub fn route(&self, path: &str) -> Result<(String, String), WorkspaceError> {
        let clean = validate_relative_components(path)?;
        let mut parts = clean.iter();
        let first = parts.next().and_then(|s| s.to_str()).unwrap_or("");
        let (key, relative) = if first == ".worktrees" {
            let id = parts.next().and_then(|s| s.to_str()).ok_or_else(|| {
                WorkspaceError::InvalidInput("use .worktrees/<worktree_id>".into())
            })?;
            (format!(".worktrees/{id}"), parts.as_path())
        } else if let Some(members) = &self.members {
            if first.is_empty() {
                return Err(WorkspaceError::InvalidInput(
                    "select a project with path or cwd; use workspace.list for available paths"
                        .into(),
                ));
            }
            if !members.contains_key(first) {
                return Err(WorkspaceError::PermissionDenied(format!(
                    "project '{first}' is outside this collection; use workspace.list"
                )));
            }
            (first.to_owned(), parts.as_path())
        } else {
            (String::new(), clean.as_path())
        };
        let relative = if relative.as_os_str().is_empty() {
            ".".into()
        } else {
            relative.to_string_lossy().into_owned()
        };
        Ok((key, relative))
    }
}
