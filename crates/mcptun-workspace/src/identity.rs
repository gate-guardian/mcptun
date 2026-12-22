use std::fs::{self, File};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
use rustix::io::Errno;
use sha2::{Digest, Sha256};

use crate::WorkspaceError;

/// Stable runtime and persistence identity of an opened workspace root.
#[derive(Debug, Clone)]
pub struct WorkspaceRoot {
    canonical_root: PathBuf,
    root_fingerprint: String,
    canonical_path_hash: String,
    root_handle: Arc<File>,
}

impl AsFd for WorkspaceRoot {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.root_handle.as_fd()
    }
}

fn open_root(path: &Path) -> rustix::io::Result<File> {
    openat2(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
    .map(File::from)
}

impl WorkspaceRoot {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, WorkspaceError> {
        let canonical_root = fs::canonicalize(&path).map_err(|e| {
            WorkspaceError::InvalidInput(format!(
                "cannot open workspace root '{}': {e}",
                path.as_ref().display()
            ))
        })?;
        let root_handle = open_root(&canonical_root).map_err(|err| match err {
            Errno::NOSYS => WorkspaceError::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "workspace access requires Linux openat2 support",
            )),
            _ => err.into(),
        })?;
        let meta = root_handle.metadata()?;

        let canonical_path_hash = path_hash_hex(&canonical_root);
        let root_fingerprint =
            compute_root_fingerprint_parts(&canonical_root, meta.dev(), meta.ino());

        Ok(Self {
            canonical_root,
            root_fingerprint,
            canonical_path_hash,
            root_handle: Arc::new(root_handle),
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.canonical_root
    }

    #[must_use]
    pub fn root_fingerprint(&self) -> &str {
        &self.root_fingerprint
    }

    /// Different mounts can publish to the same inode. Only active publishers
    /// keep a coordinator alive, and no authorization data enters this map.
    pub fn publication_lock(&self) -> Result<Arc<std::sync::Mutex<()>>, WorkspaceError> {
        use std::collections::HashMap;
        use std::sync::{LazyLock, Mutex, Weak};
        type Locks = HashMap<(u64, u64), Weak<Mutex<()>>>;
        static LOCKS: LazyLock<Mutex<Locks>> = LazyLock::new(Default::default);
        let meta = self.root_handle.metadata()?;
        let mut locks = LOCKS.lock().unwrap();
        locks.retain(|_, lock| lock.strong_count() > 0);
        let key = (meta.dev(), meta.ino());
        if let Some(lock) = locks.get(&key).and_then(Weak::upgrade) {
            return Ok(lock);
        }
        let lock = Arc::new(Mutex::new(()));
        locks.insert(key, Arc::downgrade(&lock));
        Ok(lock)
    }

    /// Computes the isolated `$MCPTUN_HOME/jobs/<namespace>` directory name from
    /// the local workspace ID and canonical path hash (never device/inode or Relay suffix).
    #[must_use]
    pub fn job_namespace(&self, agent_workspace_id: &str) -> String {
        let sanitized: String = agent_workspace_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let prefix = if sanitized.is_empty() {
            "ws"
        } else {
            sanitized.as_str()
        };
        format!("{prefix}-{}", self.canonical_path_hash)
    }

    /// Verifies that the workspace path still exists, is readable, and resolves
    /// to the exact same directory inode opened at engine startup.
    pub fn verify_root(&self) -> Result<(), WorkspaceError> {
        let current_meta = match open_root(&self.canonical_root) {
            Ok(handle) => handle.metadata()?,
            Err(Errno::NOENT) => {
                return Err(WorkspaceError::Conflict(
                    "workspace root directory no longer exists; re-register workspace".into(),
                ));
            }
            Err(Errno::NOTDIR | Errno::LOOP) => {
                return Err(WorkspaceError::Conflict(
                    "workspace root path changed; re-register workspace".into(),
                ));
            }
            Err(err) => return Err(err.into()),
        };

        let orig_meta = self.root_handle.metadata()?;
        if (current_meta.dev(), current_meta.ino()) != (orig_meta.dev(), orig_meta.ino()) {
            return Err(WorkspaceError::Conflict(
                "workspace root directory was replaced; re-register workspace".into(),
            ));
        }
        Ok(())
    }
}

fn path_hash_hex(canonical_root: &Path) -> String {
    let digest = Sha256::digest(canonical_root.as_os_str().as_encoded_bytes());
    hex::encode(&digest[..8])
}

fn compute_root_fingerprint_parts(canonical_root: &Path, dev: u64, ino: u64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canonical_root.as_os_str().as_encoded_bytes());
    hasher.update(b"|");
    hasher.update(dev.to_le_bytes());
    hasher.update(ino.to_le_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {

    use super::{WorkspaceRoot, compute_root_fingerprint_parts};

    #[cfg(unix)]
    #[test]
    fn remount_dev_change_updates_fingerprint_but_preserves_job_namespace() {
        let dir = tempfile::tempdir().unwrap();
        let id = WorkspaceRoot::open(dir.path()).unwrap();
        let ns_before = id.job_namespace("app");

        let fp_dev1 = compute_root_fingerprint_parts(id.root(), 101, 202);
        let fp_dev2 = compute_root_fingerprint_parts(id.root(), 999, 202);
        assert_ne!(fp_dev1, fp_dev2);

        let ns_after = id.job_namespace("app");
        assert_eq!(ns_before, ns_after);
        assert!(ns_before.starts_with("app-"));
    }
}
