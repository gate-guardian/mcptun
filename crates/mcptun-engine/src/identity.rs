use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::boundary::ToolError;

/// Stable runtime and persistence identity of an opened workspace root.
#[derive(Debug)]
pub struct WorkspaceIdentity {
    canonical_root: PathBuf,
    root_fingerprint: String,
    canonical_path_hash: String,
    root_handle: File,
}

impl WorkspaceIdentity {
    pub fn open(canonical_root: PathBuf) -> Result<Self, ToolError> {
        let root_handle = File::open(&canonical_root)?;
        let meta = root_handle.metadata()?;
        if !meta.is_dir() {
            return Err(ToolError::InvalidInput(format!(
                "workspace root '{}' is not a directory",
                canonical_root.display()
            )));
        }

        let canonical_path_hash = path_hash_hex(&canonical_root);
        let root_fingerprint = compute_root_fingerprint(&canonical_root, &meta);

        Ok(Self {
            canonical_root,
            root_fingerprint,
            canonical_path_hash,
            root_handle,
        })
    }

    #[must_use]
    pub fn canonical_root(&self) -> &Path {
        &self.canonical_root
    }

    #[must_use]
    pub fn root_fingerprint(&self) -> &str {
        &self.root_fingerprint
    }

    #[must_use]
    pub fn canonical_path_hash(&self) -> &str {
        &self.canonical_path_hash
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
    pub fn verify_root(&self) -> Result<(), ToolError> {
        let current_meta = match fs::metadata(&self.canonical_root) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(ToolError::Conflict(
                    "workspace root directory no longer exists; re-register workspace".into(),
                ));
            }
            Err(e) => return Err(ToolError::Io(e)),
        };

        if !current_meta.is_dir() {
            return Err(ToolError::Conflict(
                "workspace root path is no longer a directory; re-register workspace".into(),
            ));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let orig_meta = self.root_handle.metadata()?;
            if (current_meta.dev(), current_meta.ino()) != (orig_meta.dev(), orig_meta.ino()) {
                return Err(ToolError::Conflict(
                    "workspace root directory was replaced; re-register workspace".into(),
                ));
            }
        }

        fs::read_dir(&self.canonical_root).map_err(ToolError::Io)?;
        Ok(())
    }
}

fn path_hash_hex(canonical_root: &Path) -> String {
    let digest = Sha256::digest(canonical_root.as_os_str().as_encoded_bytes());
    hex::encode(&digest[..8])
}

fn compute_root_fingerprint(canonical_root: &Path, meta: &fs::Metadata) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        compute_root_fingerprint_parts(canonical_root, meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        compute_root_fingerprint_parts(canonical_root, 0, 0)
    }
}

fn compute_root_fingerprint_parts(canonical_root: &Path, dev: u64, ino: u64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canonical_root.as_os_str().as_encoded_bytes());
    if cfg!(unix) {
        hasher.update(b"|");
        hasher.update(dev.to_le_bytes());
        hasher.update(ino.to_le_bytes());
    }
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use uuid::Uuid;

    use super::{WorkspaceIdentity, compute_root_fingerprint_parts};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-id-{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn remount_dev_change_updates_fingerprint_but_preserves_job_namespace() {
        let dir = TempDir::new("dev-change");
        let id = WorkspaceIdentity::open(dir.0.clone()).unwrap();
        let ns_before = id.job_namespace("app");

        let fp_dev1 = compute_root_fingerprint_parts(id.canonical_root(), 101, 202);
        let fp_dev2 = compute_root_fingerprint_parts(id.canonical_root(), 999, 202);
        assert_ne!(fp_dev1, fp_dev2);

        let ns_after = id.job_namespace("app");
        assert_eq!(ns_before, ns_after);
        assert!(ns_before.starts_with("app-"));
    }
}
