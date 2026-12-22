pub mod delivery;
pub mod managed;
mod snapshot;
use crate::{WorkspaceError, WorkspaceRoot};
use std::path::Path;

/// Caller-owned authorization, project lookup and private storage for one set of checkouts.
pub trait WorktreeHost: Send + Sync + 'static {
    fn store(&self) -> &managed::Store;
    fn directory(&self) -> Result<&Path, WorkspaceError>;
    fn root_path(&self) -> &Path;
    fn root_fingerprint(&self) -> &str;
    fn project_root(&self, name: &str) -> Result<WorkspaceRoot, WorkspaceError>;
    fn check_root_live(&self) -> Result<(), WorkspaceError>;
    fn access(&self) -> crate::Access;
    fn git_path(&self) -> std::ffi::OsString;
}
fn validate_rev(rev: &str) -> Result<(), WorkspaceError> {
    let safe = !rev.is_empty()
        && !rev.starts_with('-')
        && rev.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '.' | '_' | '/' | '-' | '~' | '^' | '@' | '{' | '}')
        });
    if safe {
        Ok(())
    } else {
        Err(WorkspaceError::InvalidInput(format!(
            "ref '{rev}' is not a safe revision expression"
        )))
    }
}
