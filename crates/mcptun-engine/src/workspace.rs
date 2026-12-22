use std::path::PathBuf;
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StatePaths {
    pub state: PathBuf,
    pub worktrees: PathBuf,
}

#[derive(Debug)]
pub(crate) struct WorkspaceStore {
    pub(crate) projects: mcptun_workspace::Projects,
    pub(crate) worktrees: mcptun_workspace::worktree::managed::Store,
    pub(crate) state_paths: std::sync::OnceLock<StatePaths>,
}

use crate::ToolError;
use mcptun_workspace::WorkspaceError;

pub(crate) fn tool_error(error: WorkspaceError) -> ToolError {
    match error {
        WorkspaceError::PermissionDenied(e) => ToolError::PermissionDenied(e),
        WorkspaceError::Conflict(e) => ToolError::Conflict(e),
        WorkspaceError::InvalidInput(e) => ToolError::InvalidInput(e),
        WorkspaceError::Busy(e) => ToolError::Busy(e),
        WorkspaceError::Internal(e) => ToolError::Internal(e),
        WorkspaceError::Io(e) => ToolError::Io(e),
    }
}
pub(crate) fn workspace_error(error: ToolError) -> WorkspaceError {
    match error {
        ToolError::PermissionDenied(e) => WorkspaceError::PermissionDenied(e),
        ToolError::Conflict(e) => WorkspaceError::Conflict(e),
        ToolError::InvalidInput(e) => WorkspaceError::InvalidInput(e),
        ToolError::Busy(e) => WorkspaceError::Busy(e),
        ToolError::Internal(e) => WorkspaceError::Internal(e),
        ToolError::Io(e) => WorkspaceError::Io(e),
    }
}

use mcptun_workspace::{
    Access, WorkspaceRoot,
    worktree::{WorktreeHost, managed::Store},
};
use std::path::Path;

impl WorktreeHost for crate::Mount {
    fn store(&self) -> &Store {
        &self.workspaces.worktrees
    }
    fn directory(&self) -> Result<&Path, WorkspaceError> {
        if self.workspaces.state_paths.get().is_none() {
            self.bind_state_owner(self.scope_id())
                .map_err(workspace_error)?;
        }
        Ok(&self.workspaces.state_paths.get().unwrap().worktrees)
    }
    fn root_path(&self) -> &Path {
        self.root_path()
    }
    fn root_fingerprint(&self) -> &str {
        self.root_fingerprint()
    }
    fn project_root(&self, name: &str) -> Result<WorkspaceRoot, WorkspaceError> {
        self.workspaces.projects.project_root(name)
    }
    fn check_root_live(&self) -> Result<(), WorkspaceError> {
        self.check_root_live().map_err(workspace_error)
    }
    fn access(&self) -> Access {
        let caps = self.capabilities();
        Access {
            read: caps.read,
            edit: caps.edit,
            delete: caps.delete,
        }
    }
    fn git_path(&self) -> std::ffi::OsString {
        mcptun_runtime::process::build_sanitized_path()
    }
}
