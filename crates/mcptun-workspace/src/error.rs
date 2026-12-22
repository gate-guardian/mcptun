use thiserror::Error;

/// Filesystem and worktree failures.
#[derive(Debug, Error)]
pub enum WorkspaceError {
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("version conflict: {0}")]
    Conflict(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("busy: {0}")]
    Busy(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("internal error: {0}")]
    Internal(String),
}

impl From<rustix::io::Errno> for WorkspaceError {
    fn from(err: rustix::io::Errno) -> Self {
        Self::Io(err.into())
    }
}

impl WorkspaceError {
    pub(crate) fn message_len(&self) -> usize {
        match self {
            Self::PermissionDenied(s)
            | Self::Conflict(s)
            | Self::InvalidInput(s)
            | Self::Busy(s)
            | Self::Internal(s) => s.len(),
            Self::Io(e) => e.to_string().len(),
        }
    }

    pub(crate) fn with_message(self, message: String) -> Self {
        match self {
            Self::PermissionDenied(_) => Self::PermissionDenied(message),
            Self::Conflict(_) => Self::Conflict(message),
            Self::InvalidInput(_) => Self::InvalidInput(message),
            Self::Busy(_) => Self::Busy(message),
            Self::Internal(_) => Self::Internal(message),
            Self::Io(e) => Self::Io(std::io::Error::new(e.kind(), message)),
        }
    }
}
