use mcptun_protocol::{ToolErrorCode, ToolOutcome};
use thiserror::Error;

/// Errors raised by tool execution inside the workspace engine.
#[derive(Debug, Error)]
pub enum ToolError {
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("version conflict: {0}")]
    Conflict(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("internal error: {0}")]
    Internal(String),
}

impl ToolError {
    #[must_use]
    pub fn error_code(&self) -> ToolErrorCode {
        match self {
            Self::PermissionDenied(_) => ToolErrorCode::PermissionDenied,
            Self::Conflict(_) => ToolErrorCode::Conflict,
            Self::InvalidInput(_) => ToolErrorCode::InvalidInput,
            Self::Io(_) => ToolErrorCode::IoError,
            Self::Internal(_) => ToolErrorCode::InternalError,
        }
    }

    #[must_use]
    pub fn into_outcome(self) -> ToolOutcome {
        ToolOutcome::Err {
            status: self.error_code(),
            message: self.to_string(),
        }
    }
}
