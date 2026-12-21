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
    #[error("busy: {0}")]
    Busy(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("internal error: {0}")]
    Internal(String),
}

impl From<rustix::io::Errno> for ToolError {
    fn from(err: rustix::io::Errno) -> Self {
        Self::Io(err.into())
    }
}

impl ToolError {
    #[must_use]
    pub fn error_code(&self) -> ToolErrorCode {
        match self {
            Self::PermissionDenied(_) => ToolErrorCode::PermissionDenied,
            Self::Conflict(_) => ToolErrorCode::Conflict,
            Self::InvalidInput(_) => ToolErrorCode::InvalidInput,
            Self::Busy(_) => ToolErrorCode::Busy,
            Self::Io(_) => ToolErrorCode::IoError,
            Self::Internal(_) => ToolErrorCode::InternalError,
        }
    }

    pub fn from_error_ref(err: &Self) -> Self {
        match err {
            Self::PermissionDenied(m) => Self::PermissionDenied(m.clone()),
            Self::Conflict(m) => Self::Conflict(m.clone()),
            Self::InvalidInput(m) => Self::InvalidInput(m.clone()),
            Self::Busy(m) => Self::Busy(m.clone()),
            Self::Io(e) => Self::Io(std::io::Error::new(e.kind(), e.to_string())),
            Self::Internal(m) => Self::Internal(m.clone()),
        }
    }

    pub fn raw_message(&self) -> String {
        match self {
            Self::PermissionDenied(m)
            | Self::Conflict(m)
            | Self::InvalidInput(m)
            | Self::Busy(m)
            | Self::Internal(m) => m.clone(),
            Self::Io(e) => e.to_string(),
        }
    }

    pub fn from_code_and_message(code: ToolErrorCode, raw_message: String) -> Self {
        match code {
            ToolErrorCode::PermissionDenied => Self::PermissionDenied(raw_message),
            ToolErrorCode::Conflict => Self::Conflict(raw_message),
            ToolErrorCode::InvalidInput => Self::InvalidInput(raw_message),
            ToolErrorCode::Busy => Self::Busy(raw_message),
            ToolErrorCode::IoError => Self::Io(std::io::Error::other(raw_message)),
            ToolErrorCode::OutputTooLarge
            | ToolErrorCode::InternalError
            | ToolErrorCode::Unknown => Self::Internal(raw_message),
        }
    }

    pub fn with_job_id(self, job_id: &str) -> Self {
        let suffix = format!(" [job={job_id}]");
        match self {
            Self::PermissionDenied(mut m) => {
                m.push_str(&suffix);
                Self::PermissionDenied(m)
            }
            Self::Conflict(mut m) => {
                m.push_str(&suffix);
                Self::Conflict(m)
            }
            Self::InvalidInput(mut m) => {
                m.push_str(&suffix);
                Self::InvalidInput(m)
            }
            Self::Busy(mut m) => {
                m.push_str(&suffix);
                Self::Busy(m)
            }
            Self::Io(e) => Self::Io(std::io::Error::new(e.kind(), format!("{e}{suffix}"))),
            Self::Internal(mut m) => {
                m.push_str(&suffix);
                Self::Internal(m)
            }
        }
    }

    #[must_use]
    pub fn into_outcome(self) -> ToolOutcome {
        ToolOutcome::Rejected {
            status: self.error_code(),
            message: self.to_string(),
        }
    }
}
