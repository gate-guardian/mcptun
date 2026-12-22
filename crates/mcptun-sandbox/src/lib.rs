//! Bubblewrap isolation and workspace verification.
mod linux;
pub mod network;

use linux::bwrap::check_git_lockable;
pub use linux::bwrap::{LaunchEnvironment, LaunchResources, PreparedCommand};
pub use linux::{HostKernelProbe, probe_host_kernel};
use serde::Serialize;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("{0}")]
    Denied(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[derive(Clone, Copy, Debug, Default)]
pub struct FilesystemPolicy {
    pub writable: bool,
}

#[derive(Debug, Clone, Default)]
pub enum NetworkPolicy {
    #[default]
    Deny,
    RegistryProxy(network::RegistryPolicy),
}

pub use linux::home::{Directory, HomeGrants, HomeView, review_path};

/// Only a freshly verified workspace can be turned into a launch.
pub struct SandboxPlan {
    pub filesystem: VerifiedWorkspace,
    pub network: NetworkPolicy,
    pub environment: LaunchEnvironment,
}

/// A single-use verification bound to the workspace root and policy.
#[derive(Debug)]
pub struct VerifiedWorkspace {
    root: PathBuf,
    bwrap_bin: PathBuf,
    policy: FilesystemPolicy,
    git: Option<(u64, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxBackend {
    Bubblewrap { bwrap_bin: PathBuf },
    Unavailable { reason: String },
}

impl SandboxBackend {
    /// Detects and caches Bubblewrap availability and network isolation on this host.
    #[must_use]
    pub fn detect() -> Self {
        static DETECTED: OnceLock<SandboxBackend> = OnceLock::new();
        DETECTED.get_or_init(linux::detect_sandbox_uncached).clone()
    }

    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::Bubblewrap { bwrap_bin } => {
                format!("Bubblewrap ({}, network isolated)", bwrap_bin.display())
            }
            Self::Unavailable { reason } => format!("Unavailable ({reason})"),
        }
    }

    pub fn short_name(&self) -> &'static str {
        match self {
            Self::Bubblewrap { .. } => "bwrap",
            Self::Unavailable { .. } => "unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Restriction {
    SandboxUnavailable { reason: String },
    WritableExecUnsupported { reason: String },
}

impl Restriction {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::SandboxUnavailable { .. } => "SandboxUnavailable",
            Self::WritableExecUnsupported { .. } => "WritableExecUnsupported",
        }
    }

    #[must_use]
    pub fn reason(&self) -> &str {
        match self {
            Self::SandboxUnavailable { reason } | Self::WritableExecUnsupported { reason } => {
                reason
            }
        }
    }
}

impl fmt::Display for Restriction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code(), self.reason())
    }
}

#[derive(Debug, Default)]
pub struct IsolationProbe {
    pub git_lock_error: Option<String>,
}

impl IsolationProbe {
    pub fn inspect(root: &Path, writable: bool) -> Self {
        Self {
            git_lock_error: check_git_lockable(root, writable).err(),
        }
    }

    pub fn restrictions(
        &self,
        backend: &SandboxBackend,
        policy: FilesystemPolicy,
    ) -> Vec<Restriction> {
        let mut restrictions = Vec::new();
        match backend {
            SandboxBackend::Unavailable { reason } => {
                restrictions.push(Restriction::SandboxUnavailable {
                    reason: format!("no working execution sandbox backend available: {reason}"),
                });
            }
            SandboxBackend::Bubblewrap { .. } => {
                if policy.writable
                    && let Some(err) = &self.git_lock_error
                {
                    restrictions.push(Restriction::WritableExecUnsupported {
                        reason: err.clone(),
                    });
                }
            }
        }
        restrictions
    }
}

impl VerifiedWorkspace {
    pub fn git_identity(&self) -> Option<(u64, u64)> {
        self.git
    }
}

impl SandboxBackend {
    pub fn verify(
        &self,
        root: &Path,
        policy: FilesystemPolicy,
    ) -> Result<VerifiedWorkspace, SandboxError> {
        let Self::Bubblewrap { bwrap_bin } = self else {
            return Err(SandboxError::Denied(self.summary()));
        };
        let git = check_git_lockable(root, policy.writable).map_err(SandboxError::Denied)?;
        Ok(VerifiedWorkspace {
            root: root.to_owned(),
            bwrap_bin: bwrap_bin.clone(),
            policy,
            git,
        })
    }
}
