//! Bubblewrap isolation and workspace-bound sensitive file verification.
mod linux;
pub mod network;
pub mod scan;
mod watch;

use linux::bwrap::check_git_lockable;
pub use linux::bwrap::{LaunchEnvironment, LaunchResources, PreparedCommand};
pub use linux::{HostKernelProbe, probe_host_kernel};
use scan::{FileIdentity, SensitiveScanError, SensitiveScanReport};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
pub use watch::SensitiveScanCache;

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("{0}")]
    Denied(String),
    #[error("{0}")]
    SessionInvalid(Restriction),
    #[error("{0}")]
    Internal(String),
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

/// Stable location of the selected working copy inside Bubblewrap.
pub const WORKSPACE: &str = "/workspace";

/// Only a freshly verified workspace can be turned into a launch.
pub struct SandboxPlan {
    pub filesystem: VerifiedWorkspace,
    pub network: NetworkPolicy,
    pub environment: LaunchEnvironment,
}

/// A single-use verification bound to the scanned root and policy.
#[derive(Debug)]
pub struct VerifiedWorkspace {
    root: PathBuf,
    bwrap_bin: PathBuf,
    policy: FilesystemPolicy,
    masked: MaskedEntries,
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
    SensitiveFileMaskingUnavailable { reason: String },
}

impl Restriction {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::SandboxUnavailable { .. } => "SandboxUnavailable",
            Self::WritableExecUnsupported { .. } => "WritableExecUnsupported",
            Self::SensitiveFileMaskingUnavailable { .. } => "SensitiveFileMaskingUnavailable",
        }
    }

    #[must_use]
    pub fn reason(&self) -> &str {
        match self {
            Self::SandboxUnavailable { reason }
            | Self::WritableExecUnsupported { reason }
            | Self::SensitiveFileMaskingUnavailable { reason } => reason,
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
    pub scan_error: Option<String>,
    pub git_lock_error: Option<String>,
}

impl IsolationProbe {
    pub fn from_scan(
        backend: &SandboxBackend,
        workspace_root: &Path,
        edit: bool,
        result: &Result<SensitiveScanReport, SensitiveScanError>,
    ) -> Self {
        let scan_error = result.as_ref().err().map(ToString::to_string);
        let git_lock_error = match backend {
            SandboxBackend::Bubblewrap { .. } => check_git_lockable(workspace_root, edit).err(),
            _ => None,
        };
        Self {
            scan_error,
            git_lock_error,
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

                if let Some(reason) = &self.scan_error {
                    restrictions.push(Restriction::SensitiveFileMaskingUnavailable {
                        reason: reason.clone(),
                    });
                }
            }
        }
        restrictions
    }
}

fn check_session_masks(found: &MaskedEntries, masked: &MaskedEntries) -> Result<(), Restriction> {
    if let Some((path, _)) = found
        .iter()
        .find(|(path, id)| masked.get(*path) != Some(*id))
    {
        return Err(Restriction::SensitiveFileMaskingUnavailable {
            reason: format!(
                "new or replaced sensitive file '{}' is not masked in this session's mount namespace; start a new session",
                path.display()
            ),
        });
    }
    Ok(())
}

pub type MaskedEntries = BTreeMap<PathBuf, FileIdentity>;

#[cfg(test)]
mod tests;
