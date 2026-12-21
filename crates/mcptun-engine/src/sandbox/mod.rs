pub(crate) mod exec;
pub(crate) mod linux;
pub(crate) mod scan;
pub(crate) mod watch;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use mcptun_protocol::Capabilities;
use serde::Serialize;
use tokio::sync::Semaphore;

use crate::WorkspaceEngine;
use crate::error::ToolError;

use self::linux::bwrap::check_git_lockable;
use self::scan::{
    FileIdentity, SensitiveScanBudget, SensitiveScanError, SensitiveScanMode, SensitiveScanReport,
    scan_sensitive_files,
};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "tier", rename_all = "snake_case")]
pub enum SandboxBackend {
    Bubblewrap {
        bwrap_bin: PathBuf,
        net_isolated: bool,
    },
    Landlock {
        abi: i32,
        scoped_ipc: bool,
    },
    Unavailable {
        reason: String,
    },
}

impl SandboxBackend {
    /// Detects and caches the strongest working sandbox backend on this host.
    #[must_use]
    pub fn detect() -> Self {
        static DETECTED: OnceLock<SandboxBackend> = OnceLock::new();
        DETECTED.get_or_init(linux::detect_sandbox_uncached).clone()
    }

    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::Bubblewrap {
                bwrap_bin,
                net_isolated: true,
            } => {
                format!("Tier 1: Bubblewrap ({})", bwrap_bin.display())
            }
            Self::Bubblewrap {
                bwrap_bin,
                net_isolated: false,
            } => format!(
                "Tier 1: Bubblewrap ({}, net_isolated=false; no-network exec unavailable)",
                bwrap_bin.display()
            ),
            Self::Landlock { abi, scoped_ipc } => format!(
                "Tier 2: Landlock ABI v{abi} (read-only workspace, host network, no PID namespace, signal and abstract socket scoping={scoped_ipc})"
            ),
            Self::Unavailable { reason } => format!("Unavailable ({reason})"),
        }
    }

    pub(crate) fn short_name(&self) -> &'static str {
        match self {
            Self::Bubblewrap { .. } => "bwrap",
            Self::Landlock { .. } => "landlock",
            Self::Unavailable { .. } => "unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Restriction {
    SandboxUnavailable { reason: String },
    WritableExecUnsupported { reason: String },
    ReadOnlyIsolationUnavailable { reason: String },
    NetworkIsolationUnavailable { reason: String },
    SensitiveFileMaskingUnavailable { reason: String },
}

impl Restriction {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::SandboxUnavailable { .. } => "SandboxUnavailable",
            Self::WritableExecUnsupported { .. } => "WritableExecUnsupported",
            Self::ReadOnlyIsolationUnavailable { .. } => "ReadOnlyIsolationUnavailable",
            Self::NetworkIsolationUnavailable { .. } => "NetworkIsolationUnavailable",
            Self::SensitiveFileMaskingUnavailable { .. } => "SensitiveFileMaskingUnavailable",
        }
    }

    #[must_use]
    pub fn reason(&self) -> &str {
        match self {
            Self::SandboxUnavailable { reason }
            | Self::WritableExecUnsupported { reason }
            | Self::ReadOnlyIsolationUnavailable { reason }
            | Self::NetworkIsolationUnavailable { reason }
            | Self::SensitiveFileMaskingUnavailable { reason } => reason,
        }
    }
}

impl fmt::Display for Restriction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code(), self.reason())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapabilityResolution {
    pub requested: Capabilities,
    pub effective: Capabilities,
    pub restrictions: Vec<Restriction>,
}

impl CapabilityResolution {
    #[must_use]
    pub fn is_degraded(&self) -> bool {
        self.effective != self.requested || !self.restrictions.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanStatus {
    NotNeeded,
    Clean,
    SensitiveFilesFound { count: usize },
    Failed { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationProbe {
    pub scan: ScanStatus,
    pub git_lock_error: Option<String>,
}

impl IsolationProbe {
    pub(crate) fn from_scan(
        backend: &SandboxBackend,
        workspace_root: &Path,
        edit: bool,
        result: &Result<SensitiveScanReport, SensitiveScanError>,
    ) -> Self {
        let scan = match result {
            Ok(report) if report.sensitive_files.is_empty() => ScanStatus::Clean,
            Ok(report) => ScanStatus::SensitiveFilesFound {
                count: report.sensitive_files.len(),
            },
            Err(SensitiveScanError::SensitiveFileFound { .. }) => {
                ScanStatus::SensitiveFilesFound { count: 1 }
            }
            Err(err) => ScanStatus::Failed {
                reason: err.to_string(),
            },
        };
        let git_lock_error = match backend {
            SandboxBackend::Bubblewrap { .. } => check_git_lockable(workspace_root, edit).err(),
            _ => None,
        };
        Self {
            scan,
            git_lock_error,
        }
    }

    #[must_use]
    #[cfg(test)]
    fn clean() -> Self {
        Self {
            scan: ScanStatus::Clean,
            git_lock_error: None,
        }
    }
}

#[must_use]
pub fn resolve_capabilities_pure(
    requested: Capabilities,
    backend: &SandboxBackend,
    probe: &IsolationProbe,
) -> CapabilityResolution {
    let mut normalized_requested = requested;
    if !normalized_requested.exec {
        normalized_requested.net = false;
    }

    let mut effective = normalized_requested;
    let mut restrictions = Vec::new();

    if !normalized_requested.exec {
        return CapabilityResolution {
            requested: normalized_requested,
            effective,
            restrictions,
        };
    }

    match backend {
        SandboxBackend::Unavailable { reason } => {
            restrictions.push(Restriction::SandboxUnavailable {
                reason: format!("no working execution sandbox backend available: {reason}"),
            });
        }
        SandboxBackend::Bubblewrap { net_isolated, .. } => {
            if !normalized_requested.net && !*net_isolated {
                restrictions.push(Restriction::NetworkIsolationUnavailable {
                    reason:
                        "Bubblewrap failed --unshare-net probe on this host; default no-network exec cannot be guaranteed"
                            .into(),
                });
            }
            if normalized_requested.edit
                && let Some(err) = &probe.git_lock_error
            {
                restrictions.push(Restriction::WritableExecUnsupported {
                    reason: err.clone(),
                });
            }
            match &probe.scan {
                ScanStatus::NotNeeded
                | ScanStatus::Clean
                | ScanStatus::SensitiveFilesFound { .. } => {}
                ScanStatus::Failed { reason } => {
                    restrictions.push(Restriction::SensitiveFileMaskingUnavailable {
                        reason: reason.clone(),
                    });
                }
            }
        }
        SandboxBackend::Landlock { abi, .. } => {
            if *abi < 3 {
                restrictions.push(Restriction::ReadOnlyIsolationUnavailable {
                    reason: format!(
                        "Landlock ABI v{abi} lacks FS_TRUNCATE (requires ABI v3+); install bubblewrap"
                    ),
                });
            }
            if normalized_requested.edit {
                restrictions.push(Restriction::WritableExecUnsupported {
                    reason: "Landlock cannot isolate writable workspace execution; install bubblewrap or omit --allow-edit"
                        .into(),
                });
            }
            if !normalized_requested.net {
                restrictions.push(Restriction::NetworkIsolationUnavailable {
                    reason: "this Landlock backend shares the host network; install bubblewrap for default TCP and UDP isolation"
                        .into(),
                });
            }
            match &probe.scan {
                ScanStatus::NotNeeded | ScanStatus::Clean => {}
                ScanStatus::SensitiveFilesFound { .. } => {
                    restrictions.push(Restriction::SensitiveFileMaskingUnavailable {
                        reason: "Landlock cannot mask .env/.envrc files inside the workspace; install bubblewrap"
                            .into(),
                    });
                }
                ScanStatus::Failed { reason } => {
                    restrictions.push(Restriction::SensitiveFileMaskingUnavailable {
                        reason: format!(
                            "sensitive file scan incomplete ({reason}); Landlock cannot verify workspace is free of sensitive files"
                        ),
                    });
                }
            }
        }
    }

    effective.exec &= restrictions.is_empty();
    effective.net &= effective.exec;

    CapabilityResolution {
        requested: normalized_requested,
        effective,
        restrictions,
    }
}

pub(crate) fn resolve_startup_capabilities(
    requested: Capabilities,
    backend: &SandboxBackend,
    workspace_root: &Path,
    budget: &SensitiveScanBudget,
) -> CapabilityResolution {
    if !requested.exec || matches!(backend, SandboxBackend::Unavailable { .. }) {
        return resolve_capabilities_pure(
            requested,
            backend,
            &IsolationProbe {
                scan: ScanStatus::NotNeeded,
                git_lock_error: None,
            },
        );
    }

    let (probe, _) = probe_execution(backend, workspace_root, requested.edit, budget);
    resolve_capabilities_pure(requested, backend, &probe)
}

fn probe_execution(
    backend: &SandboxBackend,
    workspace_root: &Path,
    edit: bool,
    budget: &SensitiveScanBudget,
) -> (
    IsolationProbe,
    Result<SensitiveScanReport, SensitiveScanError>,
) {
    let mode = match backend {
        SandboxBackend::Landlock { .. } => SensitiveScanMode::FailOnFirst,
        _ => SensitiveScanMode::CollectForMasking,
    };
    let scan = scan_sensitive_files(workspace_root, mode, budget);
    (
        IsolationProbe::from_scan(backend, workspace_root, edit, &scan),
        scan,
    )
}

fn check_session_masks(found: &MaskedEntries, masked: &MaskedEntries) -> Result<(), Restriction> {
    if let Some((path, _)) = found
        .iter()
        .find(|(path, id)| masked.get(*path) != Some(*id))
    {
        return Err(Restriction::SensitiveFileMaskingUnavailable {
            reason: format!(
                "new or replaced sensitive file '{}' is not masked in this session's mount namespace; start a new session with action=\"start_session\"",
                path.display()
            ),
        });
    }
    Ok(())
}

pub(crate) type MaskedEntries = BTreeMap<PathBuf, FileIdentity>;

#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) enum TestScanHook {
    Delay(std::time::Duration),
    PauseBeforeScan {
        entered: std::sync::Arc<tokio::sync::Notify>,
        release: std::sync::Arc<tokio::sync::Notify>,
    },
    PauseAfterScan {
        entered: std::sync::Arc<tokio::sync::Notify>,
        release: std::sync::Arc<tokio::sync::Notify>,
    },
}

// Independent of the per-engine process slots: sessions and job steps also scan.
pub(crate) static SCAN_SLOTS: Semaphore = Semaphore::const_new(4);

impl WorkspaceEngine {
    pub(crate) async fn verify_execution(
        &self,
        session_masked: Option<&MaskedEntries>,
    ) -> Result<MaskedEntries, ToolError> {
        self.check_root_live()?;
        #[cfg(test)]
        self.execution_checks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        #[cfg(test)]
        let hook = self.scan_hook.lock().unwrap().clone();
        #[cfg(test)]
        match &hook {
            Some(TestScanHook::Delay(delay)) => tokio::time::sleep(*delay).await,
            Some(TestScanHook::PauseBeforeScan { entered, release }) => {
                let waiting = release.notified();
                tokio::pin!(waiting);
                waiting.as_mut().enable();
                entered.notify_one();
                waiting.await;
            }
            _ => {}
        }
        let result = self
            .scan_cache
            .verify_and_scan(
                self.capabilities(),
                &self.sandbox,
                self.root_path(),
                self.scan_budget,
                session_masked,
            )
            .await;
        #[cfg(test)]
        if let Some(TestScanHook::PauseAfterScan { entered, release }) = &hook {
            let waiting = release.notified();
            tokio::pin!(waiting);
            waiting.as_mut().enable();
            entered.notify_one();
            waiting.await;
        }
        // The root may have changed while the scan was queued or in progress.
        self.check_root_live()?;
        result
    }
}

#[cfg(test)]
mod tests;
