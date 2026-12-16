pub mod linux;
pub mod scan;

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
        tcp_isolated: bool,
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
            Self::Landlock {
                abi,
                tcp_isolated,
                scoped_ipc,
            } => format!(
                "Tier 2: Landlock ABI v{abi} (read-only exec with --allow-net only, ABI >= 3 and no sensitive files; tcp_isolated={tcp_isolated}, scoped_ipc={scoped_ipc})"
            ),
            Self::Unavailable { reason } => format!("Unavailable ({reason})"),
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
pub enum StartupScanStatus {
    NotNeeded,
    Clean,
    SensitiveFilesFound { count: usize },
    Failed { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupIsolationProbe {
    pub scan: StartupScanStatus,
    pub git_lock_error: Option<String>,
}

impl StartupIsolationProbe {
    pub(crate) fn from_scan(
        backend: &SandboxBackend,
        workspace_root: &Path,
        edit: bool,
        result: &Result<SensitiveScanReport, SensitiveScanError>,
    ) -> Self {
        let scan = match result {
            Ok(report) if report.sensitive_files.is_empty() => StartupScanStatus::Clean,
            Ok(report) => StartupScanStatus::SensitiveFilesFound {
                count: report.sensitive_files.len(),
            },
            Err(SensitiveScanError::SensitiveFileFound { .. }) => {
                StartupScanStatus::SensitiveFilesFound { count: 1 }
            }
            Err(err) => StartupScanStatus::Failed {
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
    pub fn clean() -> Self {
        Self {
            scan: StartupScanStatus::Clean,
            git_lock_error: None,
        }
    }
}

#[must_use]
pub fn resolve_capabilities_pure(
    requested: Capabilities,
    backend: &SandboxBackend,
    probe: &StartupIsolationProbe,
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
            effective.exec = false;
            effective.net = false;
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
                StartupScanStatus::NotNeeded
                | StartupScanStatus::Clean
                | StartupScanStatus::SensitiveFilesFound { .. } => {}
                StartupScanStatus::Failed { reason } => {
                    restrictions.push(Restriction::SensitiveFileMaskingUnavailable {
                        reason: reason.clone(),
                    });
                }
            }
            if !restrictions.is_empty() {
                effective.exec = false;
                effective.net = false;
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
                    reason: "default no-network isolation must block both TCP and UDP; Landlock cannot isolate UDP — install bubblewrap"
                        .into(),
                });
            }
            match &probe.scan {
                StartupScanStatus::NotNeeded | StartupScanStatus::Clean => {}
                StartupScanStatus::SensitiveFilesFound { .. } => {
                    restrictions.push(Restriction::SensitiveFileMaskingUnavailable {
                        reason: "Landlock cannot mask .env/.envrc files inside the workspace; install bubblewrap"
                            .into(),
                    });
                }
                StartupScanStatus::Failed { reason } => {
                    restrictions.push(Restriction::SensitiveFileMaskingUnavailable {
                        reason: format!(
                            "sensitive file scan incomplete ({reason}); Landlock cannot verify workspace is free of sensitive files"
                        ),
                    });
                }
            }
            if !restrictions.is_empty() {
                effective.exec = false;
                effective.net = false;
            }
        }
    }

    // Invariants: effective ⊆ requested, and effective.net => effective.exec.
    effective.read &= normalized_requested.read;
    effective.edit &= normalized_requested.edit;
    effective.delete &= normalized_requested.delete;
    effective.exec &= normalized_requested.exec;
    effective.net &= effective.exec && normalized_requested.net;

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
            &StartupIsolationProbe {
                scan: StartupScanStatus::NotNeeded,
                git_lock_error: None,
            },
        );
    }

    let mode = match backend {
        SandboxBackend::Landlock { .. } => SensitiveScanMode::FailOnFirst,
        _ => SensitiveScanMode::CollectForMasking,
    };
    let result = scan_sensitive_files(workspace_root, mode, budget);
    let probe = StartupIsolationProbe::from_scan(backend, workspace_root, requested.edit, &result);
    resolve_capabilities_pure(requested, backend, &probe)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeScanOutcome {
    SensitiveFiles(BTreeMap<PathBuf, FileIdentity>),
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeExecDecision {
    Allow,
    Deny {
        terminate_session: bool,
        restriction: Restriction,
    },
}

#[must_use]
pub fn evaluate_runtime_exec_pure(
    effective: Capabilities,
    backend: &SandboxBackend,
    scan: &RuntimeScanOutcome,
    session_masked: Option<&BTreeMap<PathBuf, FileIdentity>>,
    git_lock_error: Option<&str>,
) -> RuntimeExecDecision {
    let terminate_session = session_masked.is_some();

    if !effective.exec {
        return RuntimeExecDecision::Deny {
            terminate_session,
            restriction: Restriction::SandboxUnavailable {
                reason: "exec capability was disabled at registration and cannot auto-recover during this lifecycle"
                    .into(),
            },
        };
    }

    match backend {
        SandboxBackend::Unavailable { reason } => RuntimeExecDecision::Deny {
            terminate_session,
            restriction: Restriction::SandboxUnavailable {
                reason: format!("no working execution sandbox backend available: {reason}"),
            },
        },
        SandboxBackend::Bubblewrap { net_isolated, .. } => {
            if !effective.net && !*net_isolated {
                return RuntimeExecDecision::Deny {
                    terminate_session,
                    restriction: Restriction::NetworkIsolationUnavailable {
                        reason: "Bubblewrap network isolation (--unshare-net) is unavailable"
                            .into(),
                    },
                };
            }
            if effective.edit
                && let Some(err) = git_lock_error
            {
                return RuntimeExecDecision::Deny {
                    terminate_session,
                    restriction: Restriction::WritableExecUnsupported {
                        reason: err.to_string(),
                    },
                };
            }
            match scan {
                RuntimeScanOutcome::Failed(reason) => RuntimeExecDecision::Deny {
                    terminate_session,
                    restriction: Restriction::SensitiveFileMaskingUnavailable {
                        reason: reason.clone(),
                    },
                },
                RuntimeScanOutcome::SensitiveFiles(found) => {
                    if let Some(masked) = session_masked
                        && let Some((path, _)) = found
                            .iter()
                            .find(|(path, id)| masked.get(*path) != Some(*id))
                    {
                        return RuntimeExecDecision::Deny {
                            terminate_session: true,
                            restriction: Restriction::SensitiveFileMaskingUnavailable {
                                reason: format!(
                                    "new or replaced sensitive file '{}' is not masked in this session's mount namespace; start a new session with action=\"start_session\"",
                                    path.display()
                                ),
                            },
                        };
                    }
                    RuntimeExecDecision::Allow
                }
            }
        }
        SandboxBackend::Landlock { abi, .. } => {
            if *abi < 3 {
                return RuntimeExecDecision::Deny {
                    terminate_session,
                    restriction: Restriction::ReadOnlyIsolationUnavailable {
                        reason: format!(
                            "Landlock ABI v{abi} lacks FS_TRUNCATE (requires ABI v3+); install bubblewrap"
                        ),
                    },
                };
            }
            if effective.edit {
                return RuntimeExecDecision::Deny {
                    terminate_session,
                    restriction: Restriction::WritableExecUnsupported {
                        reason: "Landlock does not support writable workspace execution".into(),
                    },
                };
            }
            if !effective.net {
                return RuntimeExecDecision::Deny {
                    terminate_session,
                    restriction: Restriction::NetworkIsolationUnavailable {
                        reason: "default no-network isolation requires blocking TCP and UDP; Landlock cannot isolate UDP"
                            .into(),
                    },
                };
            }
            match scan {
                RuntimeScanOutcome::SensitiveFiles(found) if found.is_empty() => {
                    RuntimeExecDecision::Allow
                }
                RuntimeScanOutcome::SensitiveFiles(_) => RuntimeExecDecision::Deny {
                    terminate_session,
                    restriction: Restriction::SensitiveFileMaskingUnavailable {
                        reason: "Landlock cannot mask .env/.envrc files inside the workspace; install bubblewrap"
                            .into(),
                    },
                },
                RuntimeScanOutcome::Failed(reason) => RuntimeExecDecision::Deny {
                    terminate_session,
                    restriction: Restriction::SensitiveFileMaskingUnavailable {
                        reason: reason.clone(),
                    },
                },
            }
        }
    }
}

fn run_runtime_scan_and_git_check(
    effective: Capabilities,
    backend: &SandboxBackend,
    workspace_root: &Path,
    budget: &SensitiveScanBudget,
) -> (RuntimeScanOutcome, Option<String>) {
    let git_lock_error = if matches!(backend, SandboxBackend::Bubblewrap { .. }) {
        check_git_lockable(workspace_root, effective.edit).err()
    } else {
        None
    };

    let mode = match backend {
        SandboxBackend::Bubblewrap { .. } => SensitiveScanMode::CollectForMasking,
        SandboxBackend::Landlock { .. } => SensitiveScanMode::FailOnFirst,
        SandboxBackend::Unavailable { reason } => {
            return (RuntimeScanOutcome::Failed(reason.clone()), git_lock_error);
        }
    };

    let scan = match scan_sensitive_files(workspace_root, mode, budget) {
        Ok(report) => RuntimeScanOutcome::SensitiveFiles(report.sensitive_files),
        Err(err) => RuntimeScanOutcome::Failed(err.to_string()),
    };
    (scan, git_lock_error)
}

pub(crate) type MaskedEntries = BTreeMap<PathBuf, FileIdentity>;

// Independent of the per-engine process slots: sessions and job steps also scan.
static SCAN_SLOTS: Semaphore = Semaphore::const_new(4);

pub(crate) async fn verify_and_scan_for_exec(
    effective: Capabilities,
    backend: &SandboxBackend,
    workspace_root: &Path,
    budget: SensitiveScanBudget,
    session_masked: Option<&MaskedEntries>,
) -> Result<MaskedEntries, ToolError> {
    if !effective.exec {
        return Err(ToolError::PermissionDenied(
            "exec capability is disabled (workspace was downgraded or started without --allow-exec)"
                .into(),
        ));
    }

    let slot = SCAN_SLOTS
        .acquire()
        .await
        .map_err(|_| ToolError::Internal("scan semaphore closed".into()))?;
    let root = workspace_root.to_path_buf();
    let scan_backend = backend.clone();
    let (scan, git_lock_error) = tokio::task::spawn_blocking(move || {
        // Cancellation of the caller must not release a slot while its scan is running.
        let _slot = slot;
        run_runtime_scan_and_git_check(effective, &scan_backend, &root, &budget)
    })
    .await
    .map_err(|err| ToolError::Internal(format!("sensitive file scan worker failed: {err}")))?;

    match evaluate_runtime_exec_pure(
        effective,
        backend,
        &scan,
        session_masked,
        git_lock_error.as_deref(),
    ) {
        RuntimeExecDecision::Allow => match scan {
            RuntimeScanOutcome::SensitiveFiles(files) => Ok(files),
            RuntimeScanOutcome::Failed(reason) => Err(ToolError::PermissionDenied(reason)),
        },
        RuntimeExecDecision::Deny { restriction, .. } => {
            Err(ToolError::PermissionDenied(restriction.to_string()))
        }
    }
}

impl WorkspaceEngine {
    pub(crate) async fn verify_execution(
        &self,
        session_masked: Option<&MaskedEntries>,
    ) -> Result<MaskedEntries, ToolError> {
        self.check_root_live()?;
        let result = verify_and_scan_for_exec(
            self.capabilities(),
            &self.sandbox,
            self.root_path(),
            self.scan_budget,
            session_masked,
        )
        .await;
        // The root may have changed while the scan was queued or in progress.
        self.check_root_live()?;
        result
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use mcptun_protocol::Capabilities;

    use super::scan::FileIdentity;
    use super::{
        Restriction, RuntimeExecDecision, RuntimeScanOutcome, SandboxBackend,
        StartupIsolationProbe, StartupScanStatus, evaluate_runtime_exec_pure,
        resolve_capabilities_pure,
    };

    fn bwrap(net_isolated: bool) -> SandboxBackend {
        SandboxBackend::Bubblewrap {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            net_isolated,
        }
    }

    fn landlock(abi: i32) -> SandboxBackend {
        SandboxBackend::Landlock {
            abi,
            tcp_isolated: abi >= 4,
            scoped_ipc: abi >= 6,
        }
    }

    fn id(ino: u64) -> FileIdentity {
        #[cfg(unix)]
        {
            FileIdentity { dev: 1, ino }
        }
        #[cfg(not(unix))]
        {
            let _ = ino;
            FileIdentity
        }
    }

    #[test]
    fn startup_capability_matrix_matches_section_6() {
        // Without --allow-exec, exec/net stay false with no restrictions even if backend unavailable.
        let unavail = SandboxBackend::Unavailable {
            reason: "none".into(),
        };
        let req_net_no_exec = Capabilities {
            read: true,
            edit: false,
            delete: false,
            exec: false,
            net: true,
        };
        let no_exec = resolve_capabilities_pure(
            req_net_no_exec,
            &unavail,
            &StartupIsolationProbe {
                scan: StartupScanStatus::NotNeeded,
                git_lock_error: None,
            },
        );
        assert!(!no_exec.effective.exec);
        assert!(!no_exec.effective.net);
        assert!(no_exec.restrictions.is_empty());

        // Bubblewrap clean / masked sensitive files -> allowed (edit + no-net + net).
        for req in [
            Capabilities::read_exec(),
            Capabilities::read_edit_exec(),
            Capabilities {
                net: true,
                ..Capabilities::read_edit_exec()
            },
        ] {
            let res = resolve_capabilities_pure(
                req,
                &bwrap(true),
                &StartupIsolationProbe {
                    scan: StartupScanStatus::SensitiveFilesFound { count: 3 },
                    git_lock_error: None,
                },
            );
            assert_eq!(res.effective, req);
            assert!(res.restrictions.is_empty());
        }

        // Bubblewrap scan failed -> SensitiveFileMaskingUnavailable, exec & net disabled.
        let bwrap_scan_fail = resolve_capabilities_pure(
            Capabilities {
                net: true,
                ..Capabilities::read_edit_exec()
            },
            &bwrap(true),
            &StartupIsolationProbe {
                scan: StartupScanStatus::Failed {
                    reason: "unmaskable symlink".into(),
                },
                git_lock_error: None,
            },
        );
        assert!(!bwrap_scan_fail.effective.exec);
        assert!(!bwrap_scan_fail.effective.net);
        assert!(bwrap_scan_fail.effective.edit);
        assert!(matches!(
            bwrap_scan_fail.restrictions.as_slice(),
            [Restriction::SensitiveFileMaskingUnavailable { .. }]
        ));

        // Bubblewrap git symlink in writable mode -> WritableExecUnsupported.
        let bwrap_git = resolve_capabilities_pure(
            Capabilities::read_edit_exec(),
            &bwrap(true),
            &StartupIsolationProbe {
                scan: StartupScanStatus::Clean,
                git_lock_error: Some("symlinked .git".into()),
            },
        );
        assert!(!bwrap_git.effective.exec);
        assert!(matches!(
            bwrap_git.restrictions.as_slice(),
            [Restriction::WritableExecUnsupported { .. }]
        ));

        // Bubblewrap without net isolation: default no-net disabled, explicit --allow-net allowed.
        let bwrap_no_net_iso = resolve_capabilities_pure(
            Capabilities::read_exec(),
            &bwrap(false),
            &StartupIsolationProbe::clean(),
        );
        assert!(!bwrap_no_net_iso.effective.exec);
        assert!(matches!(
            bwrap_no_net_iso.restrictions.as_slice(),
            [Restriction::NetworkIsolationUnavailable { .. }]
        ));
        let bwrap_with_net = resolve_capabilities_pure(
            Capabilities {
                net: true,
                ..Capabilities::read_exec()
            },
            &bwrap(false),
            &StartupIsolationProbe::clean(),
        );
        assert!(bwrap_with_net.effective.exec);
        assert!(bwrap_with_net.effective.net);

        // Landlock ABI < 3 -> ReadOnlyIsolationUnavailable even with --allow-net + ro + clean.
        let ll_abi2 = resolve_capabilities_pure(
            Capabilities {
                net: true,
                ..Capabilities::read_exec()
            },
            &landlock(2),
            &StartupIsolationProbe::clean(),
        );
        assert!(!ll_abi2.effective.exec);
        assert!(!ll_abi2.effective.net);
        assert!(matches!(
            ll_abi2.restrictions.as_slice(),
            [Restriction::ReadOnlyIsolationUnavailable { .. }]
        ));

        // Landlock ABI >= 3 with writable request -> WritableExecUnsupported.
        let ll_rw = resolve_capabilities_pure(
            Capabilities {
                net: true,
                ..Capabilities::read_edit_exec()
            },
            &landlock(4),
            &StartupIsolationProbe::clean(),
        );
        assert!(!ll_rw.effective.exec);
        assert!(!ll_rw.effective.net);
        assert!(matches!(
            ll_rw.restrictions.as_slice(),
            [Restriction::WritableExecUnsupported { .. }]
        ));

        // Landlock ABI >= 3 without --allow-net -> NetworkIsolationUnavailable (TCP+UDP).
        let ll_nonet = resolve_capabilities_pure(
            Capabilities::read_exec(),
            &landlock(7),
            &StartupIsolationProbe::clean(),
        );
        assert!(!ll_nonet.effective.exec);
        assert!(matches!(
            ll_nonet.restrictions.as_slice(),
            [Restriction::NetworkIsolationUnavailable { .. }]
        ));

        // Landlock ABI >= 3 with sensitive file -> SensitiveFileMaskingUnavailable.
        let ll_env = resolve_capabilities_pure(
            Capabilities {
                net: true,
                ..Capabilities::read_exec()
            },
            &landlock(4),
            &StartupIsolationProbe {
                scan: StartupScanStatus::SensitiveFilesFound { count: 1 },
                git_lock_error: None,
            },
        );
        assert!(!ll_env.effective.exec);
        assert!(!ll_env.effective.net);
        assert!(matches!(
            ll_env.restrictions.as_slice(),
            [Restriction::SensitiveFileMaskingUnavailable { .. }]
        ));

        // Landlock ABI >= 3 + read-only + --allow-net + clean -> enabled.
        let ll_ok = resolve_capabilities_pure(
            Capabilities {
                net: true,
                ..Capabilities::read_exec()
            },
            &landlock(3),
            &StartupIsolationProbe::clean(),
        );
        assert!(ll_ok.effective.exec);
        assert!(ll_ok.effective.net);
        assert!(ll_ok.restrictions.is_empty());

        // Unavailable backend -> SandboxUnavailable.
        let res_unavail = resolve_capabilities_pure(
            Capabilities::read_exec(),
            &unavail,
            &StartupIsolationProbe {
                scan: StartupScanStatus::NotNeeded,
                git_lock_error: None,
            },
        );
        assert!(!res_unavail.effective.exec);
        assert!(matches!(
            res_unavail.restrictions.as_slice(),
            [Restriction::SandboxUnavailable { .. }]
        ));
    }

    #[test]
    fn runtime_reverification_enforces_immutable_effective_and_session_rules() {
        let p_old = PathBuf::from("/ws/.env");
        let p_new = PathBuf::from("/ws/.env.new");

        // Startup-disabled exec NEVER recovers even on a clean scan.
        let disabled = evaluate_runtime_exec_pure(
            Capabilities::read_only(),
            &bwrap(true),
            &RuntimeScanOutcome::SensitiveFiles(BTreeMap::new()),
            None,
            None,
        );
        assert!(matches!(disabled, RuntimeExecDecision::Deny { .. }));

        // Bubblewrap persistent session:
        let session_masked = BTreeMap::from([(p_old.clone(), id(10))]);

        // Unchanged sensitive file -> Allow.
        assert_eq!(
            evaluate_runtime_exec_pure(
                Capabilities::read_exec(),
                &bwrap(true),
                &RuntimeScanOutcome::SensitiveFiles(BTreeMap::from([(p_old.clone(), id(10))])),
                Some(&session_masked),
                None,
            ),
            RuntimeExecDecision::Allow
        );

        // Deleted sensitive file -> Allow (old mask still harmlessly active until close).
        assert_eq!(
            evaluate_runtime_exec_pure(
                Capabilities::read_exec(),
                &bwrap(true),
                &RuntimeScanOutcome::SensitiveFiles(BTreeMap::new()),
                Some(&session_masked),
                None,
            ),
            RuntimeExecDecision::Allow
        );

        // New sensitive file added while session alive -> Deny & terminate session.
        let added = evaluate_runtime_exec_pure(
            Capabilities::read_exec(),
            &bwrap(true),
            &RuntimeScanOutcome::SensitiveFiles(BTreeMap::from([
                (p_old.clone(), id(10)),
                (p_new.clone(), id(20)),
            ])),
            Some(&session_masked),
            None,
        );
        assert!(matches!(
            added,
            RuntimeExecDecision::Deny {
                terminate_session: true,
                restriction: Restriction::SensitiveFileMaskingUnavailable { .. }
            }
        ));

        // Replaced inode at same masked path (e.g., atomic rename over .env) -> Deny & terminate session.
        let replaced = evaluate_runtime_exec_pure(
            Capabilities::read_exec(),
            &bwrap(true),
            &RuntimeScanOutcome::SensitiveFiles(BTreeMap::from([(p_old.clone(), id(99))])),
            Some(&session_masked),
            None,
        );
        assert!(matches!(
            replaced,
            RuntimeExecDecision::Deny {
                terminate_session: true,
                restriction: Restriction::SensitiveFileMaskingUnavailable { .. }
            }
        ));

        // Scan error on session -> Deny & terminate session; then transient error clears -> one-shot Allow.
        let scan_err = evaluate_runtime_exec_pure(
            Capabilities::read_exec(),
            &bwrap(true),
            &RuntimeScanOutcome::Failed("EACCES".into()),
            Some(&session_masked),
            None,
        );
        assert!(matches!(
            scan_err,
            RuntimeExecDecision::Deny {
                terminate_session: true,
                restriction: Restriction::SensitiveFileMaskingUnavailable { .. }
            }
        ));
        assert_eq!(
            evaluate_runtime_exec_pure(
                Capabilities::read_exec(),
                &bwrap(true),
                &RuntimeScanOutcome::SensitiveFiles(BTreeMap::from([(p_new, id(20))])),
                None,
                None,
            ),
            RuntimeExecDecision::Allow
        );

        // Landlock runtime: sensitive file -> Deny (& terminate session), then removed -> Allow.
        let ll_caps = Capabilities {
            net: true,
            ..Capabilities::read_exec()
        };
        let ll_deny = evaluate_runtime_exec_pure(
            ll_caps,
            &landlock(7),
            &RuntimeScanOutcome::Failed("sensitive file detected at '.env'".into()),
            Some(&BTreeMap::new()),
            None,
        );
        assert!(matches!(
            ll_deny,
            RuntimeExecDecision::Deny {
                terminate_session: true,
                restriction: Restriction::SensitiveFileMaskingUnavailable { .. }
            }
        ));
        assert_eq!(
            evaluate_runtime_exec_pure(
                ll_caps,
                &landlock(7),
                &RuntimeScanOutcome::SensitiveFiles(BTreeMap::new()),
                None,
                None,
            ),
            RuntimeExecDecision::Allow
        );
    }
}
