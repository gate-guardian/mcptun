pub mod boundary;
pub mod cancel;
pub mod capbuf;
pub mod doctor;
pub mod error;
pub mod exec;
pub mod identity;
pub mod jobs;
pub(crate) mod registry;
pub mod sandbox;
pub mod session;
pub(crate) mod tools;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use mcptun_protocol::{Capabilities, ProbeResult, ToolDefinition, ToolErrorCode, ToolOutcome};
use serde_json::Value;
use tokio::sync::{Mutex, Semaphore};

pub use boundary::WorkspaceRoot;
pub use doctor::{
    DoctorCapabilityScenario, DoctorReport, SensitiveScanSummary, WorkspaceCheck, run_doctor,
};
pub use error::ToolError;
pub use identity::WorkspaceIdentity;
pub use sandbox::{CapabilityResolution, Restriction, SandboxBackend};

const MAX_CONCURRENT_EXEC: usize = 4;

#[derive(Debug)]
pub struct WorkspaceEngine {
    pub(crate) root: WorkspaceRoot,
    pub(crate) identity: WorkspaceIdentity,
    capability_resolution: CapabilityResolution,
    pub(crate) sandbox: SandboxBackend,
    pub(crate) scan_budget: sandbox::scan::SensitiveScanBudget,
    pub(crate) registry: registry::ToolRegistry,
    pub(crate) exec_semaphore: Arc<Semaphore>,
    /// Serializes edit_files transactions so a batch cannot interleave its
    /// validate+commit phases with another transaction on the same workspace.
    pub(crate) edit_lock: Arc<std::sync::Mutex<()>>,
    /// Live run_command sessions.
    pub(crate) sessions: session::SessionMap,
    /// Started on first session; sweeps idle shells.
    pub(crate) session_reaper: std::sync::OnceLock<tokio::task::JoinHandle<()>>,
    /// Background job table + runner state.
    pub(crate) jobs: Arc<jobs::Jobs>,
    /// Set once runtime detects workspace root replacement.
    root_replaced: AtomicBool,
    /// Cooperative cancel signal fired immediately when root replacement is detected.
    pub(crate) root_cancel: cancel::CancelFlag,
    /// Serializes one-shot session/job teardown and atomic job history archiving.
    root_replacement_done: Mutex<Option<()>>,
}

impl WorkspaceEngine {
    /// Deterministic policy for scheduler tests that only dispatch in-process tools.
    #[cfg(test)]
    fn for_tool_jobs(path: impl AsRef<Path>) -> Self {
        Self::open_with_sandbox_and_budget(
            path,
            Capabilities::read_exec(),
            SandboxBackend::Bubblewrap {
                bwrap_bin: PathBuf::new(),
                net_isolated: true,
            },
            Default::default(),
        )
        .unwrap()
    }

    pub fn open(
        path: impl AsRef<Path>,
        requested_capabilities: Capabilities,
    ) -> Result<Self, ToolError> {
        Self::open_with_sandbox_and_budget(
            path,
            requested_capabilities,
            SandboxBackend::detect(),
            sandbox::scan::SensitiveScanBudget::default(),
        )
    }

    pub(crate) fn open_with_sandbox_and_budget(
        path: impl AsRef<Path>,
        requested_capabilities: Capabilities,
        sandbox: SandboxBackend,
        scan_budget: sandbox::scan::SensitiveScanBudget,
    ) -> Result<Self, ToolError> {
        let root = WorkspaceRoot::open(path)?;
        let identity = WorkspaceIdentity::open(root.root().to_path_buf())?;
        let capability_resolution = sandbox::resolve_startup_capabilities(
            requested_capabilities,
            &sandbox,
            root.root(),
            &scan_budget,
        );
        let mut registry = registry::ToolRegistry::new(capability_resolution.effective);
        tools::register_builtin_tools(&mut registry);
        Ok(Self {
            root,
            identity,
            capability_resolution,
            sandbox,
            scan_budget,
            registry,
            exec_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_EXEC)),
            edit_lock: Arc::new(std::sync::Mutex::new(())),
            sessions: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            session_reaper: std::sync::OnceLock::new(),
            jobs: Arc::new(jobs::Jobs::new()),
            root_replaced: AtomicBool::new(false),
            root_cancel: cancel::CancelFlag::new(),
            root_replacement_done: Mutex::new(None),
        })
    }

    /// Enable job persistence under `<state_dir>/jobs/<workspace_id>-<path_hash>/`:
    /// finished jobs are written as JSON; jobs unfinished at restart are
    /// marked cancelled on the next boot.
    pub fn with_state_dir(
        mut self,
        state_dir: impl AsRef<Path>,
        workspace_id: &str,
    ) -> Result<Self, ToolError> {
        let jobs = jobs::Jobs::new();
        jobs.configure_dir(
            state_dir
                .as_ref()
                .join("jobs")
                .join(self.identity.job_namespace(workspace_id)),
        )?;
        self.jobs = Arc::new(jobs);
        Ok(self)
    }

    #[must_use]
    pub fn sandbox_backend(&self) -> &SandboxBackend {
        &self.sandbox
    }

    #[must_use]
    pub fn root_path(&self) -> &Path {
        self.root.root()
    }

    #[must_use]
    pub fn root_label(&self) -> PathBuf {
        self.root.root().to_path_buf()
    }

    #[must_use]
    pub fn identity(&self) -> &WorkspaceIdentity {
        &self.identity
    }

    #[must_use]
    pub fn root_fingerprint(&self) -> &str {
        self.identity.root_fingerprint()
    }

    #[must_use]
    pub fn capabilities(&self) -> Capabilities {
        self.capability_resolution.effective
    }

    #[must_use]
    pub fn capability_resolution(&self) -> &CapabilityResolution {
        &self.capability_resolution
    }

    #[must_use]
    pub fn tools(&self) -> Vec<ToolDefinition> {
        self.registry.definitions()
    }

    #[must_use]
    pub(crate) fn is_root_replaced(&self) -> bool {
        self.root_replaced.load(Ordering::SeqCst)
    }

    pub(crate) fn mark_root_replaced(&self) {
        self.root_replaced.store(true, Ordering::SeqCst);
        self.root_cancel.cancel();
        self.jobs.stop_admissions_and_cancel();
    }

    pub(crate) fn check_root_live(&self) -> Result<(), ToolError> {
        if self.is_root_replaced() {
            self.mark_root_replaced();
            return Err(ToolError::Conflict(
                "workspace root was replaced; re-register workspace".into(),
            ));
        }
        match self.identity.verify_root() {
            Ok(()) => Ok(()),
            Err(err) => {
                if matches!(err, ToolError::Conflict(_)) {
                    self.mark_root_replaced();
                }
                Err(err)
            }
        }
    }

    pub(crate) async fn perform_root_replacement(&self) -> Result<(), String> {
        self.mark_root_replaced();
        let mut done = self.root_replacement_done.lock().await;
        if done.is_some() {
            return Ok(());
        }
        session::terminate_all(&self.sessions).await;
        self.jobs
            .stop_all_and_archive()
            .await
            .map(|_| {
                *done = Some(());
            })
            .map_err(|e| e.to_string())
    }

    async fn handle_root_replacement(&self, reason: &str) -> String {
        match self.perform_root_replacement().await {
            Ok(()) => reason.to_string(),
            Err(archive_err) => format!("{reason}; job history archive failed: {archive_err}"),
        }
    }

    /// Stops active sessions/jobs on the old instance, atomically archives its
    /// job history, and re-opens a clean `WorkspaceEngine` on the replaced root.
    /// Refuses to open a new engine if archiving fails so stale unarchived job
    /// history is never loaded silently.
    pub async fn replace_after_root_change(
        &self,
        state_dir: Option<&Path>,
        workspace_id: &str,
    ) -> Result<Self, ToolError> {
        if let Err(archive_err) = self.perform_root_replacement().await {
            return Err(ToolError::Conflict(format!(
                "workspace root was replaced and job history archive failed: {archive_err}; refusing to load unarchived job history"
            )));
        }

        let engine = Self::open_with_sandbox_and_budget(
            self.identity.canonical_root(),
            self.capability_resolution.requested,
            self.sandbox.clone(),
            self.scan_budget,
        )?;
        match state_dir {
            Some(dir) => engine.with_state_dir(dir, workspace_id),
            None => Ok(engine),
        }
    }

    /// Invokes a workspace tool and renders its result into the compact v2 `ToolOutcome`.
    pub async fn call(self: &Arc<Self>, tool: &str, args: Value) -> ToolOutcome {
        if let Err(err) = self.check_root_live() {
            let status = err.error_code();
            let msg = if matches!(err, ToolError::Conflict(_)) {
                self.handle_root_replacement(&err.to_string()).await
            } else {
                err.to_string()
            };
            return ToolOutcome::Err {
                status,
                message: msg,
            };
        }

        let outcome = self.registry.dispatch(self, tool, args, false).await;
        if let ToolOutcome::Err {
            status: ToolErrorCode::Conflict,
            message,
        } = outcome
        {
            if self.is_root_replaced() {
                let msg = self.handle_root_replacement(&message).await;
                return ToolOutcome::Err {
                    status: ToolErrorCode::Conflict,
                    message: msg,
                };
            }
            return ToolOutcome::Err {
                status: ToolErrorCode::Conflict,
                message,
            };
        }
        outcome
    }

    pub(crate) async fn invoke_tool_step(self: &Arc<Self>, tool: &str, args: Value) -> ToolOutcome {
        self.registry.dispatch(self, tool, args, true).await
    }

    /// Performs a safe read-only workspace check without invoking any tool or
    /// revealing filenames or host paths.
    pub async fn probe(&self) -> ProbeResult {
        match self.check_root_live() {
            Ok(()) => ProbeResult::Ok {
                sandbox: self.sandbox.summary(),
            },
            Err(err) => {
                let message = match err {
                    ToolError::Conflict(_) => match self.perform_root_replacement().await {
                        Ok(()) => {
                            "workspace root directory was replaced; re-register workspace".into()
                        }
                        Err(_) => {
                            "workspace root directory was replaced; job history archive failed"
                                .into()
                        }
                    },
                    ToolError::InvalidInput(_) => {
                        "workspace root path is not a valid directory".into()
                    }
                    ToolError::PermissionDenied(_) => {
                        "workspace root directory permission denied".into()
                    }
                    ToolError::Io(io_err) => {
                        format!("workspace root check failed ({})", io_err.kind())
                    }
                    ToolError::Internal(_) => {
                        "workspace root check encountered an internal error".into()
                    }
                };
                ProbeResult::Err { message }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;

    use mcptun_protocol::{Capabilities, ProbeResult, ToolErrorCode, ToolOutcome};
    use serde_json::json;
    use uuid::Uuid;

    use super::WorkspaceEngine;
    use crate::SandboxBackend;
    use crate::jobs::JobStatus;
    use crate::tools::jobs::{JobStep, JobsArgs, JobsOutput, execute as exec_jobs};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-eng2-{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    async fn start_list_dir_job(eng: &Arc<WorkspaceEngine>) -> String {
        match exec_jobs(
            Arc::clone(eng),
            JobsArgs::Start {
                steps: vec![JobStep::Tool {
                    tool: "list_dir".into(),
                    arguments: json!({}),
                }],
                group: None,
                timeout_ms: None,
                continue_on_error: None,
            },
        )
        .await
        .unwrap()
        {
            JobsOutput::Started { job_id, .. } => job_id,
            other => panic!("expected Started, got {other:?}"),
        }
    }

    async fn wait_job(
        eng: &Arc<WorkspaceEngine>,
        job_id: &str,
        timeout_ms: Option<u64>,
    ) -> JobStatus {
        match exec_jobs(
            Arc::clone(eng),
            JobsArgs::Wait {
                job_id: job_id.to_string(),
                timeout_ms,
            },
        )
        .await
        .unwrap()
        {
            JobsOutput::Snapshot(snap) => snap.status,
            other => panic!("expected Snapshot, got {other:?}"),
        }
    }

    async fn list_jobs(eng: &Arc<WorkspaceEngine>) -> Vec<crate::jobs::JobListEntry> {
        match exec_jobs(Arc::clone(eng), JobsArgs::List { group: None })
            .await
            .unwrap()
        {
            JobsOutput::List { jobs } => jobs,
            other => panic!("expected List, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn review_queued_job_checks_root_at_execution() {
        let parent = TempDir::new("queued");
        let ws = parent.0.join("proj");
        fs::create_dir(&ws).unwrap();
        let eng = Arc::new(WorkspaceEngine::for_tool_jobs(&ws));
        let started = eng
            .call(
                "jobs",
                json!({
                    "action":"start","steps":[{"kind":"tool","tool":"list_dir","arguments":{}}]
                }),
            )
            .await;
        assert!(matches!(started, ToolOutcome::Ok { .. }));
        fs::rename(&ws, parent.0.join("old")).unwrap();
        fs::create_dir(&ws).unwrap();
        let rows = list_jobs(&eng).await;
        let id = &rows[0].job_id;
        let status = wait_job(&eng, id, Some(1000)).await;
        assert_ne!(status, JobStatus::Ok, "job was executed after root changed");
    }

    #[tokio::test]
    async fn stop_all_and_archive_waits_for_running_job_before_archiving() {
        let parent = TempDir::new("wait-arch");
        let state_dir = TempDir::new("wait-state");
        let ws = parent.0.join("proj");
        fs::create_dir_all(&ws).unwrap();

        let eng = Arc::new(
            WorkspaceEngine::open(
                &ws,
                Capabilities {
                    net: true,
                    ..Capabilities::read_exec()
                },
            )
            .unwrap()
            .with_state_dir(&state_dir.0, "proj")
            .unwrap(),
        );
        if !eng.capabilities().exec {
            eprintln!("skipping running-job archive test (no supported execution backend)");
            return;
        }
        let ns = eng.identity().job_namespace("proj");

        let done_id = start_list_dir_job(&eng).await;
        let _ = wait_job(&eng, &done_id, None).await;

        let slow_id = match exec_jobs(
            Arc::clone(&eng),
            JobsArgs::Start {
                steps: vec![JobStep::Exec {
                    program: "sleep".into(),
                    args: vec!["30".into()],
                    cwd: None,
                    timeout_ms: None,
                }],
                group: None,
                timeout_ms: None,
                continue_on_error: None,
            },
        )
        .await
        .unwrap()
        {
            JobsOutput::Started { job_id, .. } => job_id,
            other => panic!("expected Started, got {other:?}"),
        };

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let JobsOutput::Snapshot(snap) = exec_jobs(
                    Arc::clone(&eng),
                    JobsArgs::Get {
                        job_id: slow_id.clone(),
                    },
                )
                .await
                .unwrap() else {
                    panic!("expected Snapshot");
                };
                if snap.status == JobStatus::Running {
                    break;
                }
                assert!(
                    !snap.status.is_done(),
                    "job finished before archival: {snap:?}"
                );
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("job did not start");

        fs::rename(&ws, parent.0.join("proj-old")).unwrap();
        fs::create_dir_all(&ws).unwrap();

        let probe_res = eng.probe().await;
        assert!(matches!(probe_res, ProbeResult::Err { .. }));
        assert_eq!(eng.jobs.active_runner_count(), 0);

        let JobsOutput::Snapshot(snap_after) =
            exec_jobs(Arc::clone(&eng), JobsArgs::Get { job_id: slow_id })
                .await
                .unwrap()
        else {
            panic!("expected Snapshot");
        };
        assert_ne!(snap_after.status, JobStatus::Running);
        assert_ne!(snap_after.status, JobStatus::Ok);

        let jobs_parent = state_dir.0.join("jobs");
        assert!(
            !jobs_parent.join(&ns).exists(),
            "active jobs dir must not be recreated by late writes after archive"
        );
        let archived: Vec<_> = fs::read_dir(&jobs_parent)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(&format!("{ns}.archived-"))
            })
            .collect();
        assert_eq!(archived.len(), 1);
        assert!(archived[0].path().join(format!("{done_id}.json")).exists());
    }

    #[tokio::test]
    async fn same_workspace_id_at_different_paths_isolates_job_history() {
        let state_dir = TempDir::new("state");
        let ws1 = TempDir::new("ws1");
        let ws2 = TempDir::new("ws2");
        fs::write(ws1.0.join("one.txt"), "1\n").unwrap();
        fs::write(ws2.0.join("two.txt"), "2\n").unwrap();

        let eng1 = Arc::new(
            WorkspaceEngine::for_tool_jobs(&ws1.0)
                .with_state_dir(&state_dir.0, "same-id")
                .unwrap(),
        );
        let eng2 = Arc::new(
            WorkspaceEngine::for_tool_jobs(&ws2.0)
                .with_state_dir(&state_dir.0, "same-id")
                .unwrap(),
        );
        assert_ne!(
            eng1.identity().job_namespace("same-id"),
            eng2.identity().job_namespace("same-id")
        );

        let jid = start_list_dir_job(&eng1).await;
        let _ = wait_job(&eng1, &jid, None).await;

        assert_eq!(list_jobs(&eng1).await.len(), 1);
        assert_eq!(list_jobs(&eng2).await.len(), 0);
    }

    #[tokio::test]
    async fn root_replacement_archives_job_history_and_isolates_new_engine() {
        let parent = TempDir::new("root-swap");
        let state_dir = TempDir::new("state-swap");
        let ws_path = parent.0.join("proj");
        fs::create_dir_all(&ws_path).unwrap();
        fs::write(ws_path.join("orig.txt"), "orig\n").unwrap();

        let eng = Arc::new(
            WorkspaceEngine::for_tool_jobs(&ws_path)
                .with_state_dir(&state_dir.0, "proj")
                .unwrap(),
        );
        let orig_fp = eng.root_fingerprint().to_string();
        let ns = eng.identity().job_namespace("proj");

        let jid = start_list_dir_job(&eng).await;
        let _ = wait_job(&eng, &jid, None).await;

        // Replace workspace directory at the same path
        let moved_old = parent.0.join("proj-old");
        fs::rename(&ws_path, &moved_old).unwrap();
        fs::create_dir_all(&ws_path).unwrap();
        fs::write(ws_path.join("new.txt"), "new\n").unwrap();

        // probe() and call() detect replacement and archive history atomically
        assert!(matches!(eng.probe().await, ProbeResult::Err { .. }));
        assert!(matches!(
            eng.call("list_dir", json!({})).await,
            ToolOutcome::Err {
                status: ToolErrorCode::Conflict,
                ..
            }
        ));

        let jobs_parent = state_dir.0.join("jobs");
        assert!(!jobs_parent.join(&ns).exists());
        let archived: Vec<_> = fs::read_dir(&jobs_parent)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(&format!("{ns}.archived-"))
            })
            .collect();
        assert_eq!(archived.len(), 1);
        assert!(archived[0].path().join(format!("{jid}.json")).exists());

        // replace_after_root_change creates an isolated clean engine with updated fingerprint
        let eng_new = Arc::new(
            eng.replace_after_root_change(Some(&state_dir.0), "proj")
                .await
                .unwrap(),
        );
        assert_ne!(eng_new.root_fingerprint(), orig_fp);
        assert!(list_jobs(&eng_new).await.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn archive_failure_reports_error_and_preserves_history() {
        use std::os::unix::fs::PermissionsExt;

        let parent = TempDir::new("arch-fail");
        let state_dir = TempDir::new("state-fail");
        let ws_path = parent.0.join("proj");
        fs::create_dir_all(&ws_path).unwrap();

        let eng = Arc::new(
            WorkspaceEngine::for_tool_jobs(&ws_path)
                .with_state_dir(&state_dir.0, "proj")
                .unwrap(),
        );
        let ns = eng.identity().job_namespace("proj");
        let jobs_parent = state_dir.0.join("jobs");
        let jid = start_list_dir_job(&eng).await;
        let _ = wait_job(&eng, &jid, None).await;

        // Make jobs_parent read-only so rename into archived dir fails
        let orig_perms = fs::metadata(&jobs_parent).unwrap().permissions();
        let mut ro_perms = orig_perms.clone();
        ro_perms.set_mode(0o555);
        fs::set_permissions(&jobs_parent, ro_perms).unwrap();

        fs::rename(&ws_path, parent.0.join("proj-moved")).unwrap();
        fs::create_dir_all(&ws_path).unwrap();

        let outcome = eng.call("list_dir", json!({})).await;
        let probe_outcome = eng.probe().await;
        let replace_err = eng
            .replace_after_root_change(Some(&state_dir.0), "proj")
            .await
            .unwrap_err();
        // Restore perms before assertions/cleanup
        let _ = fs::set_permissions(&jobs_parent, orig_perms);

        match outcome {
            ToolOutcome::Err { status, message } => {
                assert_eq!(status, ToolErrorCode::Conflict);
                assert!(
                    message.contains("archive failed"),
                    "expected archive failure diagnostic, got: {message}"
                );
            }
            other => panic!("expected Conflict error, got {other:?}"),
        }
        match probe_outcome {
            ProbeResult::Err { message } => {
                assert!(message.contains("archive failed"));
                assert!(
                    !message.contains(&state_dir.0.display().to_string()),
                    "probe message must not expose host state_dir path: {message}"
                );
            }
            other => panic!("expected ProbeResult::Err, got {other:?}"),
        }
        assert!(replace_err.to_string().contains("refusing to load"));
        assert!(jobs_parent.join(&ns).join(format!("{jid}.json")).exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn review_archive_failure_blocks_normal_reopen() {
        use std::os::unix::fs::PermissionsExt;

        let parent = TempDir::new("rev-arch-fail");
        let state_dir = TempDir::new("rev-state-fail");
        let ws_path = parent.0.join("proj");
        fs::create_dir_all(&ws_path).unwrap();

        let eng = Arc::new(
            WorkspaceEngine::for_tool_jobs(&ws_path)
                .with_state_dir(&state_dir.0, "proj")
                .unwrap(),
        );
        let ns = eng.identity().job_namespace("proj");
        let jobs_parent = state_dir.0.join("jobs");
        let jid = start_list_dir_job(&eng).await;
        let _ = wait_job(&eng, &jid, None).await;

        let orig_perms = fs::metadata(&jobs_parent).unwrap().permissions();
        let mut ro_perms = orig_perms.clone();
        ro_perms.set_mode(0o555);
        fs::set_permissions(&jobs_parent, ro_perms).unwrap();

        fs::rename(&ws_path, parent.0.join("proj-moved")).unwrap();
        fs::create_dir_all(&ws_path).unwrap();

        let replace_err = eng
            .replace_after_root_change(Some(&state_dir.0), "proj")
            .await
            .unwrap_err();
        assert!(replace_err.to_string().contains("refusing to load"));
        drop(eng);

        // While archive is still blocked, normal open().with_state_dir() refuses to load old jobs.
        let blocked_reopen =
            WorkspaceEngine::for_tool_jobs(&ws_path).with_state_dir(&state_dir.0, "proj");
        assert!(
            blocked_reopen.is_err(),
            "blocked reopen must refuse to load quarantined history"
        );
        assert!(jobs_parent.join(&ns).join(format!("{jid}.json")).exists());

        // Restore permissions: next normal reopen completes archive into .archived-<uuid> and starts empty.
        fs::set_permissions(&jobs_parent, orig_perms).unwrap();
        let reopened = Arc::new(
            WorkspaceEngine::for_tool_jobs(&ws_path)
                .with_state_dir(&state_dir.0, "proj")
                .expect("normal reopen should complete deferred archive once writable"),
        );
        assert!(
            list_jobs(&reopened).await.is_empty(),
            "new instance loaded the old job"
        );
        let archived: Vec<_> = fs::read_dir(&jobs_parent)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(&format!("{ns}.archived-"))
            })
            .collect();
        assert_eq!(archived.len(), 1);
        assert!(archived[0].path().join(format!("{jid}.json")).exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn runtime_scan_budget_and_read_error_deny_then_recover_without_mutating_effective() {
        use std::os::unix::fs::PermissionsExt;

        let SandboxBackend::Bubblewrap {
            net_isolated: true, ..
        } = SandboxBackend::detect()
        else {
            eprintln!("skipping Bubblewrap scan budget/read error test (bwrap unavailable)");
            return;
        };

        let ws = TempDir::new("rt-budget");
        fs::create_dir_all(ws.0.join("d1/d2")).unwrap();
        fs::write(ws.0.join("ok.txt"), "ok\n").unwrap();

        // Startup budget exhausted -> exec disabled at startup, never auto-recovers later.
        let tiny_budget = crate::sandbox::scan::SensitiveScanBudget {
            max_dirs: 2,
            ..Default::default()
        };
        let degraded = Arc::new(
            WorkspaceEngine::open_with_sandbox_and_budget(
                &ws.0,
                Capabilities::read_exec(),
                SandboxBackend::detect(),
                tiny_budget,
            )
            .unwrap(),
        );
        assert!(!degraded.capabilities().exec);
        assert!(matches!(
            degraded.capability_resolution().restrictions.as_slice(),
            [crate::Restriction::SensitiveFileMaskingUnavailable { .. }]
        ));
        assert!(
            !degraded
                .tools()
                .iter()
                .any(|t| t.name == "run_command" || t.name == "jobs")
        );
        fs::remove_dir_all(ws.0.join("d1")).unwrap();
        // Removing subdirectories does NOT restore startup-disabled exec on the same instance.
        assert!(!degraded.capabilities().exec);
        assert!(matches!(
            degraded
                .call(
                    "run_command",
                    json!({ "action": "run", "program": "echo", "args": ["nope"] })
                )
                .await,
            ToolOutcome::Err {
                status: ToolErrorCode::PermissionDenied,
                ..
            }
        ));

        // Runtime read error on a healthy engine denies the call then recovers when restored.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping chmod 000 runtime test under root");
            return;
        }
        let ws2 = TempDir::new("rt-chmod");
        let locked = ws2.0.join("locked");
        fs::create_dir_all(&locked).unwrap();
        let healthy = Arc::new(WorkspaceEngine::open(&ws2.0, Capabilities::read_exec()).unwrap());
        assert!(healthy.capabilities().exec);

        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        struct Restore(PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
            }
        }
        let restore = Restore(locked.clone());

        let denied = healthy
            .call(
                "run_command",
                json!({ "action": "run", "program": "echo", "args": ["blocked"] }),
            )
            .await;
        assert!(matches!(
            denied,
            ToolOutcome::Err {
                status: ToolErrorCode::PermissionDenied,
                ..
            }
        ));
        assert!(healthy.capabilities().exec);

        drop(restore);
        let recovered = healthy
            .call(
                "run_command",
                json!({ "action": "run", "program": "echo", "args": ["ok-again"] }),
            )
            .await;
        assert!(matches!(recovered, ToolOutcome::Ok { ref text } if text.contains("ok-again")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bwrap_session_kills_on_new_or_replaced_sensitive_file_and_job_rechecks_at_run_time() {
        let SandboxBackend::Bubblewrap {
            net_isolated: true, ..
        } = SandboxBackend::detect()
        else {
            eprintln!("skipping Bubblewrap runtime session & queued job test (bwrap unavailable)");
            return;
        };

        let ws = TempDir::new("bwrap-rt-sess");
        fs::write(ws.0.join(".env"), "ORIG=secret\n").unwrap();
        let engine =
            Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_edit_exec()).unwrap());
        assert!(engine.capabilities().exec);

        let started = engine
            .call("run_command", json!({ "action": "start_session" }))
            .await;
        let sess_id = match started {
            ToolOutcome::Ok { text } => text
                .strip_prefix("# session ")
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .to_string(),
            other => panic!("expected Ok, got {other:?}"),
        };

        // Initial .env is masked inside the session.
        let ok1 = engine
            .call(
                "run_command",
                json!({ "action": "session_command", "session_id": sess_id, "command": "echo BYTES=$(wc -c < .env)" }),
            )
            .await;
        assert!(
            matches!(ok1, ToolOutcome::Ok { ref text } if text.contains("BYTES=0")),
            "{ok1:?}"
        );

        // Atomic rename replacing .env (new inode) must kill session without running command.
        fs::write(ws.0.join(".env.next"), "NEW=secret\n").unwrap();
        fs::rename(ws.0.join(".env.next"), ws.0.join(".env")).unwrap();

        let denied_replace = engine
            .call(
                "run_command",
                json!({ "action": "session_command", "session_id": sess_id, "command": "echo bad > side_effect1.txt" }),
            )
            .await;
        assert!(matches!(
            denied_replace,
            ToolOutcome::Err {
                status: ToolErrorCode::PermissionDenied,
                ref message,
            } if message.contains("start_session")
        ));
        assert!(!ws.0.join("side_effect1.txt").exists());
        assert!(engine.sessions.lock().unwrap().is_empty());

        // Start a second session, then add a brand new .env.runtime file.
        let started2 = engine
            .call("run_command", json!({ "action": "start_session" }))
            .await;
        let sess_id2 = match started2 {
            ToolOutcome::Ok { text } => text
                .strip_prefix("# session ")
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .to_string(),
            other => panic!("expected Ok, got {other:?}"),
        };
        fs::write(ws.0.join(".env.runtime"), "LIVE=secret\n").unwrap();

        let denied_new = engine
            .call(
                "run_command",
                json!({ "action": "session_command", "session_id": sess_id2, "command": "echo bad > side_effect2.txt" }),
            )
            .await;
        assert!(matches!(
            denied_new,
            ToolOutcome::Err {
                status: ToolErrorCode::PermissionDenied,
                ..
            }
        ));
        assert!(!ws.0.join("side_effect2.txt").exists());

        // Rebuilding a new session masks .env.runtime properly; effective.exec stayed true.
        assert!(engine.capabilities().exec);
        let started3 = engine
            .call("run_command", json!({ "action": "start_session" }))
            .await;
        let sess_id3 = match started3 {
            ToolOutcome::Ok { text } => text
                .strip_prefix("# session ")
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .to_string(),
            other => panic!("expected Ok, got {other:?}"),
        };
        let ok3 = engine
            .call(
                "run_command",
                json!({ "action": "session_command", "session_id": sess_id3, "command": "echo RT=$(wc -c < .env.runtime)" }),
            )
            .await;
        assert!(
            matches!(ok3, ToolOutcome::Ok { ref text } if text.contains("RT=0")),
            "{ok3:?}"
        );

        // Queued job step re-verifies sensitive files when popped from queue (not at queue time).
        let queued = engine
            .call(
                "jobs",
                json!({
                    "action": "start",
                    "steps": [
                        { "kind": "exec", "program": "sh", "args": ["-c", "mkdir -p .env.dir"] },
                        { "kind": "exec", "program": "sh", "args": ["-c", "echo should-not-run > job_ran.txt"] }
                    ]
                }),
            )
            .await;
        let qid = match queued {
            ToolOutcome::Ok { text } => text
                .strip_prefix("# job ")
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .to_string(),
            other => panic!("expected Started, got {other:?}"),
        };
        let waited = engine
            .call(
                "jobs",
                json!({ "action": "wait", "job_id": qid, "timeout_ms": 15000 }),
            )
            .await;
        assert!(
            matches!(waited, ToolOutcome::Ok { ref text } if text.contains("(failed)") && text.contains("SensitiveFileMaskingUnavailable")),
            "expected queued job step 1 to fail runtime re-verification: {waited:?}"
        );
        assert!(!ws.0.join("job_ran.txt").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn landlock_runtime_reverification_recovery_and_startup_non_recovery() {
        let Some(abi) = crate::doctor::probe_landlock_abi() else {
            eprintln!("skipping Landlock runtime tests (Landlock LSM unavailable)");
            return;
        };
        if abi < 3 {
            eprintln!("skipping Landlock >=3 runtime tests (host ABI v{abi} < 3)");
            return;
        }
        let ll_backend = crate::SandboxBackend::Landlock {
            abi,
            tcp_isolated: abi >= 4,
            scoped_ipc: abi >= 6,
        };
        let req_net = Capabilities {
            read: true,
            edit: false,
            delete: false,
            exec: true,
            net: true,
        };

        // 1. Startup with .env present -> exec disabled permanently for this engine lifecycle.
        let ws_dirty = TempDir::new("ll-dirty");
        fs::write(ws_dirty.0.join(".env"), "SECRET=1\n").unwrap();
        let disabled_eng = Arc::new(
            WorkspaceEngine::open_with_sandbox_and_budget(
                &ws_dirty.0,
                req_net,
                ll_backend.clone(),
                Default::default(),
            )
            .unwrap(),
        );
        assert!(!disabled_eng.capabilities().exec);
        assert!(!disabled_eng.capabilities().net);
        assert!(
            !disabled_eng
                .tools()
                .iter()
                .any(|t| t.name == "run_command" || t.name == "jobs")
        );
        fs::remove_file(ws_dirty.0.join(".env")).unwrap();
        assert!(!disabled_eng.capabilities().exec);
        assert!(matches!(
            disabled_eng
                .call(
                    "run_command",
                    json!({ "action": "run", "program": "echo", "args": ["nope"] })
                )
                .await,
            ToolOutcome::Err {
                status: ToolErrorCode::PermissionDenied,
                ..
            }
        ));

        // 2. Clean startup -> runtime .env introduction denies & kills session, then removal recovers.
        #[derive(serde::Deserialize, schemars::JsonSchema)]
        struct EmptyArgs {}

        let ws_clean = TempDir::new("ll-clean");
        fs::write(ws_clean.0.join(".env.example"), "OK=1\n").unwrap();
        let mut eng = WorkspaceEngine::open_with_sandbox_and_budget(
            &ws_clean.0,
            req_net,
            ll_backend,
            Default::default(),
        )
        .unwrap();
        eng.registry.register_sync(
            crate::registry::ToolMeta {
                name: "inject_env",
                capability: crate::registry::ToolCapability::Read,
                allow_in_job: true,
                description: crate::registry::ToolDescription::Static("inject .env for job test"),
                annotations: crate::registry::ToolAnnotations::Static(|| json!({})),
            },
            |e, _args: EmptyArgs| {
                fs::write(e.root.root().join(".env"), "JOB_ADDED=1\n")
                    .map(|()| "injected".to_string())
                    .map_err(crate::error::ToolError::Io)
            },
            String::clone,
        );
        let eng = Arc::new(eng);
        assert!(eng.capabilities().exec);
        assert!(eng.capabilities().net);

        let s1 = eng
            .call("run_command", json!({ "action": "start_session" }))
            .await;
        let sid = match s1 {
            ToolOutcome::Ok { text } => text
                .strip_prefix("# session ")
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .to_string(),
            other => panic!("expected Ok, got {other:?}"),
        };
        let ok_sess = eng
            .call(
                "run_command",
                json!({ "action": "session_command", "session_id": sid, "command": "cat .env.example" }),
            )
            .await;
        assert!(matches!(ok_sess, ToolOutcome::Ok { ref text } if text.contains("OK=1")));

        // Introduce .env -> session killed & rejected before executing, one-shot rejected, effective.exec stays true.
        fs::write(ws_clean.0.join(".env"), "ADDED=1\n").unwrap();
        let denied_sess = eng
            .call(
                "run_command",
                json!({ "action": "session_command", "session_id": sid, "command": "cat .env" }),
            )
            .await;
        assert!(matches!(
            denied_sess,
            ToolOutcome::Err {
                status: ToolErrorCode::PermissionDenied,
                ..
            }
        ));
        assert!(eng.sessions.lock().unwrap().is_empty());

        let denied_once = eng
            .call(
                "run_command",
                json!({ "action": "run", "program": "cat", "args": [".env.example"] }),
            )
            .await;
        assert!(matches!(
            denied_once,
            ToolOutcome::Err {
                status: ToolErrorCode::PermissionDenied,
                ..
            }
        ));
        assert!(eng.capabilities().exec);

        // Remove .env -> one-shot and a fresh session succeed again on the same engine.
        fs::remove_file(ws_clean.0.join(".env")).unwrap();
        let recovered = eng
            .call(
                "run_command",
                json!({ "action": "run", "program": "cat", "args": [".env.example"] }),
            )
            .await;
        assert!(matches!(recovered, ToolOutcome::Ok { ref text } if text.contains("OK=1")));

        let s2 = crate::session::start_session(&eng, None).await.unwrap();
        let unrelated = crate::session::start_session(&eng, None).await.unwrap();

        // 3. Queued job step re-verifies Landlock cleanliness when popped from queue, then recovers after removal.
        let queued = eng
            .call(
                "jobs",
                json!({
                    "action": "start",
                    "steps": [
                        { "kind": "tool", "tool": "inject_env", "arguments": {} },
                        { "kind": "exec", "program": "cat", "args": [".env.example"] }
                    ]
                }),
            )
            .await;
        let qid = match queued {
            ToolOutcome::Ok { text } => text
                .strip_prefix("# job ")
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .to_string(),
            other => panic!("expected Started, got {other:?}"),
        };
        let waited = eng
            .call(
                "jobs",
                json!({ "action": "wait", "job_id": qid, "timeout_ms": 15000 }),
            )
            .await;
        assert!(
            matches!(waited, ToolOutcome::Ok { ref text } if text.contains("(failed)") && text.contains("SensitiveFileMaskingUnavailable")),
            "expected Landlock queued step 1 to fail runtime re-verification: {waited:?}"
        );

        // A denied job step must retire its target even if dispatch never reaches the shell.
        let denied = eng
            .call(
                "jobs",
                json!({
                    "action": "parallel",
                    "calls": [{
                        "tool": "run_command",
                        "arguments": {
                            "action": "session_command",
                            "session_id": s2.session_id,
                            "command": "echo should-not-run"
                        }
                    }]
                }),
            )
            .await;
        assert!(
            matches!(denied, ToolOutcome::Ok { ref text } if text.contains("SensitiveFileMaskingUnavailable") && !text.contains("should-not-run")),
            "{denied:?}"
        );
        assert!(crate::session::lookup(&eng.sessions, &s2.session_id).is_err());
        assert!(crate::session::lookup(&eng.sessions, &unrelated.session_id).is_ok());
        crate::session::terminate_all(&eng.sessions).await;

        fs::remove_file(ws_clean.0.join(".env")).unwrap();
        let job_ok = eng
            .call(
                "jobs",
                json!({
                    "action": "start",
                    "steps": [{ "kind": "exec", "program": "cat", "args": [".env.example"] }]
                }),
            )
            .await;
        let jid_ok = match job_ok {
            ToolOutcome::Ok { text } => text
                .strip_prefix("# job ")
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .to_string(),
            other => panic!("expected Started, got {other:?}"),
        };
        let waited_ok = eng
            .call(
                "jobs",
                json!({ "action": "wait", "job_id": jid_ok, "timeout_ms": 15000 }),
            )
            .await;
        assert!(
            matches!(waited_ok, ToolOutcome::Ok { ref text } if text.contains("(ok)") && text.contains("OK=1")),
            "expected recovered Landlock job to succeed: {waited_ok:?}"
        );
    }
}
