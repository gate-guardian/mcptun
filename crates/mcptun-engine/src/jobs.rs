#[cfg(test)]
mod persistence;
mod scopes;
use crate::{Mount, ToolError};
use mcptun_runtime::admission::MountQuotas;
use mcptun_runtime::jobs::{JobHost, JobRegistry};
use mcptun_runtime::receipts::ReceiptStore;
use std::sync::Arc;

use mcptun_runtime::{admission::DeviceRuntime, artifact::ArtifactStore};
use std::path::Path;
#[derive(Debug)]
pub(crate) struct MountJobs {
    scope_lease: Option<mcptun_workspace::FileLease>,
    pub(crate) jobs: Arc<JobRegistry>,
    pub(crate) receipts: Arc<ReceiptStore>,
    pub(crate) artifacts: Arc<ArtifactStore>,
    pub(crate) quotas: MountQuotas,
}

impl MountJobs {
    pub(crate) fn new() -> Self {
        Self {
            scope_lease: None,
            jobs: Arc::new(JobRegistry::new()),
            receipts: Arc::new(ReceiptStore::new(format!(
                "scope_{}",
                uuid::Uuid::new_v4().simple()
            ))),
            artifacts: Arc::new(ArtifactStore::default()),
            quotas: MountQuotas::new(Arc::new(DeviceRuntime::new())),
        }
    }
}
impl Mount {
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_receipt_limits(
        mut self,
        max_terminal: usize,
        ttl: std::time::Duration,
    ) -> Self {
        self.tasks.receipts = Arc::new(ReceiptStore::with_limits(
            self.tasks.receipts.scope_id().to_string(),
            max_terminal,
            ttl,
        ));
        self
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_job_retention(mut self, max_retained: usize) -> Self {
        self.tasks.jobs = Arc::new(JobRegistry::with_max_retained(max_retained));
        self
    }

    fn job_namespace(&self, workspace_id: &str) -> String {
        let namespace = self
            .workspaces
            .projects
            .mount_root()
            .job_namespace(workspace_id);
        if self.workspaces.projects.is_collection() {
            format!("{namespace}-{}", self.root_fingerprint())
        } else {
            namespace
        }
    }

    /// Enable job persistence under `<state_dir>/jobs/<sanitized_workspace_id>-<canonical_path_hash>/`:
    /// Snapshots are written at admission and completion. Unfinished jobs
    /// are marked unknown on the next boot.
    pub fn with_state_dir(
        mut self,
        state_dir: impl AsRef<Path>,
        workspace_id: &str,
    ) -> Result<Self, ToolError> {
        self.bind_state_owner_at(state_dir.as_ref(), workspace_id)?;
        let jobs = JobRegistry::open_dir(
            state_dir
                .as_ref()
                .join("jobs")
                .join(self.job_namespace(workspace_id)),
        )?;
        self.tasks.jobs = Arc::new(jobs);
        Ok(self)
    }

    /// A persisted scope may only be supplied after verifying its local authorization binding.
    pub fn with_scoped_state_dir(
        mut self,
        home: &Path,
        workspace_id: &str,
        restored_scope: Option<&str>,
    ) -> Result<Self, ToolError> {
        if let Some(id) = restored_scope {
            self.tasks.receipts = Arc::new(ReceiptStore::new(id.to_owned()));
        }
        let parent = home.join("scopes");
        let lease = scopes::open(&parent, self.scope_id(), restored_scope.is_some())?;
        let dir = parent
            .join(self.scope_id())
            .join("jobs")
            .join(self.job_namespace(workspace_id));
        self.tasks.jobs = Arc::new(JobRegistry::open_dir(dir)?);
        self.tasks.scope_lease = Some(lease);
        Ok(self)
    }

    /// Run only after every mount in a successful registration holds its lease.
    pub fn reclaim_inactive_histories(home: &Path) -> Result<(), ToolError> {
        scopes::sweep(&home.join("scopes"))?;
        Ok(())
    }
}
impl JobHost for Mount {
    fn registry(&self) -> &Arc<JobRegistry> {
        &self.tasks.jobs
    }
    fn quotas(&self) -> &MountQuotas {
        &self.tasks.quotas
    }
    fn receipts(&self) -> &Arc<ReceiptStore> {
        &self.tasks.receipts
    }
    fn check_live(&self) -> Result<(), ToolError> {
        self.check_root_live()
    }
    fn invalidated(&self) -> bool {
        self.is_root_replaced()
    }
    async fn drain_invalidated(&self) {
        let _ = self.perform_root_replacement().await;
    }
}
#[cfg(test)]
use mcptun_runtime::{jobs::*, report::Report};
#[cfg(test)]
use std::time::Duration;
#[cfg(test)]
async fn wait(
    jobs: &JobRegistry,
    job_id: &str,
    timeout_ms: Option<u64>,
) -> Result<JobSnapshot, ToolError> {
    let condition = WaitCondition {
        mode: WaitMode::All,
        wake_on: WakeOn::Done,
        wait_ms: timeout_ms.unwrap_or(WAIT_DEFAULT_MS),
    };
    observe(
        jobs,
        vec![JobTarget {
            job_id: job_id.into(),
            cursor: 0,
        }],
        None,
        Some(condition),
    )
    .await?;
    get(jobs, job_id)
}
#[cfg(test)]
pub(crate) async fn test_job(engine: &Arc<Mount>, result: Result<String, ToolError>) -> String {
    let spec = JobSpec {
        cwd: None,
        job_id: None,
        session_id: None,
        worktree_id: None,
        name: "test".into(),
        header: "test".into(),
        timeout: Duration::from_secs(10),
        wait_ms: Some(0),
        on_queued_abort: None,
        receipt: None,
    };
    let submission = submit(engine.clone(), spec, move |_| async move {
        result.map(Report::from)
    })
    .await
    .unwrap();
    let JobSubmission::Accepted(snapshot) = submission else {
        panic!("expected admission")
    };
    snapshot.job_id
}

#[cfg(test)]
mod tests;
