//! Bounded queue, execution lifecycle, receipt replay and observation.

mod listing;
mod observation;
mod persistence;
mod queue;
mod recovery;

use listing::Listing;
pub use listing::{JobListEntry, JobPage, ListStatus, list};
pub use observation::{
    JobTarget, Observation, ObservedJob, WaitCondition, WaitMode, WakeOn, WakeReason, observe,
};
pub use queue::{JobSpec, JobSubmission, new_job_id, submit};
pub use recovery::{Admission, RecoverReport, begin, recover};

use std::collections::{HashMap, HashSet};
use std::future::{Future, poll_fn};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mcptun_protocol::{ContentBlock, ToolErrorCode};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, Semaphore, oneshot};

use crate::ToolError;
use crate::admission::MountQuotas;
use crate::cancel::CancelFlag;
use crate::capbuf::CappedBuffer;
use crate::context::{EventEmitter, ExecutionContext};
use crate::events::{
    DEFAULT_WAIT_MAX_BYTES, EventGap, EventLog, JobEvent, MAX_WAIT_MAX_BYTES, StreamKind,
};
use crate::receipts::ReceiptStore;
use crate::receipts::{self, BeginOutcome, ReceiptJobHandle, ReceiptLeaderGuard, RecoverLookup};
use crate::report::{Outcome, Report};
use schemars::JsonSchema;

/// The host owns its authorization lifetime and selects the registry and quotas.
/// Drain only after releasing the runner guard, so invalidation cannot wait on itself.
pub trait JobHost: Send + Sync + 'static {
    fn registry(&self) -> &Arc<JobRegistry>;
    fn quotas(&self) -> &MountQuotas;
    fn receipts(&self) -> &Arc<ReceiptStore>;
    fn check_live(&self) -> Result<(), ToolError>;
    fn invalidated(&self) -> bool;
    fn drain_invalidated(&self) -> impl Future<Output = ()> + Send;
}

pub struct Cancellation {
    pub exit_code: Option<i32>,
    pub job_id: String,
    pub status: String,
    pub note: Option<&'static str>,
}

pub const MAX_RUNNING_JOBS: usize = 8;
const MAX_QUEUED_JOBS: usize = 32;
const MAX_JOBS_RETAINED: usize = 200;
const JOB_OUT_CAP: usize = 64 * 1024;
pub const JOB_DEFAULT_TIMEOUT_MS: u64 = 600_000;
pub const JOB_MAX_TIMEOUT_MS: u64 = 21_600_000;
pub const WAIT_DEFAULT_MS: u64 = 30_000;
const WAIT_MAX_MS: u64 = 300_000;

pub use crate::report::JobStatus;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobSnapshot {
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    pub job_id: String,
    pub status: JobStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_id: Option<String>,
    pub created_ms: u64,
    pub finished_ms: Option<u64>,
    pub outcome: Option<Outcome>,
    pub output: String,
    pub truncated: bool,
    pub error: Option<String>,
    #[serde(skip)]
    pub delivery: JobDelivery,
}

/// Bounded, mount-local content. A restart never restores stale output handles.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JobDelivery {
    pub facts: serde_json::Map<String, serde_json::Value>,
    pub blocks: Vec<ContentBlock>,
}

impl JobDelivery {
    pub fn append_to(self, report: &mut Report) {
        report.facts.extend(self.facts);
        report.attachments.extend(self.blocks);
    }
}

struct QueuedCleanup(Option<Box<dyn FnOnce() + Send>>);

impl std::fmt::Debug for QueuedCleanup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() { "Some(..)" } else { "None" })
    }
}

#[derive(Debug)]
struct Job {
    cwd: Option<String>,
    name: String,
    id: String,
    admit_seq: u64,
    session_id: Option<String>,
    worktree_id: Option<String>,
    status: JobStatus,
    cancel: CancelFlag,
    notify: Arc<Notify>,
    output: CappedBuffer,
    events: EventLog,
    outcome: Option<Outcome>,
    error: Option<String>,
    created_ms: u64,
    finished_ms: Option<u64>,
    /// An adapter or restored snapshot can already have dropped output.
    source_truncated: bool,
    delivery: JobDelivery,
    queued_cleanup: QueuedCleanup,
}

#[derive(Debug, Default)]
struct JobTable {
    // Only paginated lists retain summaries. A status transition cannot move a
    // row across pages, and cursors never keep execution resources alive.
    listings: std::collections::VecDeque<Listing>,
    jobs: HashMap<String, Arc<Mutex<Job>>>,
    next_admit_seq: u64,
    stopped: bool,
    active_runners: HashSet<String>,
}

#[derive(Debug)]
pub struct JobRegistry {
    table: Mutex<JobTable>,
    /// Bounds concurrently-running jobs; overflow waits (queued) until the
    /// admission cap rejects it.
    slots: Semaphore,
    max_retained: usize,
    /// `<state_dir>/jobs/<namespace>` once configured.
    dir: Option<PathBuf>,
    /// Wakes `wait_for_active_runners` whenever `active_runners` drops to zero.
    active_notify: Notify,
}

struct ActiveRunnerGuard {
    jobs: Arc<JobRegistry>,
    id: String,
}

impl Drop for ActiveRunnerGuard {
    fn drop(&mut self) {
        let mut table = self.jobs.table();
        table.active_runners.remove(&self.id);
        // Only the last writer may move a job into evictable history.
        if table.jobs.len() - table.active_runners.len() > self.jobs.max_retained
            && let Some(oldest) = table
                .jobs
                .iter()
                .filter(|(id, _)| !table.active_runners.contains(*id))
                .min_by_key(|(_, job)| {
                    let job = job
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    (job.created_ms, job.admit_seq)
                })
                .map(|(id, _)| id.clone())
        {
            table.jobs.remove(&oldest);
            if let Some(dir) = &self.jobs.dir
                && let Err(error) = persistence::remove_snapshot(dir, &oldest)
            {
                eprintln!("could not reclaim job {oldest}: {error}");
            }
        }
        if table.active_runners.is_empty() {
            self.jobs.active_notify.notify_waiters();
        }
    }
}

impl Default for JobRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl JobRegistry {
    pub fn new() -> Self {
        Self::with_max_retained(MAX_JOBS_RETAINED)
    }

    pub fn with_max_retained(max_retained: usize) -> Self {
        Self {
            table: Mutex::new(JobTable::default()),
            slots: Semaphore::new(MAX_RUNNING_JOBS),
            max_retained: max_retained.max(1),
            dir: None,
            active_notify: Notify::new(),
        }
    }

    #[cfg(feature = "test-support")]
    pub fn slots(&self) -> &Semaphore {
        &self.slots
    }
    #[cfg(feature = "test-support")]
    pub fn history_dir(&self) -> &std::path::Path {
        self.dir.as_deref().unwrap()
    }
    #[cfg(feature = "test-support")]
    pub fn emit(&self, id: &str, text: &str) -> u64 {
        let job = lookup(self, id).unwrap();
        let cursor = job.lock().unwrap().events.latest_seq();
        push_event(&job, StreamKind::Stdout, text);
        cursor
    }

    fn table(&self) -> std::sync::MutexGuard<'_, JobTable> {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg(feature = "test-support")]
    pub fn active_runner_count(&self) -> usize {
        self.table().active_runners.len()
    }

    fn admit(
        self: &Arc<Self>,
        id: String,
        job: Arc<Mutex<Job>>,
    ) -> Result<ActiveRunnerGuard, ToolError> {
        let mut table = self.table();
        if table.stopped {
            return Err(ToolError::Conflict(
                "workspace root was replaced; cannot accept new jobs".into(),
            ));
        }
        let limit = MAX_RUNNING_JOBS + MAX_QUEUED_JOBS;
        if table.active_runners.len() >= limit {
            return Err(ToolError::Busy(format!(
                "job queue is full (limit {limit}); wait for jobs to finish or cancel via jobs action=\"cancel\""
            )));
        }
        table.next_admit_seq += 1;
        if let Ok(mut j) = job.lock() {
            j.admit_seq = table.next_admit_seq;
        }
        table.jobs.insert(id.clone(), job);
        table.active_runners.insert(id.clone());
        Ok(ActiveRunnerGuard {
            jobs: Arc::clone(self),
            id,
        })
    }

    pub fn stop_admissions_and_cancel(&self, reason: &str) {
        let jobs_snapshot = {
            let mut table = self.table();
            if table.stopped {
                return;
            }
            table.stopped = true;
            table.jobs.values().cloned().collect::<Vec<_>>()
        };

        for job in jobs_snapshot {
            let mut j = match job.lock() {
                Ok(g) => g,
                Err(_) => continue,
            };
            if j.status.is_done() {
                continue;
            }
            j.cancel.cancel();
            if j.status == JobStatus::Queued {
                j.status = JobStatus::Cancelled;
                j.finished_ms = Some(now_ms());
                j.error = Some(format!("{reason} before job execution"));
                j.events.push(
                    StreamKind::System,
                    &format!("status=cancelled ({reason} before job execution)\n"),
                );
                let cleanup = j.queued_cleanup.0.take();
                drop(j);
                if let Some(cleanup) = cleanup {
                    cleanup();
                }
                notify(&job);
            }
        }
    }

    pub async fn wait_for_active_runners(&self) {
        loop {
            let notified = self.active_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.table().active_runners.is_empty() {
                return;
            }
            notified.await;
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn transcript(text: &str) -> CappedBuffer {
    let mut buffer = CappedBuffer::new(JOB_OUT_CAP);
    buffer.push(text.as_bytes());
    if !text.is_empty() && !text.ends_with('\n') {
        buffer.push(b"\n");
    }
    buffer
}

fn push_event(job: &Arc<Mutex<Job>>, stream: StreamKind, text: &str) {
    let wake = {
        let Ok(mut j) = job.lock() else {
            return;
        };
        j.events.push(stream, text)
    };
    if wake {
        notify(job);
    }
}

fn notify(job: &Arc<Mutex<Job>>) {
    if let Ok(j) = job.lock() {
        j.notify.notify_waiters();
    }
}

fn snapshot(job: &Arc<Mutex<Job>>) -> Result<JobSnapshot, ToolError> {
    let j = job
        .lock()
        .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
    let output = j.output.render_string();
    let truncated = j.output.is_truncated();
    Ok(JobSnapshot {
        name: j.name.clone(),
        cwd: j.cwd.clone(),
        job_id: j.id.clone(),
        status: j.status,
        session_id: j.session_id.clone(),
        worktree_id: j.worktree_id.clone(),
        created_ms: j.created_ms,
        finished_ms: j.finished_ms,
        outcome: j.outcome.clone(),
        output,
        truncated: truncated || j.source_truncated,
        error: j.error.clone(),
        delivery: j.delivery.clone(),
    })
}

fn lookup(jobs: &JobRegistry, job_id: &str) -> Result<Arc<Mutex<Job>>, ToolError> {
    jobs.table().jobs.get(job_id).cloned().ok_or_else(|| {
        ToolError::InvalidInput(format!(
            "unknown job '{job_id}'; list active jobs via jobs action=\"list\""
        ))
    })
}

pub fn get(jobs: &JobRegistry, job_id: &str) -> Result<JobSnapshot, ToolError> {
    snapshot(&lookup(jobs, job_id)?)
}

pub async fn cancel(
    jobs: &JobRegistry,
    job_id: &str,
    wait_ms: u64,
) -> Result<Cancellation, ToolError> {
    if wait_ms > WAIT_MAX_MS {
        return Err(ToolError::InvalidInput(format!(
            "wait_ms must be 0..={WAIT_MAX_MS}"
        )));
    }
    let job = lookup(jobs, job_id)?;
    let (initial, cleanup) = {
        let mut j = job
            .lock()
            .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
        let initial = j.status;
        if !initial.is_done() {
            j.cancel.cancel();
        }
        let cleanup = match initial {
            JobStatus::Queued => {
                j.status = JobStatus::Cancelled;
                j.finished_ms = Some(now_ms());
                j.error = Some("job cancelled while queued".into());
                j.events.push(
                    StreamKind::System,
                    "status=cancelled (job cancelled while queued)\n",
                );
                j.queued_cleanup.0.take()
            }
            JobStatus::Running => {
                j.status = JobStatus::Cancelling;
                j.events.push(StreamKind::System, "status=cancelling\n");
                None
            }
            _ => None,
        };
        (initial, cleanup)
    };
    if let Some(cleanup) = cleanup {
        cleanup();
    }
    if matches!(initial, JobStatus::Queued | JobStatus::Running) {
        notify(&job);
    }
    if wait_ms > 0 && matches!(initial, JobStatus::Running | JobStatus::Cancelling) {
        observation::wait_until_done(&job, wait_ms).await?;
    }
    let j = job
        .lock()
        .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
    Ok(Cancellation {
        job_id: j.id.clone(),
        status: j.status.as_str().to_string(),
        exit_code: j.outcome.as_ref().and_then(Outcome::exit_code),
        note: initial.is_done().then_some("job already finished"),
    })
}
