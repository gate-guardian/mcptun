//! Background job runtime behind the `jobs` tool.
//!
//! A job is an ordered plan of steps — sandboxed exec steps and/or workspace
//! tool calls — running under a global deadline and a cooperative cancel
//! flag. Output from every step lands in one shared head+tail
//! [`CappedBuffer`] so a job's transcript is bounded regardless of runtime.

mod persistence;
pub(crate) mod scopes;

use std::collections::{HashMap, HashSet};
use std::future::{Future, poll_fn};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mcptun_protocol::{ContentBlock, ToolErrorCode};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, Semaphore, oneshot};

use crate::ToolError;
use crate::WorkspaceEngine;
use crate::runtime::cancel::CancelFlag;
use crate::runtime::capbuf::CappedBuffer;
use crate::runtime::context::{EventEmitter, ExecutionContext};
use crate::runtime::events::{
    DEFAULT_WAIT_MAX_BYTES, EventGap, EventLog, JobEvent, MAX_WAIT_MAX_BYTES, StreamKind,
};
use crate::runtime::receipts::{
    self, BeginOutcome, ReceiptJobHandle, ReceiptLeaderGuard, RecoverLookup,
};
use crate::runtime::report::{Outcome as StepOutcome, Report};
use crate::sandbox::exec::{self, ExecArgs, run_sandboxed_in_context, validate_exec_args};
use crate::tools::jobs::{JobStep, JobTarget, JobToolCall, JobsArgs, JobsOutput, WaitMode, WakeOn};

const MAX_STEPS: usize = 32;
const MAX_PARALLEL_CALLS: usize = 64;
const MAX_RUNNING_JOBS: usize = 8;
const MAX_QUEUED_JOBS: usize = 32;
const MAX_JOBS_RETAINED: usize = 200;
const JOB_OUT_CAP: usize = 64 * 1024;
pub(crate) const JOB_DEFAULT_TIMEOUT_MS: u64 = 600_000;
pub(crate) const JOB_MAX_TIMEOUT_MS: u64 = 21_600_000;
const WAIT_DEFAULT_MS: u64 = 30_000;
const WAIT_MAX_MS: u64 = 300_000;

pub(crate) use mcptun_runtime::report::{JobStatus, StepKind, StepResult};

enum JobMode {
    Serial { continue_on_error: bool },
    Parallel,
}

impl JobStep {
    fn kind(&self) -> StepKind {
        match self {
            Self::Exec { .. } => StepKind::Exec,
            Self::Tool { .. } => StepKind::Tool,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct JobSnapshot {
    pub job_id: String,
    pub status: JobStatus,
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_id: Option<String>,
    pub created_ms: u64,
    pub finished_ms: Option<u64>,
    pub step_results: Vec<StepResult>,
    pub output: String,
    pub truncated: bool,
    pub error: Option<String>,
    #[serde(skip)]
    pub delivery: JobDelivery,
}

/// Bounded, mount-local content. A restart never restores stale artifact handles.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct JobDelivery {
    pub facts: serde_json::Map<String, serde_json::Value>,
    pub blocks: Vec<ContentBlock>,
}

impl JobDelivery {
    pub fn append_to(self, report: &mut Report) {
        report.facts.extend(self.facts);
        report.attachments.extend(self.blocks);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JobListEntry {
    pub job_id: String,
    pub status: JobStatus,
    pub group: Option<String>,
    pub created_ms: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WakeReason {
    Done,
    StatusChanged,
    Output,
    Gap,
    Timeout,
}

impl WakeReason {
    #[must_use]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::StatusChanged => "status_changed",
            Self::Output => "output",
            Self::Gap => "gap",
            Self::Timeout => "timeout",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObservedJob {
    pub job_id: String,
    pub status: JobStatus,
    pub group: Option<String>,
    pub elapsed_ms: Option<u64>,
    pub session_id: Option<String>,
    pub worktree_id: Option<String>,
    pub truncated: bool,
    pub delivery: JobDelivery,
    pub next_cursor: u64,
    pub latest_cursor: u64,
    pub has_more: bool,
    pub required_bytes: Option<usize>,
    pub gap: Option<EventGap>,
    pub events: Vec<JobEvent>,
    pub step_results: Vec<StepResult>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Observation {
    pub wake: Option<(WakeReason, WaitMode)>,
    pub jobs: Vec<ObservedJob>,
}

pub(crate) type RecoverStatus = JobStatus;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecoverReport {
    pub direct_facts: Option<serde_json::Map<String, serde_json::Value>>,
    pub request_key: String,
    pub status: RecoverStatus,
    pub tool: Option<String>,
    pub action: Option<String>,
    pub job_id: Option<String>,
    pub session_id: Option<String>,
    pub worktree_id: Option<String>,
    pub latest_cursor: Option<u64>,
    pub error_code: Option<ToolErrorCode>,
    pub error: Option<String>,
    pub summary: Option<String>,
    pub truncated: bool,
    pub history_expired: bool,
}

struct QueuedCleanup(Option<Box<dyn FnOnce() + Send>>);

impl std::fmt::Debug for QueuedCleanup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() { "Some(..)" } else { "None" })
    }
}

#[derive(Debug)]
struct Job {
    id: String,
    admit_seq: u64,
    group: Option<String>,
    session_id: Option<String>,
    worktree_id: Option<String>,
    status: JobStatus,
    cancel: CancelFlag,
    notify: Arc<Notify>,
    output: Arc<Mutex<CappedBuffer>>,
    events: EventLog,
    step_results: Vec<StepResult>,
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
    jobs: HashMap<String, Arc<Mutex<Job>>>,
    next_admit_seq: u64,
    stopped: bool,
    active_runners: HashSet<String>,
}

#[derive(Debug)]
pub(crate) struct Jobs {
    table: Mutex<JobTable>,
    /// Bounds concurrently-running jobs; overflow waits (queued) until the
    /// admission cap rejects it.
    slots: Semaphore,
    max_retained: usize,
    /// `<state_dir>/jobs/<namespace>` once configured.
    dir: Option<PathBuf>,
    _scope_lease: Option<scopes::ScopeLease>,
    /// Wakes `wait_for_active_runners` whenever `active_runners` drops to zero.
    active_notify: Notify,
}

struct ActiveRunnerGuard {
    jobs: Arc<Jobs>,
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

impl Default for Jobs {
    fn default() -> Self {
        Self::new()
    }
}

impl Jobs {
    pub(crate) fn new() -> Self {
        Self::with_max_retained(MAX_JOBS_RETAINED)
    }

    pub(crate) fn with_max_retained(max_retained: usize) -> Self {
        Self {
            table: Mutex::new(JobTable::default()),
            slots: Semaphore::new(MAX_RUNNING_JOBS),
            max_retained: max_retained.max(1),
            dir: None,
            _scope_lease: None,
            active_notify: Notify::new(),
        }
    }

    pub(crate) fn open_scoped(
        parent: &std::path::Path,
        id: &str,
        namespace: &str,
        restore: bool,
    ) -> Result<Self, ToolError> {
        let lease = scopes::open(parent, id, restore)?;
        let mut jobs = Self::open_dir(parent.join(id).join("jobs").join(namespace))?;
        jobs._scope_lease = Some(lease);
        Ok(jobs)
    }

    fn table(&self) -> std::sync::MutexGuard<'_, JobTable> {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn active_runner_count(&self) -> usize {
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

    pub(crate) fn stop_admissions_and_cancel(&self, reason: &str) {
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
                    None,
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

    pub(crate) async fn wait_for_active_runners(&self) {
        loop {
            let notified = self.active_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active_runner_count() == 0 {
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

fn push_out(output: &Mutex<CappedBuffer>, text: &str) {
    if let Ok(mut buf) = output.lock() {
        buf.push(text.as_bytes());
        if !text.ends_with('\n') {
            buf.push(b"\n");
        }
    }
}

fn push_event(job: &Arc<Mutex<Job>>, step: Option<usize>, stream: StreamKind, text: &str) {
    let wake = {
        let Ok(mut j) = job.lock() else {
            return;
        };
        j.events.push(step, stream, text)
    };
    if wake {
        notify(job);
    }
}

fn make_step_emitter(job: &Arc<Mutex<Job>>, step: Option<usize>) -> EventEmitter {
    let job = Arc::clone(job);
    EventEmitter::new(move |stream, text| {
        push_event(&job, step, stream, text);
    })
}

pub(crate) fn new_job_id() -> String {
    format!("job_{}", uuid::Uuid::new_v4().simple())
}

pub(crate) enum JobSubmission<T> {
    Accepted(JobSnapshot),
    Completed { job_id: String, output: T },
    Failed { job_id: String, error: ToolError },
}

pub(crate) struct SingleJobSpec {
    pub job_id: Option<String>,
    pub session_id: Option<String>,
    pub worktree_id: Option<String>,
    pub kind: StepKind,
    pub header: String,
    pub timeout: Duration,
    pub wait_ms: Option<u64>,
    pub on_queued_abort: Option<Box<dyn FnOnce() + Send>>,
    pub receipt: Option<ReceiptLeaderGuard>,
}

struct AdmitSpec {
    job_id: Option<String>,
    group: Option<String>,
    session_id: Option<String>,
    worktree_id: Option<String>,
    timeout: Duration,
    on_queued_abort: Option<Box<dyn FnOnce() + Send>>,
    receipt: Option<ReceiptLeaderGuard>,
}

enum ExecutionOutcome {
    Finished {
        status: JobStatus,
        error: Option<String>,
    },
    Failed(ToolError),
}

fn admit_and_spawn<RunFn, RunFut, AbortFn, DoneFn>(
    engine: Arc<WorkspaceEngine>,
    spec: AdmitSpec,
    on_run: RunFn,
    on_queued_abort: AbortFn,
    on_finished: DoneFn,
) -> Result<Arc<Mutex<Job>>, ToolError>
where
    RunFn: FnOnce(Arc<WorkspaceEngine>, Arc<Mutex<Job>>, CancelFlag, Instant) -> RunFut
        + Send
        + 'static,
    RunFut: Future<Output = ExecutionOutcome> + Send + 'static,
    AbortFn: FnOnce(bool) + Send + 'static,
    DoneFn: FnOnce(ExecutionOutcome) + Send + 'static,
{
    engine.check_root_live()?;
    if spec.group.as_ref().is_some_and(|group| group.len() > 256) {
        return Err(ToolError::InvalidInput("group exceeds 256 bytes".into()));
    }
    let id = spec.job_id.unwrap_or_else(new_job_id);
    let deadline = Instant::now() + spec.timeout;
    let mut events = EventLog::new();
    events.push(None, StreamKind::System, "status=queued\n");
    let job = Arc::new(Mutex::new(Job {
        id: id.clone(),
        admit_seq: 0,
        group: spec.group,
        session_id: spec.session_id.clone(),
        worktree_id: spec.worktree_id.clone(),
        status: JobStatus::Queued,
        cancel: CancelFlag::new(),
        notify: Arc::new(Notify::new()),
        output: Arc::new(Mutex::new(CappedBuffer::new(JOB_OUT_CAP))),
        events,
        step_results: Vec::new(),
        error: None,
        created_ms: now_ms(),
        finished_ms: None,
        source_truncated: false,
        delivery: Default::default(),
        queued_cleanup: QueuedCleanup(spec.on_queued_abort),
    }));
    let runner_guard = engine.jobs.admit(id.clone(), Arc::clone(&job))?;
    let receipt_handle: Option<ReceiptJobHandle> = spec
        .receipt
        .map(|guard| guard.attach_job(id.clone(), spec.session_id, spec.worktree_id));
    runner_guard.persist(&job);

    let job_bg = Arc::clone(&job);
    tokio::spawn(async move {
        let cancel = job_bg.lock().unwrap().cancel.clone();

        // Both single-step submissions and multi-step plans consume one job slot.
        // Queue time counts against the job deadline, not the foreground wait budget.
        let permit = tokio::select! {
            biased;
            _ = cancel.notified() => None,
            _ = tokio::time::sleep_until(deadline.into()) => None,
            res = engine.jobs.slots.acquire() => res.ok(),
        };

        let queued_abort = {
            let mut j = job_bg.lock().unwrap();
            if permit.is_none() || j.cancel.is_cancelled() || Instant::now() >= deadline {
                if !j.status.is_done() {
                    let (status, message) = if j.cancel.is_cancelled() {
                        (JobStatus::Cancelled, "job cancelled while queued")
                    } else {
                        (JobStatus::Timeout, "job exceeded its deadline while queued")
                    };
                    j.status = status;
                    j.error = Some(message.into());
                    j.finished_ms = Some(now_ms());
                    j.events.push(
                        None,
                        StreamKind::System,
                        &format!("status={} ({message})\n", status.as_str()),
                    );
                }
                let cleanup = j.queued_cleanup.0.take();
                let term = (j.status, j.error.clone());
                Some((cleanup, term))
            } else {
                j.queued_cleanup.0 = None;
                j.status = JobStatus::Running;
                j.events.push(None, StreamKind::System, "status=running\n");
                None
            }
        };
        if let Some((cleanup, (q_status, q_error))) = queued_abort {
            if let Some(cleanup) = cleanup {
                cleanup();
            }
            drop(on_run);
            drop(on_finished);
            runner_guard.persist(&job_bg);
            drop(runner_guard);
            let root_replaced = engine.is_root_replaced();
            if root_replaced {
                let _ = engine.perform_root_replacement().await;
            }
            if let Some(handle) = receipt_handle {
                if root_replaced {
                    let err = ToolError::Conflict(
                        "workspace root was replaced; re-register workspace".into(),
                    )
                    .with_job_id(&id);
                    handle.finish_err(&err);
                } else {
                    handle.finish_job(q_status, q_error, "", None);
                }
            }
            on_queued_abort(root_replaced);
            notify(&job_bg);
            return;
        }
        notify(&job_bg);

        let exec = on_run(Arc::clone(&engine), Arc::clone(&job_bg), cancel, deadline).await;
        let (final_status, final_error, summary_text) = {
            let mut j = job_bg.lock().unwrap();
            if !j.status.is_done() {
                let (status, error) = match &exec {
                    ExecutionOutcome::Failed(err) => (JobStatus::Failed, Some(err.to_string())),
                    ExecutionOutcome::Finished { .. } if engine.is_root_replaced() => (
                        JobStatus::Failed,
                        Some("workspace root was replaced; re-register workspace".into()),
                    ),
                    ExecutionOutcome::Finished { status, error } => (*status, error.clone()),
                };
                j.status = status;
                j.error = error;
                j.finished_ms = Some(now_ms());
                let detail = j
                    .error
                    .as_deref()
                    .map(|e| format!(" ({e})"))
                    .unwrap_or_default();
                j.events.push(
                    None,
                    StreamKind::System,
                    &format!("status={}{detail}\n", status.as_str()),
                );
            }
            let summary = j
                .output
                .lock()
                .map(|b| b.render_string())
                .unwrap_or_default();
            (j.status, j.error.clone(), summary)
        };
        drop(permit);
        runner_guard.persist(&job_bg);
        drop(runner_guard);
        if engine.is_root_replaced() {
            // Archiving waits for all runners, including this one.
            let _ = engine.perform_root_replacement().await;
        }
        if let Some(handle) = receipt_handle {
            match &exec {
                ExecutionOutcome::Failed(err) => {
                    let tagged = ToolError::from_error_ref(err).with_job_id(&id);
                    handle.finish_err(&tagged);
                }
                ExecutionOutcome::Finished { .. } => {
                    let job = job_bg.lock().unwrap();
                    handle.finish_job(
                        final_status,
                        final_error,
                        &summary_text,
                        job.step_results.first(),
                    );
                }
            }
        }
        on_finished(exec);
        notify(&job_bg);
    });

    Ok(job)
}

enum SingleJobResult<T> {
    Completed(T),
    Failed(ToolError),
    AbortedWhileQueued,
}

pub(crate) async fn submit_single_job<T, F, Fut>(
    engine: Arc<WorkspaceEngine>,
    spec: SingleJobSpec,
    task: F,
) -> Result<JobSubmission<T>, ToolError>
where
    T: Send + 'static,
    F: FnOnce(ExecutionContext) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(T, Report), ToolError>> + Send + 'static,
{
    let SingleJobSpec {
        job_id,
        session_id,
        worktree_id,
        kind,
        header,
        timeout,
        wait_ms,
        on_queued_abort,
        receipt,
    } = spec;

    let (done_tx, done_rx) = oneshot::channel::<SingleJobResult<T>>();
    let result_slot: Arc<Mutex<Option<T>>> = Arc::new(Mutex::new(None));
    let result_tx = Arc::clone(&result_slot);
    let sender = Arc::new(Mutex::new(Some(done_tx)));
    let sender_abort = Arc::clone(&sender);

    let job = admit_and_spawn(
        Arc::clone(&engine),
        AdmitSpec {
            job_id,
            group: None,
            session_id,
            worktree_id,
            timeout,
            on_queued_abort,
            receipt,
        },
        move |_engine_bg, job_bg, cancel, deadline| async move {
            let (id_bg, output) = {
                let j = job_bg.lock().unwrap();
                (j.id.clone(), Arc::clone(&j.output))
            };
            if !header.is_empty() {
                push_out(&output, &header);
                push_event(&job_bg, Some(0), StreamKind::System, &format!("{header}\n"));
            }
            let emitter = make_step_emitter(&job_bg, Some(0));
            let ctx = ExecutionContext::for_job_step(id_bg, cancel, deadline)
                .with_output_emitter(emitter.clone());
            match task(ctx).await {
                Ok((val, report)) => {
                    if let Ok(mut buf) = output.lock() {
                        *buf = CappedBuffer::new(JOB_OUT_CAP);
                        if !report.text.is_empty() {
                            buf.push(report.text.as_bytes());
                            if !report.text.ends_with('\n') {
                                buf.push(b"\n");
                            }
                        }
                    }
                    if !emitter.has_streamed_output() {
                        let body = report
                            .text
                            .strip_prefix(&header)
                            .and_then(|text| text.strip_prefix('\n'))
                            .unwrap_or(&report.text);
                        push_event(&job_bg, Some(0), StreamKind::Combined, body);
                    }
                    let step = StepResult {
                        index: 0,
                        kind,
                        outcome: report.outcome.clone(),
                        evidence: report.evidence,
                    };
                    let (status, error) = match &report.outcome {
                        StepOutcome::Ok { .. } => (JobStatus::Ok, None),
                        StepOutcome::Error { .. } | StepOutcome::Signaled => {
                            (JobStatus::Failed, None)
                        }
                        StepOutcome::Cancelled => {
                            (JobStatus::Cancelled, Some("job cancelled".into()))
                        }
                        StepOutcome::Timeout if Instant::now() >= deadline => {
                            (JobStatus::Timeout, Some("job exceeded its deadline".into()))
                        }
                        StepOutcome::Timeout => (JobStatus::Timeout, None),
                        StepOutcome::Unknown { error } => (JobStatus::Unknown, Some(error.clone())),
                    };
                    {
                        let mut job = job_bg.lock().unwrap();
                        job.source_truncated =
                            report.facts.get("truncated").and_then(|v| v.as_bool()) == Some(true);
                        job.step_results.push(step);
                        job.delivery = JobDelivery {
                            facts: report.facts,
                            blocks: report.attachments,
                        };
                    }
                    *result_tx.lock().unwrap() = Some(val);
                    ExecutionOutcome::Finished { status, error }
                }
                Err(err) => {
                    let step = StepResult {
                        index: 0,
                        kind,
                        outcome: StepOutcome::from(ToolError::from_error_ref(&err)),
                        evidence: None,
                    };
                    let msg = err.to_string();
                    push_out(&output, &msg);
                    push_event(&job_bg, Some(0), StreamKind::System, &format!("{msg}\n"));
                    job_bg.lock().unwrap().step_results.push(step);
                    ExecutionOutcome::Failed(err)
                }
            }
        },
        move |root_replaced| {
            if let Some(tx) = sender_abort.lock().unwrap().take() {
                let payload = if root_replaced {
                    SingleJobResult::Failed(ToolError::Conflict(
                        "workspace root was replaced; re-register workspace".into(),
                    ))
                } else {
                    SingleJobResult::AbortedWhileQueued
                };
                let _ = tx.send(payload);
            }
        },
        move |exec| {
            if let Some(tx) = sender.lock().unwrap().take() {
                let payload = match exec {
                    ExecutionOutcome::Finished { .. } => {
                        SingleJobResult::Completed(result_slot.lock().unwrap().take().unwrap())
                    }
                    ExecutionOutcome::Failed(err) => SingleJobResult::Failed(err),
                };
                let _ = tx.send(payload);
            }
        },
    )?;

    let id = job.lock().unwrap().id.clone();
    if wait_ms == Some(0) {
        return Ok(JobSubmission::Accepted(snapshot(&job)?));
    }
    let Some(_wait_permit) = engine.quotas.try_acquire_wait() else {
        return Ok(JobSubmission::Accepted(snapshot(&job)?));
    };
    let wait_dur = Duration::from_millis(wait_ms.unwrap_or(WAIT_DEFAULT_MS).min(WAIT_MAX_MS));
    match tokio::time::timeout(wait_dur, done_rx).await {
        Ok(Ok(SingleJobResult::Completed(output))) => {
            Ok(JobSubmission::Completed { job_id: id, output })
        }
        Ok(Ok(SingleJobResult::Failed(error))) => Ok(JobSubmission::Failed { job_id: id, error }),
        Ok(Ok(SingleJobResult::AbortedWhileQueued)) | Ok(Err(_)) | Err(_) => {
            Ok(JobSubmission::Accepted(snapshot(&job)?))
        }
    }
}

pub(crate) enum SingleAdmission {
    Leader(ReceiptLeaderGuard),
    Accepted(JobSnapshot),
    Replayed(Report),
}

/// Reattaching waits on the original receipt, including its error code. It
/// consumes the same wait quota and deadline as a first submission.
pub(crate) async fn begin_single(
    engine: &WorkspaceEngine,
    raw_key: &str,
    tool: &str,
    action: &str,
    params: &serde_json::Value,
    wait_ms: Option<u64>,
) -> Result<SingleAdmission, ToolError> {
    let key = receipts::validate_request_key(raw_key)?;
    let digest = receipts::canonical_digest(tool, Some(action), params)?;
    match receipts::begin_or_wait(&engine.receipts, &key, tool, Some(action), &digest).await? {
        BeginOutcome::Leader(guard) => Ok(SingleAdmission::Leader(guard)),
        BeginOutcome::Terminal(term) => replay_single(engine, *term),
        BeginOutcome::AttachedJob { job_id } => {
            let job = lookup(&engine.jobs, &job_id).ok();
            let wait = wait_ms.unwrap_or(WAIT_DEFAULT_MS).min(WAIT_MAX_MS);
            let permit = (wait > 0)
                .then(|| engine.quotas.try_acquire_wait())
                .flatten();
            let timeout = if permit.is_some() {
                Duration::from_millis(wait)
            } else {
                Duration::ZERO
            };
            if let Some(term) =
                receipts::wait_for_terminal(&engine.receipts, &key, &job_id, timeout).await
            {
                return replay_single(engine, term);
            }
            let job = job.ok_or_else(|| {
                ToolError::InvalidInput(format!(
                    "history for job '{job_id}' expired; check jobs action=\"recover\""
                ))
            })?;
            snapshot(&job).map(SingleAdmission::Accepted)
        }
    }
}

fn replay_single(
    engine: &WorkspaceEngine,
    term: receipts::ReceiptTerminal,
) -> Result<SingleAdmission, ToolError> {
    let job = term
        .job_id
        .as_ref()
        .and_then(|id| lookup(&engine.jobs, id).ok());
    let mut report = term.replay_report()?;
    if let Some(job) = job {
        job.lock().unwrap().delivery.clone().append_to(&mut report);
    } else if report.facts.contains_key("job_id") {
        report.facts.insert("history_expired".into(), true.into());
    }
    Ok(SingleAdmission::Replayed(report))
}

async fn wait_for_existing_single_job(
    engine: &WorkspaceEngine,
    job_id: &str,
    wait_ms: Option<u64>,
) -> Result<Option<JobSnapshot>, ToolError> {
    let Ok(job) = lookup(&engine.jobs, job_id) else {
        return Ok(None);
    };
    if wait_ms == Some(0) {
        return snapshot(&job).map(Some);
    }
    let Some(_wait_permit) = engine.quotas.try_acquire_wait() else {
        return snapshot(&job).map(Some);
    };
    let wait_dur = Duration::from_millis(wait_ms.unwrap_or(WAIT_DEFAULT_MS).min(WAIT_MAX_MS));
    wait_for_snapshot(&job, wait_dur).await.map(Some)
}

pub(crate) async fn dispatch(
    engine: Arc<WorkspaceEngine>,
    args: JobsArgs,
) -> Result<JobsOutput, ToolError> {
    engine.jobs_access().authorize(&args)?;
    match args {
        JobsArgs::ReadArtifact {
            artifact_id,
            offset,
            max_bytes,
            thumbnail,
        } => {
            let limit = max_bytes.unwrap_or(mcptun_runtime::artifact::MAX_ARTIFACT_READ_BYTES);
            tokio::task::spawn_blocking(move || {
                engine.check_root_live()?;
                engine
                    .artifacts
                    .read(&artifact_id, offset, limit, thumbnail)
                    .map(JobsOutput::Artifact)
            })
            .await
            .map_err(|_| ToolError::Internal("artifact reader stopped".into()))?
        }
        JobsArgs::Recover { request_key } => recover(&engine, &request_key),
        JobsArgs::Start {
            steps,
            group,
            timeout_ms,
            continue_on_error,
            request_key,
        } => {
            start_with_key(
                engine,
                steps,
                group,
                timeout_ms,
                continue_on_error,
                request_key.as_deref(),
            )
            .await
        }
        JobsArgs::Wait {
            targets,
            mode,
            wake_on,
            wait_ms,
            max_bytes,
        } => {
            let wait = WaitCondition {
                mode,
                wake_on,
                wait_ms: wait_ms.unwrap_or(WAIT_DEFAULT_MS),
            };
            observe(&engine.jobs, targets, max_bytes, Some(wait)).await
        }
        JobsArgs::Get { targets, max_bytes } => {
            observe(&engine.jobs, targets, max_bytes, None).await
        }
        JobsArgs::List { group } => list(&engine.jobs, group.as_deref()),
        JobsArgs::Cancel { job_id } => cancel(&engine.jobs, &job_id),
        JobsArgs::Parallel {
            calls,
            timeout_ms,
            request_key,
        } => parallel_with_key(engine, calls, timeout_ms, request_key.as_deref()).await,
    }
}

#[cfg(test)]
fn start(
    engine: Arc<WorkspaceEngine>,
    steps: Vec<JobStep>,
    group: Option<String>,
    timeout_ms: Option<u64>,
    continue_on_error: bool,
) -> Result<JobsOutput, ToolError> {
    if steps.is_empty() {
        return Err(ToolError::InvalidInput("steps must not be empty".into()));
    }
    if steps.len() > MAX_STEPS {
        return Err(ToolError::InvalidInput(format!(
            "steps exceeds limit ({MAX_STEPS})"
        )));
    }
    let timeout = timeout_ms
        .unwrap_or(JOB_DEFAULT_TIMEOUT_MS)
        .clamp(1_000, JOB_MAX_TIMEOUT_MS);
    let job = enqueue(
        engine,
        JobMode::Serial { continue_on_error },
        steps,
        group,
        timeout,
        None,
    )?;
    let j = job.lock().unwrap();
    Ok(JobsOutput::Started {
        job_id: j.id.clone(),
        status: j.status,
    })
}

fn plan_identity(
    engine: &WorkspaceEngine,
    steps: &[JobStep],
) -> Result<Vec<serde_json::Value>, ToolError> {
    use serde_json::json;
    steps
        .iter()
        .map(|step| {
            Ok(match step {
                JobStep::Exec {
                    program,
                    args,
                    cwd,
                    timeout_ms,
                    allowed_exit_codes,
                } => json!({
                    "kind": "exec",
                    "program": program,
                    "args": args,
                    "cwd": cwd.as_deref().unwrap_or("."),
                    "timeout_ms": exec::effective_timeout_ms(*timeout_ms),
                    "allowed_exit_codes": allowed_exit_codes,
                }),
                JobStep::Tool { tool, arguments } => json!({
                    "kind": "tool", "tool": tool,
                    "arguments": engine.registry.job_identity(tool, arguments)?,
                }),
            })
        })
        .collect()
}

async fn start_with_key(
    engine: Arc<WorkspaceEngine>,
    steps: Vec<JobStep>,
    group: Option<String>,
    timeout_ms: Option<u64>,
    continue_on_error: bool,
    request_key: Option<&str>,
) -> Result<JobsOutput, ToolError> {
    engine.check_root_live()?;
    if steps.is_empty() {
        return Err(ToolError::InvalidInput("steps must not be empty".into()));
    }
    if steps.len() > MAX_STEPS {
        return Err(ToolError::InvalidInput(format!(
            "steps exceeds limit ({MAX_STEPS})"
        )));
    }
    for step in &steps {
        if let JobStep::Tool { tool, .. } = step {
            engine.registry.check_job_step_allowed(tool)?;
        }
    }
    let timeout = timeout_ms
        .unwrap_or(JOB_DEFAULT_TIMEOUT_MS)
        .clamp(1_000, JOB_MAX_TIMEOUT_MS);

    let receipt = if let Some(raw_key) = request_key {
        let key = receipts::validate_request_key(raw_key)?;
        let digest = receipts::canonical_digest(
            "jobs",
            Some("start"),
            &serde_json::json!({
                "steps": plan_identity(&engine, &steps)?,
                "group": &group,
                "timeout_ms": timeout,
                "continue_on_error": continue_on_error,
            }),
        )?;
        match receipts::begin_or_wait(&engine.receipts, &key, "jobs", Some("start"), &digest)
            .await?
        {
            BeginOutcome::Leader(guard) => Some(guard),
            BeginOutcome::AttachedJob { job_id } => {
                let status = lookup(&engine.jobs, &job_id)
                    .and_then(|j| snapshot(&j))
                    .map_or(JobStatus::Running, |s| s.status);
                return Ok(JobsOutput::Started { job_id, status });
            }
            BeginOutcome::Terminal(term) => {
                let job_id = term.job_id.ok_or_else(|| {
                    ToolError::Internal("missing job ID for jobs start receipt".into())
                })?;
                return Ok(JobsOutput::Started {
                    job_id,
                    status: term.outcome.status,
                });
            }
        }
    } else {
        None
    };

    let job = enqueue(
        engine,
        JobMode::Serial { continue_on_error },
        steps,
        group,
        timeout,
        receipt,
    )?;
    let j = job.lock().unwrap();
    Ok(JobsOutput::Started {
        job_id: j.id.clone(),
        status: j.status,
    })
}

fn enqueue(
    engine: Arc<WorkspaceEngine>,
    mode: JobMode,
    steps: Vec<JobStep>,
    group: Option<String>,
    timeout_ms: u64,
    receipt: Option<ReceiptLeaderGuard>,
) -> Result<Arc<Mutex<Job>>, ToolError> {
    for step in &steps {
        if let JobStep::Tool { tool, .. } = step {
            engine.registry.check_job_step_allowed(tool)?;
        }
    }

    admit_and_spawn(
        engine,
        AdmitSpec {
            job_id: None,
            group,
            session_id: None,
            worktree_id: None,
            timeout: Duration::from_millis(timeout_ms),
            on_queued_abort: None,
            receipt,
        },
        move |engine_bg, job_bg, cancel, deadline| async move {
            match run_steps(&engine_bg, &job_bg, mode, steps, &cancel, deadline).await {
                Err(err) => ExecutionOutcome::Failed(err),
                Ok(JobStatus::Cancelled) => ExecutionOutcome::Finished {
                    status: JobStatus::Cancelled,
                    error: Some("job cancelled".into()),
                },
                // An individual step can time out while the plan still has time left.
                Ok(JobStatus::Timeout) if Instant::now() >= deadline => {
                    ExecutionOutcome::Finished {
                        status: JobStatus::Timeout,
                        error: Some("job exceeded its deadline".into()),
                    }
                }
                Ok(status) => ExecutionOutcome::Finished {
                    status,
                    error: None,
                },
            }
        },
        |_| {},
        |_| {},
    )
}

async fn run_steps(
    engine: &Arc<WorkspaceEngine>,
    job: &Arc<Mutex<Job>>,
    mode: JobMode,
    steps: Vec<JobStep>,
    cancel: &CancelFlag,
    deadline: Instant,
) -> Result<JobStatus, ToolError> {
    engine.check_root_live()?;
    match mode {
        JobMode::Parallel => {
            run_parallel(engine, job, steps, cancel, deadline).await;
            job.lock().unwrap().step_results.sort_by_key(|r| r.index);
        }
        JobMode::Serial { continue_on_error } => {
            for (index, step) in steps.into_iter().enumerate() {
                if cancel.is_cancelled() {
                    return Ok(JobStatus::Cancelled);
                }
                if Instant::now() >= deadline {
                    return Ok(JobStatus::Timeout);
                }
                let result = run_step(engine, job, index, step, cancel, deadline).await;
                let stop = match &result.outcome {
                    StepOutcome::Ok { .. } => false,
                    StepOutcome::Error { .. } | StepOutcome::Signaled => !continue_on_error,
                    StepOutcome::Cancelled | StepOutcome::Timeout | StepOutcome::Unknown { .. } => {
                        true
                    }
                };
                job.lock().unwrap().step_results.push(result);
                if stop {
                    break;
                }
            }
        }
    }

    let j = job.lock().unwrap();
    let mut status = JobStatus::Ok;
    for result in &j.step_results {
        match result.outcome {
            StepOutcome::Ok { .. } => {}
            StepOutcome::Error { .. } | StepOutcome::Signaled => {
                if status == JobStatus::Ok {
                    status = JobStatus::Failed;
                }
            }
            StepOutcome::Timeout => {
                if status != JobStatus::Cancelled {
                    status = JobStatus::Timeout;
                }
            }
            StepOutcome::Cancelled => return Ok(JobStatus::Cancelled),
            StepOutcome::Unknown { .. } => return Ok(JobStatus::Unknown),
        }
    }
    Ok(status)
}

fn notify(job: &Arc<Mutex<Job>>) {
    if let Ok(j) = job.lock() {
        j.notify.notify_waiters();
    }
}

async fn run_step(
    engine: &Arc<WorkspaceEngine>,
    job: &Arc<Mutex<Job>>,
    index: usize,
    step: JobStep,
    cancel: &CancelFlag,
    deadline: Instant,
) -> StepResult {
    let kind = step.kind();
    let job_id = job.lock().unwrap().id.clone();
    let output = Arc::clone(&job.lock().unwrap().output);
    let report = match step {
        _ if cancel.is_cancelled() => StepOutcome::Cancelled.into(),
        _ if Instant::now() >= deadline => StepOutcome::Timeout.into(),
        JobStep::Exec {
            program,
            args,
            cwd,
            timeout_ms,
            allowed_exit_codes,
        } => {
            let step_header = format!("== step {index}: {program} ==");
            push_out(&output, &step_header);
            push_event(
                job,
                Some(index),
                StreamKind::System,
                &format!("{step_header}\n"),
            );
            let args = ExecArgs {
                program,
                args,
                cwd,
                timeout_ms,
                allowed_exit_codes,
            };
            let ctx = ExecutionContext::for_job_step(job_id, cancel.clone(), deadline)
                .with_output_emitter(make_step_emitter(job, Some(index)));
            run_exec_step(engine, args, &ctx, &output)
                .await
                .unwrap_or_else(Report::from)
        }
        JobStep::Tool { tool, arguments } => {
            invoke_tool_step(
                engine, job, &job_id, &tool, arguments, index, cancel, deadline, &output,
            )
            .await
        }
    };
    if !report.text.is_empty() {
        push_out(&output, &report.text);
    }
    if let Some(artifacts) = report.facts.get("artifacts") {
        let mut job = job.lock().unwrap();
        let refs = job
            .delivery
            .facts
            .entry("step_artifacts")
            .or_insert_with(|| serde_json::json!({}));
        refs[index.to_string()] = artifacts.clone();
    }
    StepResult {
        index,
        kind,
        outcome: report.outcome,
        evidence: report.evidence,
    }
}

#[allow(clippy::too_many_arguments)]
async fn invoke_tool_step(
    engine: &Arc<WorkspaceEngine>,
    job: &Arc<Mutex<Job>>,
    job_id: &str,
    tool: &str,
    arguments: serde_json::Value,
    index: usize,
    cancel: &CancelFlag,
    deadline: Instant,
    output: &Mutex<CappedBuffer>,
) -> Report {
    // Preparation is cancellable even for writers. Once started, a writer must
    // finish before the job releases its slot or archives its history.
    let emitter = make_step_emitter(job, Some(index));
    let ctx = ExecutionContext::for_job_step(job_id.to_string(), cancel.clone(), deadline)
        .with_output_emitter(emitter.clone());
    let call = tokio::select! {
        biased;
        _ = cancel.notified() => return StepOutcome::Cancelled.into(),
        _ = tokio::time::sleep_until(deadline.into()) => return StepOutcome::Timeout.into(),
        result = engine.registry.prepare(engine, tool, arguments, ctx) => match result {
            Ok(call) => call,
            Err(err) => {
                let rep: Report = err.into();
                push_event(job, Some(index), StreamKind::System, &rep.text);
                return rep;
            }
        },
    };
    if cancel.is_cancelled() {
        return StepOutcome::Cancelled.into();
    }
    if Instant::now() >= deadline {
        return StepOutcome::Timeout.into();
    }
    let step_header = format!("== step {index}: tool {tool} ==");
    push_out(output, &step_header);
    push_event(
        job,
        Some(index),
        StreamKind::System,
        &format!("{step_header}\n"),
    );
    let outcome = if call.finish_on_cancel {
        call.future.await
    } else {
        tokio::select! {
            biased;
            _ = cancel.notified() => return StepOutcome::Cancelled.into(),
            _ = tokio::time::sleep_until(deadline.into()) => return StepOutcome::Timeout.into(),
            result = call.future => result,
        }
    };
    let report = outcome.unwrap_or_else(Report::from);
    if !emitter.has_streamed_output() && !report.text.is_empty() {
        let stream = match &report.outcome {
            StepOutcome::Error { .. } => StreamKind::Stderr,
            _ => StreamKind::Combined,
        };
        push_event(job, Some(index), stream, &report.text);
    }
    report
}

async fn run_exec_step(
    engine: &WorkspaceEngine,
    args: ExecArgs,
    ctx: &ExecutionContext,
    sink: &Mutex<CappedBuffer>,
) -> Result<Report, ToolError> {
    engine.check_root_live()?;
    let validated = validate_exec_args(&engine.root, args)?;
    let run = run_sandboxed_in_context(engine, &validated, ctx, sink, sink).await?;
    Ok(Report::execution(
        String::new(),
        run.outcome,
        run.evidence,
        None,
    ))
}

fn snapshot(job: &Arc<Mutex<Job>>) -> Result<JobSnapshot, ToolError> {
    let j = job
        .lock()
        .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
    let (output, truncated) = match j.output.lock() {
        Ok(buf) => (buf.render_string(), buf.is_truncated()),
        Err(_) => (String::new(), false),
    };
    Ok(JobSnapshot {
        job_id: j.id.clone(),
        status: j.status,
        group: j.group.clone(),
        session_id: j.session_id.clone(),
        worktree_id: j.worktree_id.clone(),
        created_ms: j.created_ms,
        finished_ms: j.finished_ms,
        step_results: j.step_results.clone(),
        output,
        truncated: truncated || j.source_truncated,
        error: j.error.clone(),
        delivery: j.delivery.clone(),
    })
}

fn lookup(jobs: &Jobs, job_id: &str) -> Result<Arc<Mutex<Job>>, ToolError> {
    jobs.table().jobs.get(job_id).cloned().ok_or_else(|| {
        ToolError::InvalidInput(format!(
            "unknown job '{job_id}'; list active jobs via jobs action=\"list\""
        ))
    })
}

struct WaitCondition {
    mode: WaitMode,
    wake_on: WakeOn,
    wait_ms: u64,
}

struct TargetState {
    job: Arc<Mutex<Job>>,
    cursor: u64,
    initial_status: JobStatus,
}

async fn observe(
    jobs: &Jobs,
    targets: Vec<JobTarget>,
    max_bytes: Option<usize>,
    wait: Option<WaitCondition>,
) -> Result<JobsOutput, ToolError> {
    if !(1..=32).contains(&targets.len()) {
        return Err(ToolError::InvalidInput(
            "targets must contain 1 to 32 distinct jobs".into(),
        ));
    }
    let mut budget = max_bytes.unwrap_or(DEFAULT_WAIT_MAX_BYTES);
    if !(1..=MAX_WAIT_MAX_BYTES).contains(&budget) {
        return Err(ToolError::InvalidInput(format!(
            "max_bytes must be 1..={MAX_WAIT_MAX_BYTES}"
        )));
    }
    let mut seen = HashSet::with_capacity(targets.len());
    let mut items = Vec::with_capacity(targets.len());
    for (index, t) in targets.iter().enumerate() {
        if !seen.insert(t.job_id.as_str()) {
            return Err(ToolError::InvalidInput(format!(
                "targets[{index}] repeats job_id '{}'; include each job only once",
                t.job_id
            )));
        }
        let job = lookup(jobs, &t.job_id)?;
        let initial_status = {
            let j = job
                .lock()
                .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
            let latest = j.events.latest_seq();
            if t.cursor > latest {
                return Err(ToolError::InvalidInput(format!(
                    "targets[{index}].cursor {} exceeds latest event sequence {latest} for job '{}'",
                    t.cursor, t.job_id
                )));
            }
            j.status
        };
        items.push(TargetState {
            job,
            cursor: t.cursor,
            initial_status,
        });
    }

    let wake = match wait {
        Some(condition) => Some((wait_for_targets(&items, &condition).await?, condition.mode)),
        None => None,
    };
    let mut observed = Vec::with_capacity(items.len());
    for item in items {
        let job = item
            .job
            .lock()
            .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
        observed.push(observe_job(&job, item.cursor, &mut budget)?);
    }
    Ok(JobsOutput::Observation(Observation {
        wake,
        jobs: observed,
    }))
}

async fn wait_for_targets(
    items: &[TargetState],
    condition: &WaitCondition,
) -> Result<WakeReason, ToolError> {
    let WaitCondition {
        mode,
        wake_on,
        wait_ms,
    } = *condition;
    if !(100..=WAIT_MAX_MS).contains(&wait_ms) {
        return Err(ToolError::InvalidInput(format!(
            "wait_ms must be 100..={WAIT_MAX_MS}; use get to read immediately"
        )));
    }
    let deadline = Instant::now() + Duration::from_millis(wait_ms);
    let reason = loop {
        // Subscribe under each job lock before rechecking predicates so no completion or event races past.
        let mut waiters = Vec::with_capacity(items.len());
        let mut satisfied = 0usize;
        let mut saw_gap = false;
        let mut saw_done = false;
        let mut saw_status = false;
        let mut saw_output = false;

        for item in items {
            let j = item
                .job
                .lock()
                .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
            let mut n = Box::pin(j.notify.clone().notified_owned());
            n.as_mut().enable();
            waiters.push(n);

            let has_gap = j.events.has_gap(item.cursor);
            let done = j.status.is_done();
            let status_changed = j.status != item.initial_status;
            let has_output = j.events.has_output_after(item.cursor);
            let has_event = j.events.has_event_after(item.cursor);

            let trig = match wake_on {
                WakeOn::Done => done,
                WakeOn::Change => done || status_changed || has_event,
                WakeOn::Output => done || has_output,
            };
            if trig {
                satisfied += 1;
                if has_gap {
                    saw_gap = true;
                }
                if done {
                    saw_done = true;
                }
                if status_changed {
                    saw_status = true;
                }
                if has_output {
                    saw_output = true;
                }
            }
        }

        let wake = match mode {
            WaitMode::Any => satisfied > 0,
            WaitMode::All => satisfied == items.len(),
        };
        if wake {
            break if wake_on == WakeOn::Done {
                WakeReason::Done
            } else if saw_gap {
                WakeReason::Gap
            } else if saw_done {
                WakeReason::Done
            } else if saw_status {
                WakeReason::StatusChanged
            } else if saw_output {
                WakeReason::Output
            } else {
                WakeReason::StatusChanged
            };
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break WakeReason::Timeout;
        }
        let any_notified = poll_fn(|cx| {
            for waiter in &mut waiters {
                if waiter.as_mut().poll(cx).is_ready() {
                    return std::task::Poll::Ready(());
                }
            }
            std::task::Poll::Pending
        });
        if tokio::time::timeout(remaining, any_notified).await.is_err() {
            break WakeReason::Timeout;
        }
    };

    Ok(reason)
}

fn observe_job(j: &Job, cursor: u64, budget: &mut usize) -> Result<ObservedJob, ToolError> {
    let slice = j.events.read_from(cursor, *budget)?;
    *budget -= slice.events.iter().map(|e| e.bytes).sum::<usize>();
    Ok(ObservedJob {
        job_id: j.id.clone(),
        status: j.status,
        group: j.group.clone(),
        elapsed_ms: j.finished_ms.map(|end| end.saturating_sub(j.created_ms)),
        session_id: j.session_id.clone(),
        worktree_id: j.worktree_id.clone(),
        truncated: j.source_truncated || j.output.lock().is_ok_and(|buf| buf.is_truncated()),
        delivery: j.delivery.clone(),
        next_cursor: slice.next_cursor,
        latest_cursor: slice.latest_cursor,
        has_more: slice.has_more,
        required_bytes: slice.required_bytes,
        gap: slice.gap,
        events: slice.events,
        step_results: j.step_results.clone(),
        error: j.error.clone(),
    })
}

fn recover(engine: &WorkspaceEngine, raw_key: &str) -> Result<JobsOutput, ToolError> {
    engine.check_root_live()?;
    let key = receipts::validate_request_key(raw_key)?;
    match engine.receipts.lookup_for_recover(&key) {
        RecoverLookup::Unknown => Ok(JobsOutput::Recovered(RecoverReport {
            direct_facts: None,
            request_key: key,
            status: RecoverStatus::Unknown,
            tool: None,
            action: None,
            job_id: None,
            session_id: None,
            worktree_id: None,
            latest_cursor: None,
            error_code: None,
            error: None,
            summary: None,
            truncated: false,
            history_expired: false,
        })),
        RecoverLookup::InFlight {
            tool,
            action,
            job_id,
            session_id,
            worktree_id,
        } => {
            let (status, latest_cursor) = if let Some(jid) = &job_id {
                if let Ok(job) = lookup(&engine.jobs, jid) {
                    let j = job
                        .lock()
                        .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
                    (j.status, Some(j.events.latest_seq()))
                } else {
                    (RecoverStatus::Running, None)
                }
            } else {
                (RecoverStatus::Running, None)
            };
            Ok(JobsOutput::Recovered(RecoverReport {
                direct_facts: None,
                request_key: key,
                status,
                tool: Some(tool),
                action,
                job_id,
                session_id,
                worktree_id,
                latest_cursor,
                error_code: None,
                error: None,
                summary: None,
                truncated: false,
                history_expired: false,
            }))
        }
        RecoverLookup::Terminal(term) => {
            let (history_expired, latest_cursor) = if let Some(jid) = &term.job_id {
                if let Ok(job) = lookup(&engine.jobs, jid) {
                    let j = job
                        .lock()
                        .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
                    (false, Some(j.events.latest_seq()))
                } else {
                    (true, None)
                }
            } else {
                (false, None)
            };
            let outcome = term.outcome;
            Ok(JobsOutput::Recovered(RecoverReport {
                direct_facts: outcome.direct_facts(),
                request_key: key,
                status: outcome.status,
                tool: Some(term.tool),
                action: term.action,
                job_id: term.job_id,
                session_id: term.session_id,
                worktree_id: term.worktree_id,
                latest_cursor,
                error_code: outcome.error_code,
                error: outcome.error,
                summary: (!outcome.summary.is_empty()).then_some(outcome.summary),
                truncated: outcome.truncated,
                history_expired,
            }))
        }
    }
}

#[cfg(test)]
async fn wait(jobs: &Jobs, job_id: &str, timeout_ms: Option<u64>) -> Result<JobsOutput, ToolError> {
    let timeout = Duration::from_millis(
        timeout_ms
            .unwrap_or(WAIT_DEFAULT_MS)
            .clamp(100, WAIT_MAX_MS),
    );
    wait_for_snapshot(&lookup(jobs, job_id)?, timeout)
        .await
        .map(JobsOutput::Snapshot)
}

async fn wait_for_snapshot(
    job: &Arc<Mutex<Job>>,
    timeout: Duration,
) -> Result<JobSnapshot, ToolError> {
    let deadline = Instant::now() + timeout;
    loop {
        // Subscribe under the status lock so completion cannot race past the waiter,
        // and keep waiting across intermediate status/output notifications.
        let notified = {
            let j = job
                .lock()
                .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
            if j.status.is_done() {
                break;
            }
            let mut n = Box::pin(j.notify.clone().notified_owned());
            n.as_mut().enable();
            n
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || tokio::time::timeout(remaining, notified).await.is_err() {
            break;
        }
    }
    snapshot(job)
}

#[cfg(test)]
fn get(jobs: &Jobs, job_id: &str) -> Result<JobsOutput, ToolError> {
    snapshot(&lookup(jobs, job_id)?).map(JobsOutput::Snapshot)
}

fn list(jobs: &Jobs, group: Option<&str>) -> Result<JobsOutput, ToolError> {
    let mut rows: Vec<JobListEntry> = jobs
        .table()
        .jobs
        .values()
        .filter_map(|j| j.lock().ok())
        .filter(|j| group.is_none_or(|g| j.group.as_deref() == Some(g)))
        .map(|j| JobListEntry {
            job_id: j.id.clone(),
            status: j.status,
            group: j.group.clone(),
            created_ms: j.created_ms,
            error: j.error.clone(),
        })
        .collect();
    rows.sort_by(|a, b| (b.created_ms, &b.job_id).cmp(&(a.created_ms, &a.job_id)));
    Ok(JobsOutput::List { jobs: rows })
}

fn cancel(jobs: &Jobs, job_id: &str) -> Result<JobsOutput, ToolError> {
    let job = lookup(jobs, job_id)?;
    {
        let mut j = job
            .lock()
            .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
        if j.status.is_done() {
            return Ok(JobsOutput::Cancel {
                job_id: j.id.clone(),
                status: j.status.as_str().to_string(),
                note: Some("job already finished"),
            });
        }
        j.cancel.cancel();
        if j.status == JobStatus::Queued {
            j.status = JobStatus::Cancelled;
            j.finished_ms = Some(now_ms());
            j.error = Some("job cancelled while queued".into());
            j.events.push(
                None,
                StreamKind::System,
                "status=cancelled (job cancelled while queued)\n",
            );
            let cleanup = j.queued_cleanup.0.take();
            drop(j);
            if let Some(cleanup) = cleanup {
                cleanup();
            }
            notify(&job);
            return Ok(JobsOutput::Cancel {
                job_id: job_id.to_string(),
                status: "cancelled".into(),
                note: None,
            });
        }
        if j.status == JobStatus::Running {
            j.status = JobStatus::Cancelling;
            j.events
                .push(None, StreamKind::System, "status=cancelling\n");
            drop(j);
            notify(&job);
            return Ok(JobsOutput::Cancel {
                job_id: job_id.to_string(),
                status: "cancelling".into(),
                note: None,
            });
        }
    }
    Ok(JobsOutput::Cancel {
        job_id: job_id.to_string(),
        status: "cancelling".into(),
        note: None,
    })
}

#[cfg(test)]
async fn parallel(
    engine: Arc<WorkspaceEngine>,
    calls: Vec<JobToolCall>,
    timeout_ms: Option<u64>,
) -> Result<JobsOutput, ToolError> {
    parallel_with_key(engine, calls, timeout_ms, None).await
}

/// `parallel` = start a parallel-mode job + inline wait; on timeout the
/// surviving job's id is returned so the caller can poll it later.
async fn parallel_with_key(
    engine: Arc<WorkspaceEngine>,
    calls: Vec<JobToolCall>,
    timeout_ms: Option<u64>,
    request_key: Option<&str>,
) -> Result<JobsOutput, ToolError> {
    engine.check_root_live()?;
    if calls.is_empty() {
        return Err(ToolError::InvalidInput("calls must not be empty".into()));
    }
    if calls.len() > MAX_PARALLEL_CALLS {
        return Err(ToolError::InvalidInput(format!(
            "calls exceeds limit ({MAX_PARALLEL_CALLS})"
        )));
    }
    for c in &calls {
        engine.registry.check_job_step_allowed(&c.tool)?;
    }
    let steps: Vec<_> = calls
        .into_iter()
        .map(|c| JobStep::Tool {
            tool: c.tool,
            arguments: c.arguments,
        })
        .collect();
    let timeout = timeout_ms
        .unwrap_or(WAIT_DEFAULT_MS)
        .clamp(100, WAIT_MAX_MS);

    let receipt = if let Some(raw_key) = request_key {
        let key = receipts::validate_request_key(raw_key)?;
        let digest =
            receipts::canonical_digest("jobs", Some("parallel"), &plan_identity(&engine, &steps)?)?;
        match receipts::begin_or_wait(&engine.receipts, &key, "jobs", Some("parallel"), &digest)
            .await?
        {
            BeginOutcome::Leader(guard) => Some(guard),
            BeginOutcome::AttachedJob { job_id } => {
                let snap =
                    match wait_for_existing_single_job(&engine, &job_id, Some(timeout)).await? {
                        Some(snap) => snap,
                        None => return recover(&engine, &key),
                    };
                return Ok(JobsOutput::Snapshot(snap));
            }
            BeginOutcome::Terminal(term) => {
                if let Some(jid) = &term.job_id
                    && let Ok(job) = lookup(&engine.jobs, jid)
                {
                    return Ok(JobsOutput::Snapshot(snapshot(&job)?));
                }
                return recover(&engine, &key);
            }
        }
    } else {
        None
    };

    let job = enqueue(
        Arc::clone(&engine),
        JobMode::Parallel,
        steps,
        None,
        JOB_DEFAULT_TIMEOUT_MS,
        receipt,
    )?;
    let snap = if let Some(_wait_permit) = engine.quotas.try_acquire_wait() {
        wait_for_snapshot(&job, Duration::from_millis(timeout)).await?
    } else {
        snapshot(&job)?
    };
    Ok(JobsOutput::Snapshot(snap))
}

async fn run_parallel(
    engine: &Arc<WorkspaceEngine>,
    job: &Arc<Mutex<Job>>,
    steps: Vec<JobStep>,
    cancel: &CancelFlag,
    deadline: Instant,
) {
    let mut handles = Vec::with_capacity(steps.len());
    for (index, step) in steps.into_iter().enumerate() {
        let engine = Arc::clone(engine);
        let job = Arc::clone(job);
        let cancel = cancel.clone();
        handles.push(tokio::spawn(async move {
            let result = run_step(&engine, &job, index, step, &cancel, deadline).await;
            job.lock().unwrap().step_results.push(result);
        }));
    }
    for (index, handle) in handles.into_iter().enumerate() {
        if let Err(err) = handle.await {
            job.lock().unwrap().step_results.push(StepResult {
                index,
                kind: StepKind::Tool,
                outcome: ToolError::Internal(format!("parallel step worker failed: {err}")).into(),
                evidence: None,
            });
        }
    }
}

#[cfg(test)]
mod tests;
