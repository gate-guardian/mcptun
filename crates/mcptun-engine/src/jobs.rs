//! Background job runtime behind the `jobs` tool.
//!
//! A job is an ordered plan of steps — sandboxed exec steps and/or workspace
//! tool calls — running under a global deadline and a cooperative cancel
//! flag. Output from every step lands in one shared head+tail
//! [`CappedBuffer`] so a job's transcript is bounded regardless of runtime.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mcptun_protocol::{ToolErrorCode, ToolOutcome};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, Semaphore};

use crate::WorkspaceEngine;
use crate::boundary::ToolError;
use crate::cancel::CancelFlag;
use crate::capbuf::CappedBuffer;
use crate::exec::{
    ChildWait, ExecArgs, join_drain, sandbox_program_command, spawn_drain, validate_exec_args,
    wait_for_child,
};
use crate::tools::jobs::{JobStep, JobToolCall, JobsArgs, JobsOutput};

const MAX_STEPS: usize = 32;
const MAX_PARALLEL_CALLS: usize = 64;
const MAX_RUNNING_JOBS: usize = 8;
const MAX_QUEUED_JOBS: usize = 32;
const MAX_JOBS_RETAINED: usize = 200;
const JOB_OUT_CAP: usize = 64 * 1024;
const PERSISTED_TAIL_BYTES: usize = 8 * 1024;
const JOB_DEFAULT_TIMEOUT_MS: u64 = 600_000;
const JOB_MAX_TIMEOUT_MS: u64 = 21_600_000;
const STEP_MAX_TIMEOUT_MS: u64 = 600_000;
const WAIT_DEFAULT_MS: u64 = 30_000;
const WAIT_MAX_MS: u64 = 300_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum JobStatus {
    Queued,
    Running,
    Ok,
    Failed,
    Cancelled,
    Timeout,
}

impl JobStatus {
    pub(crate) fn is_done(self) -> bool {
        matches!(
            self,
            Self::Ok | Self::Failed | Self::Cancelled | Self::Timeout
        )
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum JobMode {
    Serial,
    Parallel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StepResult {
    pub index: usize,
    pub kind: &'static str,
    /// "ok" | "error" | "cancelled" | "skipped"
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ToolErrorCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JobSnapshot {
    pub job_id: String,
    pub status: JobStatus,
    pub mode: JobMode,
    pub group: Option<String>,
    pub created_ms: u64,
    pub finished_ms: Option<u64>,
    pub elapsed_ms: u64,
    pub step_results: Vec<StepResult>,
    pub output: String,
    pub truncated: bool,
    pub error: Option<String>,
    pub reported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JobListEntry {
    pub job_id: String,
    pub status: JobStatus,
    pub mode: JobMode,
    pub group: Option<String>,
    pub created_ms: u64,
    pub finished_ms: Option<u64>,
    pub error: Option<String>,
}

impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Job")
            .field("id", &self.id)
            .field("status", &self.status)
            .finish()
    }
}

pub(crate) struct Job {
    id: String,
    group: Option<String>,
    mode: JobMode,
    steps: Vec<JobStep>,
    status: JobStatus,
    cancel: CancelFlag,
    deadline: Instant,
    continue_on_error: bool,
    notify: Arc<Notify>,
    output: Arc<Mutex<CappedBuffer>>,
    step_results: Vec<StepResult>,
    error: Option<String>,
    created_ms: u64,
    started: Instant,
    finished_ms: Option<u64>,
    reported: bool,
    /// A restored tail can be incomplete even if it fits in the live buffer.
    restored_truncated: bool,
}

#[derive(Debug, Default)]
struct JobsLifecycle {
    stopped: bool,
    active_runners: usize,
}

#[derive(Debug)]
pub(crate) struct Jobs {
    inner: Mutex<std::collections::HashMap<String, Arc<Mutex<Job>>>>,
    /// Bounds concurrently-running jobs; overflow waits (queued) until the
    /// admission cap rejects it.
    slots: Arc<Semaphore>,
    /// `<state_dir>/jobs/<namespace>` once configured.
    dir: Mutex<Option<PathBuf>>,
    /// Coordinates admission stop with active background job runner completion.
    lifecycle: Mutex<JobsLifecycle>,
    /// Wakes `wait_for_active_runners` whenever `active_runners` drops to zero.
    active_notify: Notify,
}

struct ActiveRunnerGuard {
    jobs: Arc<Jobs>,
}

impl Drop for ActiveRunnerGuard {
    fn drop(&mut self) {
        if let Ok(mut lc) = self.jobs.lifecycle.lock() {
            lc.active_runners = lc.active_runners.saturating_sub(1);
            if lc.active_runners == 0 {
                self.jobs.active_notify.notify_waiters();
            }
        }
    }
}

const ARCHIVE_MARKER_NAME: &str = ".mcptun-archive-pending";

fn state_archive_marker_path(dir: &Path) -> Option<PathBuf> {
    let ns = dir.file_name()?.to_str()?;
    let state_dir = dir.parent()?.parent()?;
    Some(state_dir.join(format!(".mcptun-archive-pending-{ns}")))
}

fn persist_quarantine_markers(dir: &Path) -> Result<(), std::io::Error> {
    let mut persisted = false;
    let mut last_err = None;

    if dir.exists() {
        match fs::write(dir.join(ARCHIVE_MARKER_NAME), b"pending\n") {
            Ok(()) => persisted = true,
            Err(e) => last_err = Some(e),
        }
    }
    if let Some(state_marker) = state_archive_marker_path(dir) {
        match fs::write(&state_marker, b"pending\n") {
            Ok(()) => persisted = true,
            Err(e) => last_err = Some(e),
        }
    }

    if persisted {
        Ok(())
    } else {
        Err(last_err.unwrap_or_else(|| std::io::Error::other("unable to persist archive marker")))
    }
}

fn archive_dir_atomically(old_dir: &Path) -> Result<Option<PathBuf>, ToolError> {
    let state_marker = state_archive_marker_path(old_dir);
    if !old_dir.try_exists()? {
        if let Some(ref sm) = state_marker {
            match fs::remove_file(sm) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(ToolError::Io(e)),
            }
        }
        return Ok(None);
    }

    let marker_res = persist_quarantine_markers(old_dir);

    let Some(parent) = old_dir.parent() else {
        return Err(ToolError::Io(std::io::Error::other(format!(
            "cannot archive job directory '{}': missing parent directory",
            old_dir.display()
        ))));
    };
    let Some(name) = old_dir.file_name().and_then(|s| s.to_str()) else {
        return Err(ToolError::Io(std::io::Error::other(format!(
            "cannot archive job directory '{}': invalid directory name",
            old_dir.display()
        ))));
    };
    let archived = parent.join(format!("{name}.archived-{}", uuid::Uuid::new_v4()));
    if let Err(e) = fs::rename(old_dir, &archived) {
        let mut msg = format!(
            "failed to archive job history '{}' to '{}': {e}",
            old_dir.display(),
            archived.display()
        );
        if let Err(me) = marker_res {
            msg.push_str(&format!(" (quarantine marker error: {me})"));
        }
        return Err(ToolError::Io(std::io::Error::new(e.kind(), msg)));
    }

    let _ = fs::remove_file(archived.join(ARCHIVE_MARKER_NAME));
    if let Some(ref sm) = state_marker {
        match fs::remove_file(sm) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(ToolError::Io(e)),
        }
    }
    Ok(Some(archived))
}

impl Default for Jobs {
    fn default() -> Self {
        Self::new()
    }
}

impl Jobs {
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(std::collections::HashMap::new()),
            slots: Arc::new(Semaphore::new(MAX_RUNNING_JOBS)),
            dir: Mutex::new(None),
            lifecycle: Mutex::new(JobsLifecycle::default()),
            active_notify: Notify::new(),
        }
    }

    pub(crate) fn is_stopped(&self) -> bool {
        self.lifecycle.lock().map(|lc| lc.stopped).unwrap_or(true)
    }

    #[cfg(test)]
    pub(crate) fn active_runner_count(&self) -> usize {
        self.lifecycle
            .lock()
            .map(|lc| lc.active_runners)
            .unwrap_or(0)
    }

    fn try_enter_runner(self: &Arc<Self>) -> Result<ActiveRunnerGuard, ToolError> {
        let mut lc = self
            .lifecycle
            .lock()
            .map_err(|_| ToolError::Internal("job lifecycle lock poisoned".into()))?;
        if lc.stopped {
            return Err(ToolError::Conflict(
                "workspace root was replaced; cannot accept new jobs".into(),
            ));
        }
        lc.active_runners += 1;
        Ok(ActiveRunnerGuard {
            jobs: Arc::clone(self),
        })
    }

    pub(crate) fn stop_admissions_and_cancel(&self) {
        if let Ok(mut lc) = self.lifecycle.lock() {
            lc.stopped = true;
        }
        let jobs_snapshot: Vec<Arc<Mutex<Job>>> = self
            .inner
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();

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
                j.error = Some("workspace root replaced before job execution".into());
                drop(j);
                notify(&job);
            }
        }
    }

    async fn wait_for_active_runners(&self) {
        loop {
            let notified = self.active_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let active = self
                .lifecycle
                .lock()
                .map(|lc| lc.active_runners)
                .unwrap_or(0);
            if active == 0 {
                return;
            }
            notified.await;
        }
    }

    /// Enable persistence: enforce root-change quarantine (if any), sweep
    /// unfinished job files (agent restart -> mark cancelled), and load
    /// finished jobs back into the table for `get`/`list`.
    pub(crate) fn configure_dir(&self, dir: PathBuf) -> Result<(), ToolError> {
        let in_dir_quarantined = dir.join(ARCHIVE_MARKER_NAME).try_exists()?;
        let state_quarantined = match state_archive_marker_path(&dir) {
            Some(path) => path.try_exists()?,
            None => false,
        };
        if in_dir_quarantined || state_quarantined {
            archive_dir_atomically(&dir).map_err(|e| {
                ToolError::Conflict(format!(
                    "workspace job history is quarantined after root replacement and archive failed: {e}; refusing to load unarchived job history"
                ))
            })?;
        }

        fs::create_dir_all(&dir)?;
        let mut newest = std::collections::BTreeMap::new();
        for entry in fs::read_dir(&dir)?.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(mut file) = serde_json::from_str::<JobFile>(&text) else {
                continue;
            };
            if !file.status.is_done() {
                file.status = JobStatus::Cancelled;
                file.finished_ms = Some(now_ms());
                file.error = Some("agent restarted before job completion".into());
                let _ = fs::write(&path, serde_json::to_vec_pretty(&file).unwrap_or_default());
            }
            // Filesystem enumeration order is unrelated to job creation order.
            newest.insert((file.created_ms, file.id.clone()), file);
            if newest.len() > MAX_JOBS_RETAINED {
                newest.pop_first();
            }
        }
        let mut map = self
            .inner
            .lock()
            .map_err(|_| ToolError::Internal("job table poisoned".into()))?;
        for ((_, id), file) in newest {
            map.insert(id, Arc::new(Mutex::new(file.into_loaded())));
        }
        drop(map);
        let mut guard = self
            .dir
            .lock()
            .map_err(|_| ToolError::Internal("job persistence lock poisoned".into()))?;
        *guard = Some(dir);
        Ok(())
    }

    /// Stop accepting/running jobs, wait for all active runners to exit so no
    /// further writes can occur, and atomically archive the persistence
    /// directory on the same filesystem using a UUID suffix.
    pub(crate) async fn stop_all_and_archive(&self) -> Result<Option<PathBuf>, ToolError> {
        self.stop_admissions_and_cancel();
        self.wait_for_active_runners().await;

        let mut dir_guard = self
            .dir
            .lock()
            .map_err(|_| ToolError::Internal("job persistence lock poisoned".into()))?;
        let Some(old_dir) = dir_guard.as_ref() else {
            return Ok(None);
        };
        let archived = archive_dir_atomically(old_dir)?;
        *dir_guard = None;
        Ok(archived)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct JobFile {
    id: String,
    #[serde(default)]
    group: Option<String>,
    mode: JobMode,
    status: JobStatus,
    #[serde(default)]
    steps: Vec<JobStep>,
    #[serde(default)]
    step_results: Vec<StepResultSerde>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    output_tail: Option<String>,
    #[serde(default)]
    output_truncated: bool,
    created_ms: u64,
    #[serde(default)]
    finished_ms: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
struct StepResultSerde {
    index: usize,
    kind: String,
    status: String,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    error_code: Option<ToolErrorCode>,
    #[serde(default)]
    error: Option<String>,
}

impl JobFile {
    fn into_loaded(self) -> Job {
        let mut output = CappedBuffer::new(PERSISTED_TAIL_BYTES);
        if let Some(tail) = self.output_tail {
            output.push(tail.as_bytes());
        }
        Job {
            id: self.id,
            group: self.group,
            mode: self.mode,
            steps: self.steps,
            status: self.status,
            cancel: CancelFlag::new(),
            deadline: Instant::now(),
            continue_on_error: false,
            notify: Arc::new(Notify::new()),
            output: Arc::new(Mutex::new(output)),
            step_results: self
                .step_results
                .into_iter()
                .map(|s| StepResult {
                    index: s.index,
                    kind: intern_step_field(&s.kind),
                    status: intern_step_field(&s.status),
                    exit_code: s.exit_code,
                    error_code: s.error_code,
                    error: s.error,
                })
                .collect(),
            error: self.error,
            created_ms: self.created_ms,
            started: Instant::now(),
            finished_ms: self.finished_ms,
            reported: false,
            restored_truncated: self.output_truncated,
        }
    }
}

/// Map persisted status/kind strings back to the interned literals used by
/// [`StepResult`] (fields are `&'static str`).
fn intern_step_field(s: &str) -> &'static str {
    match s {
        "exec" => "exec",
        "tool" => "tool",
        "ok" => "ok",
        "cancelled" => "cancelled",
        "timeout" => "timeout",
        "skipped" => "skipped",
        _ => "error",
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn push_out(job: &Arc<Mutex<CappedBuffer>>, text: &str) {
    if let Ok(mut buf) = job.lock() {
        buf.push(text.as_bytes());
        if !text.ends_with('\n') {
            buf.push(b"\n");
        }
    }
}

pub(crate) async fn dispatch(
    engine: Arc<WorkspaceEngine>,
    args: JobsArgs,
) -> Result<JobsOutput, ToolError> {
    match args {
        JobsArgs::Start {
            steps,
            group,
            timeout_ms,
            continue_on_error,
        } => {
            start(
                engine,
                steps,
                group,
                timeout_ms,
                continue_on_error.unwrap_or(false),
            )
            .await
        }
        JobsArgs::Wait { job_id, timeout_ms } => wait(&engine.jobs, &job_id, timeout_ms).await,
        JobsArgs::Get { job_id } => get(&engine.jobs, &job_id),
        JobsArgs::List { group } => list(&engine.jobs, group.as_deref()),
        JobsArgs::Cancel { job_id } => cancel(&engine.jobs, &job_id),
        JobsArgs::Parallel { calls, timeout_ms } => parallel(engine, calls, timeout_ms).await,
    }
}

async fn start(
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
        JobMode::Serial,
        steps,
        group,
        timeout,
        continue_on_error,
    )
    .await?;
    let job_id = job.lock().unwrap().id.clone();
    Ok(JobsOutput::Started {
        job_id,
        status: JobStatus::Queued,
    })
}

async fn enqueue(
    engine: Arc<WorkspaceEngine>,
    mode: JobMode,
    steps: Vec<JobStep>,
    group: Option<String>,
    timeout_ms: u64,
    continue_on_error: bool,
) -> Result<Arc<Mutex<Job>>, ToolError> {
    if let Err(err) = engine.check_root_live() {
        if matches!(err, ToolError::Conflict(_)) {
            let msg = engine.handle_root_replacement(&err.to_string()).await;
            return Err(ToolError::Conflict(msg));
        }
        return Err(err);
    }
    for step in &steps {
        if let JobStep::Tool { tool, .. } = step {
            engine.registry.check_job_step_allowed(tool)?;
        }
    }

    let runner_guard = engine.jobs.try_enter_runner()?;
    let id = format!("job_{}", uuid::Uuid::new_v4().simple());
    let started = Instant::now();
    let job = Arc::new(Mutex::new(Job {
        id: id.clone(),
        group,
        mode,
        steps,
        status: JobStatus::Queued,
        cancel: CancelFlag::new(),
        deadline: started + Duration::from_millis(timeout_ms),
        continue_on_error,
        notify: Arc::new(Notify::new()),
        output: Arc::new(Mutex::new(CappedBuffer::new(JOB_OUT_CAP))),
        step_results: Vec::new(),
        error: None,
        created_ms: now_ms(),
        started,
        finished_ms: None,
        reported: false,
        restored_truncated: false,
    }));
    {
        let mut map = engine
            .jobs
            .inner
            .lock()
            .map_err(|_| ToolError::Internal("job table poisoned".into()))?;
        if engine.jobs.is_stopped() {
            return Err(ToolError::Conflict(
                "workspace root was replaced; cannot start new jobs".into(),
            ));
        }
        let active = map
            .values()
            .filter(|j| {
                j.lock()
                    .map(|j| matches!(j.status, JobStatus::Queued | JobStatus::Running))
                    .unwrap_or(false)
            })
            .count();
        if active >= MAX_RUNNING_JOBS + MAX_QUEUED_JOBS {
            return Err(ToolError::Internal(format!(
                "job queue is full ({} active/queued, limit {}); wait for jobs to finish or cancel via jobs action=\"cancel\"",
                active,
                MAX_RUNNING_JOBS + MAX_QUEUED_JOBS
            )));
        }
        while map.len() >= MAX_JOBS_RETAINED {
            // Evict the oldest finished job to keep the table bounded.
            let evict = map
                .iter()
                .filter(|(_, j)| j.lock().map(|j| j.status.is_done()).unwrap_or(false))
                .min_by_key(|(id, j)| (j.lock().map(|j| j.created_ms).unwrap_or(0), *id))
                .map(|(id, _)| id.clone());
            match evict {
                Some(id) => {
                    map.remove(&id);
                }
                None => break,
            }
        }
        map.insert(id, Arc::clone(&job));
    }

    tokio::spawn(run_job(engine, Arc::clone(&job), runner_guard));
    Ok(job)
}

async fn run_job(
    engine: Arc<WorkspaceEngine>,
    job: Arc<Mutex<Job>>,
    runner_guard: ActiveRunnerGuard,
) {
    let (cancel, deadline) = match job.lock() {
        Ok(j) => (j.cancel.clone(), j.deadline),
        Err(_) => return,
    };

    // Both job modes consume one slot. Queue time counts against the job, not the waiter.
    let permit = tokio::select! {
        biased;
        _ = cancel.notified() => None,
        _ = tokio::time::sleep_until(deadline.into()) => None,
        res = engine.jobs.slots.acquire() => res.ok(),
    };

    let (mode, steps, continue_on_error) = {
        let mut j = job.lock().unwrap();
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
            }
            drop(j);
            persist(&engine.jobs, &job);
            notify(&job);
            return;
        }
        j.status = JobStatus::Running;
        (j.mode, j.steps.clone(), j.continue_on_error)
    };

    let mut final_status = JobStatus::Ok;
    let mut root_err: Option<String> = None;

    if let Err(err) = engine.check_root_live() {
        final_status = JobStatus::Failed;
        root_err = Some(err.to_string());
    } else if mode == JobMode::Parallel {
        run_parallel(&engine, &job, steps, &cancel, deadline).await;
        let mut j = job.lock().unwrap();
        j.step_results.sort_by_key(|r| r.index);
        if cancel.is_cancelled() {
            final_status = JobStatus::Cancelled;
        } else if j.step_results.iter().any(|r| r.status == "timeout") {
            final_status = JobStatus::Timeout;
        }
    } else {
        for (index, step) in steps.iter().enumerate() {
            if let Err(err) = engine.check_root_live() {
                let msg = err.to_string();
                let kind = match step {
                    JobStep::Exec { .. } => "exec",
                    JobStep::Tool { .. } => "tool",
                };
                let mut j = job.lock().unwrap();
                j.step_results.push(StepResult {
                    index,
                    kind,
                    status: "error",
                    exit_code: None,
                    error_code: Some(err.error_code()),
                    error: Some(msg.clone()),
                });
                final_status = JobStatus::Failed;
                root_err = Some(msg);
                break;
            }
            if cancel.is_cancelled() {
                final_status = if engine.is_root_replaced() {
                    root_err = Some("workspace root was replaced; re-register workspace".into());
                    JobStatus::Failed
                } else {
                    JobStatus::Cancelled
                };
                break;
            }
            if Instant::now() >= deadline {
                final_status = JobStatus::Timeout;
                break;
            }

            let result = run_step(&engine, &job, index, step, &cancel, deadline).await;
            let step_status = result.status;
            let step_error = result.error.clone();
            {
                let mut j = job.lock().unwrap();
                j.step_results.push(result);
            }
            if engine.is_root_replaced() {
                final_status = JobStatus::Failed;
                root_err = step_error
                    .or_else(|| Some("workspace root was replaced; re-register workspace".into()));
                break;
            }
            match step_status {
                "cancelled" => {
                    final_status = JobStatus::Cancelled;
                    break;
                }
                "timeout" => {
                    final_status = JobStatus::Timeout;
                    break;
                }
                "error" if !continue_on_error => {
                    final_status = JobStatus::Failed;
                    break;
                }
                _ => {}
            }
        }
    }

    // Any errored step with continue_on_error still fails the job at the end.
    if final_status == JobStatus::Ok {
        let j = job.lock().unwrap();
        if j.step_results.iter().any(|r| r.status == "error") {
            final_status = JobStatus::Failed;
        }
    }

    if root_err.is_some() || engine.is_root_replaced() {
        drop(permit);
        finish_root_failure(&engine, &job, runner_guard, root_err).await;
        return;
    }

    {
        let mut j = job.lock().unwrap();
        j.status = final_status;
        j.finished_ms = Some(now_ms());
        if matches!(final_status, JobStatus::Cancelled | JobStatus::Timeout) && j.error.is_none() {
            j.error = Some(match final_status {
                JobStatus::Cancelled => "job cancelled".into(),
                JobStatus::Timeout => "job exceeded its deadline".into(),
                _ => unreachable!(),
            });
        }
    }
    persist(&engine.jobs, &job);
    notify(&job);
    drop(permit);
    drop(runner_guard);
}

async fn finish_root_failure(
    engine: &WorkspaceEngine,
    job: &Arc<Mutex<Job>>,
    runner_guard: ActiveRunnerGuard,
    root_err: Option<String>,
) {
    {
        let mut j = job.lock().unwrap();
        if matches!(j.mode, JobMode::Parallel) {
            j.step_results.sort_by_key(|r| r.index);
        }
        j.status = JobStatus::Failed;
        j.finished_ms = Some(now_ms());
        j.error.get_or_insert_with(|| {
            root_err.unwrap_or_else(|| "workspace root was replaced; re-register workspace".into())
        });
    }
    if engine.is_root_replaced() {
        // Archiving waits for all runners, including this one.
        drop(runner_guard);
        let _ = engine.perform_root_replacement().await;
    } else {
        persist(&engine.jobs, job);
    }
    notify(job);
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
    step: &JobStep,
    cancel: &CancelFlag,
    deadline: Instant,
) -> StepResult {
    let interrupted = || {
        let cancelled = cancel.is_cancelled();
        StepResult {
            index,
            kind: match step {
                JobStep::Tool { .. } => "tool",
                JobStep::Exec { .. } => "exec",
            },
            status: if cancelled { "cancelled" } else { "timeout" },
            exit_code: None,
            error_code: None,
            error: Some(
                if cancelled {
                    "job cancelled"
                } else {
                    "job exceeded its deadline"
                }
                .into(),
            ),
        }
    };
    // Native exec scans when preparing its sandbox. Tool steps must also
    // revalidate when their handler doesn't launch a process.
    let (kind, verified) = match step {
        JobStep::Exec { .. } => ("exec", engine.check_root_live()),
        JobStep::Tool { tool, arguments } => {
            let verified = tokio::select! {
                biased;
                _ = cancel.notified() => return interrupted(),
                _ = tokio::time::sleep_until(deadline.into()) => return interrupted(),
                result = engine.registry.verify_job_step(engine, tool, arguments) => result,
            };
            ("tool", verified)
        }
    };
    if let Err(err) = verified {
        return StepResult {
            index,
            kind,
            status: "error",
            exit_code: None,
            error_code: Some(err.error_code()),
            error: Some(err.to_string()),
        };
    }
    if cancel.is_cancelled() || Instant::now() >= deadline {
        return interrupted();
    }

    match step {
        JobStep::Exec {
            program,
            args,
            cwd,
            timeout_ms,
        } => {
            let header = format!("== step {}: {} {} ==\n", index, program, args.join(" "));
            let out_sink = job_output(job);
            push_out(&out_sink, &header);
            match run_exec_step(
                engine,
                program,
                args,
                cwd.as_deref(),
                *timeout_ms,
                cancel,
                deadline,
                &out_sink,
            )
            .await
            {
                StepEnd::Exited(code) => StepResult {
                    index,
                    kind: "exec",
                    status: if code == 0 { "ok" } else { "error" },
                    exit_code: Some(code),
                    error_code: None,
                    error: if code == 0 {
                        None
                    } else {
                        Some(format!("step exited with code {code}"))
                    },
                },
                StepEnd::TimedOut => StepResult {
                    index,
                    kind: "exec",
                    status: "timeout",
                    exit_code: None,
                    error_code: None,
                    error: Some("step timed out".into()),
                },
                StepEnd::Cancelled => {
                    if engine.is_root_replaced() {
                        StepResult {
                            index,
                            kind: "exec",
                            status: "error",
                            exit_code: None,
                            error_code: Some(ToolErrorCode::Conflict),
                            error: Some(
                                "workspace root was replaced; re-register workspace".into(),
                            ),
                        }
                    } else {
                        StepResult {
                            index,
                            kind: "exec",
                            status: "cancelled",
                            exit_code: None,
                            error_code: None,
                            error: Some("job cancelled".into()),
                        }
                    }
                }
                StepEnd::Error(e) => StepResult {
                    index,
                    kind: "exec",
                    status: "error",
                    exit_code: None,
                    error_code: Some(e.error_code()),
                    error: Some(e.to_string()),
                },
            }
        }
        JobStep::Tool { tool, arguments } => {
            push_out(
                &job_output(job),
                &format!("== step {}: tool {} ==\n", index, tool),
            );
            let call = engine.invoke_tool_step(tool, arguments.clone());
            let outcome = if engine.registry.is_blocking(tool) {
                // Dropping a spawn_blocking handle would detach a possible writer.
                call.await
            } else {
                tokio::select! {
                    biased;
                    _ = cancel.notified() => return interrupted(),
                    _ = tokio::time::sleep_until(deadline.into()) => return interrupted(),
                    result = call => result,
                }
            };
            if cancel.is_cancelled() || Instant::now() >= deadline {
                return interrupted();
            }
            match outcome {
                ToolOutcome::Ok { text } => {
                    if !text.is_empty() {
                        push_out(&job_output(job), &text);
                    }
                    StepResult {
                        index,
                        kind: "tool",
                        status: "ok",
                        exit_code: None,
                        error_code: None,
                        error: None,
                    }
                }
                ToolOutcome::Err { status, message } => StepResult {
                    index,
                    kind: "tool",
                    status: "error",
                    exit_code: None,
                    error_code: Some(status),
                    error: Some(message),
                },
            }
        }
    }
}

enum StepEnd {
    Exited(i32),
    TimedOut,
    Cancelled,
    Error(ToolError),
}

#[allow(clippy::too_many_arguments)]
async fn run_exec_step(
    engine: &Arc<WorkspaceEngine>,
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    step_timeout_ms: Option<u64>,
    cancel: &CancelFlag,
    deadline: Instant,
    sink: &Arc<Mutex<CappedBuffer>>,
) -> StepEnd {
    let validated = match validate_exec_args(
        &engine.root,
        &ExecArgs {
            program: program.to_string(),
            args: args.to_vec(),
            cwd: cwd.map(String::from),
            timeout_ms: step_timeout_ms,
        },
        STEP_MAX_TIMEOUT_MS,
    ) {
        Ok(v) => v,
        Err(e) => return StepEnd::Error(e),
    };
    let mut prepared = tokio::select! {
        biased;
        _ = cancel.notified() => return StepEnd::Cancelled,
        _ = tokio::time::sleep_until(deadline.into()) => return StepEnd::TimedOut,
        prepared = sandbox_program_command(engine, &validated.program, args, &validated.cwd) => match prepared {
            Ok(p) => p,
            Err(e) => return StepEnd::Error(e),
        },
    };
    if cancel.is_cancelled() {
        return StepEnd::Cancelled;
    }
    if Instant::now() >= deadline {
        return StepEnd::TimedOut;
    }
    prepared.cmd.stdin(std::process::Stdio::null());
    prepared.cmd.stdout(std::process::Stdio::piped());
    prepared.cmd.stderr(std::process::Stdio::piped());
    prepared.cmd.kill_on_drop(true);

    let mut child = match prepared.cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return StepEnd::Error(ToolError::Io(std::io::Error::other(format!(
                "failed to spawn step: {e}"
            ))));
        }
    };
    let group = prepared.process_group(&child);

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let mut tasks = Vec::new();
    if let Some(out) = stdout {
        tasks.push(spawn_drain(out, Arc::clone(sink)));
    }
    if let Some(err) = stderr {
        tasks.push(spawn_drain(err, Arc::clone(sink)));
    }
    let guards = prepared.guards;

    // Step timeout is the smaller of the requested timeout and the remaining
    // job deadline.
    let remaining = deadline.saturating_duration_since(Instant::now());
    let timeout = remaining
        .min(validated.timeout)
        .max(Duration::from_millis(1));

    let wait = match wait_for_child(&mut child, timeout, Some(cancel), group).await {
        Ok(w) => w,
        Err(e) => {
            for t in tasks {
                join_drain(t).await;
            }
            return StepEnd::Error(e);
        }
    };
    for t in tasks {
        join_drain(t).await;
    }
    drop(guards);
    match wait {
        ChildWait::Exited(code) => StepEnd::Exited(code.unwrap_or(-1)),
        ChildWait::TimedOut => StepEnd::TimedOut,
        ChildWait::Cancelled => StepEnd::Cancelled,
    }
}

fn job_output(job: &Arc<Mutex<Job>>) -> Arc<Mutex<CappedBuffer>> {
    job.lock()
        .map(|j| Arc::clone(&j.output))
        .unwrap_or_else(|_| Arc::new(Mutex::new(CappedBuffer::new(JOB_OUT_CAP))))
}

fn snapshot(job: &Arc<Mutex<Job>>) -> Result<JobSnapshot, ToolError> {
    let mut j = job
        .lock()
        .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
    let (output, truncated) = match j.output.lock() {
        Ok(buf) => (buf.render_string(), buf.is_truncated()),
        Err(_) => (String::new(), false),
    };
    let first_delivery = !j.reported && j.status.is_done();
    if first_delivery {
        j.reported = true;
    }
    Ok(JobSnapshot {
        job_id: j.id.clone(),
        status: j.status,
        mode: j.mode,
        group: j.group.clone(),
        created_ms: j.created_ms,
        finished_ms: j.finished_ms,
        elapsed_ms: j.finished_ms.map_or_else(
            || j.started.elapsed().as_millis() as u64,
            |end| end.saturating_sub(j.created_ms),
        ),
        step_results: j.step_results.clone(),
        output,
        truncated: truncated || j.restored_truncated,
        error: j.error.clone(),
        reported: j.reported,
    })
}

fn lookup(jobs: &Jobs, job_id: &str) -> Result<Arc<Mutex<Job>>, ToolError> {
    jobs.inner
        .lock()
        .map_err(|_| ToolError::Internal("job table poisoned".into()))?
        .get(job_id)
        .cloned()
        .ok_or_else(|| {
            ToolError::InvalidInput(format!(
                "unknown job '{job_id}'; list active jobs via jobs action=\"list\""
            ))
        })
}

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
    // Subscribe under the status lock so completion cannot race past the waiter.
    let notified = {
        let j = job
            .lock()
            .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
        (!j.status.is_done()).then(|| j.notify.clone().notified_owned())
    };
    if let Some(notified) = notified {
        let _ = tokio::time::timeout(timeout, notified).await;
    }
    snapshot(job)
}

fn get(jobs: &Jobs, job_id: &str) -> Result<JobsOutput, ToolError> {
    snapshot(&lookup(jobs, job_id)?).map(JobsOutput::Snapshot)
}

fn list(jobs: &Jobs, group: Option<&str>) -> Result<JobsOutput, ToolError> {
    let map = jobs
        .inner
        .lock()
        .map_err(|_| ToolError::Internal("job table poisoned".into()))?;
    let mut rows: Vec<JobListEntry> = map
        .values()
        .filter_map(|j| j.lock().ok())
        .filter(|j| group.is_none_or(|g| j.group.as_deref() == Some(g)))
        .map(|j| JobListEntry {
            job_id: j.id.clone(),
            status: j.status,
            mode: j.mode,
            group: j.group.clone(),
            created_ms: j.created_ms,
            finished_ms: j.finished_ms,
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
            let _ = &j;
            drop(j);
            persist(jobs, &job);
            notify(&job);
            return Ok(JobsOutput::Cancel {
                job_id: job_id.to_string(),
                status: "cancelled".into(),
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

/// `parallel` = start a parallel-mode job + inline wait; on timeout the
/// surviving job's id is returned so the caller can poll it later.
async fn parallel(
    engine: Arc<WorkspaceEngine>,
    calls: Vec<JobToolCall>,
    timeout_ms: Option<u64>,
) -> Result<JobsOutput, ToolError> {
    if calls.is_empty() {
        return Err(ToolError::InvalidInput("calls must not be empty".into()));
    }
    if calls.len() > MAX_PARALLEL_CALLS {
        return Err(ToolError::InvalidInput(format!(
            "calls exceeds limit ({MAX_PARALLEL_CALLS})"
        )));
    }
    let timeout = timeout_ms
        .unwrap_or(WAIT_DEFAULT_MS)
        .clamp(100, WAIT_MAX_MS);
    let steps = calls
        .into_iter()
        .map(|c| JobStep::Tool {
            tool: c.tool,
            arguments: c.arguments,
        })
        .collect();

    let job = enqueue(
        engine,
        JobMode::Parallel,
        steps,
        None,
        JOB_DEFAULT_TIMEOUT_MS,
        true,
    )
    .await?;
    let snap = wait_for_snapshot(&job, Duration::from_millis(timeout)).await?;
    let job_id = snap.job_id;
    if matches!(snap.status, JobStatus::Queued | JobStatus::Running) {
        return Ok(JobsOutput::ParallelRunning {
            job_id,
            status: snap.status,
            note: "foreground wait ended; poll via jobs action=\"get\"",
        });
    }
    Ok(JobsOutput::ParallelDone {
        job_id,
        status: snap.status,
        results: snap.step_results,
        output: snap.output,
    })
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
            let result = run_step(&engine, &job, index, &step, &cancel, deadline).await;
            job.lock().unwrap().step_results.push(result);
        }));
    }
    for (index, handle) in handles.into_iter().enumerate() {
        if let Err(err) = handle.await {
            job.lock().unwrap().step_results.push(StepResult {
                index,
                kind: "tool",
                status: "error",
                exit_code: None,
                error_code: Some(ToolErrorCode::InternalError),
                error: Some(format!("parallel step worker failed: {err}")),
            });
        }
    }
}

fn persist(jobs: &Jobs, job: &Arc<Mutex<Job>>) {
    if jobs.is_stopped() {
        return;
    }
    let dir = {
        let Ok(guard) = jobs.dir.lock() else {
            return;
        };
        let Some(dir) = guard.as_ref() else {
            return;
        };
        dir.clone()
    };
    let file = {
        let j = match job.lock() {
            Ok(j) => j,
            Err(_) => return,
        };
        let (output_tail, output_truncated) = match j.output.lock() {
            Ok(buf) => {
                let rendered = buf.render_string();
                let start = rendered
                    .ceil_char_boundary(rendered.len().saturating_sub(PERSISTED_TAIL_BYTES));
                (
                    Some(rendered[start..].to_owned()),
                    start != 0 || buf.is_truncated(),
                )
            }
            Err(_) => (None, false),
        };
        JobFile {
            id: j.id.clone(),
            group: j.group.clone(),
            mode: j.mode,
            status: j.status,
            steps: j.steps.clone(),
            step_results: j
                .step_results
                .iter()
                .map(|r| StepResultSerde {
                    index: r.index,
                    kind: r.kind.to_string(),
                    status: r.status.to_string(),
                    exit_code: r.exit_code,
                    error_code: r.error_code,
                    error: r.error.clone(),
                })
                .collect(),
            error: j.error.clone(),
            output_tail,
            output_truncated,
            created_ms: j.created_ms,
            finished_ms: j.finished_ms,
        }
    };
    // Hold `jobs.dir` across the write+rename and check `is_stopped` so
    // `stop_all_and_archive` cannot race with an in-flight persistence write.
    let Ok(guard) = jobs.dir.lock() else {
        return;
    };
    if jobs.is_stopped() {
        return;
    }
    let Some(active_dir) = guard.as_ref() else {
        return;
    };
    if active_dir != &dir {
        return;
    }
    let path = active_dir.join(format!("{}.json", file.id));
    let tmp = active_dir.join(format!(".{}.json.tmp", file.id));
    if let Ok(bytes) = serde_json::to_vec_pretty(&file)
        && fs::write(&tmp, bytes).is_ok()
    {
        let _ = fs::rename(&tmp, &path);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use mcptun_protocol::Capabilities;
    use serde_json::json;
    use tokio::sync::Notify;
    use uuid::Uuid;

    use super::{JOB_OUT_CAP, Job, JobMode, JobStatus, now_ms, run_job};
    use crate::WorkspaceEngine;
    use crate::cancel::CancelFlag;
    use crate::capbuf::CappedBuffer;
    use crate::tools::jobs::{JobStep, JobToolCall, JobsArgs, JobsOutput, execute};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-jobs-{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn list_call() -> JobToolCall {
        JobToolCall {
            tool: "list_dir".into(),
            arguments: json!({}),
        }
    }

    fn list_step() -> JobStep {
        JobStep::Tool {
            tool: "list_dir".into(),
            arguments: json!({}),
        }
    }

    #[tokio::test]
    async fn parallel_wait_ends_without_expiring_the_queued_job() {
        let ws = TempDir::new("parallel-wait");
        let engine = Arc::new(WorkspaceEngine::for_tool_jobs(&ws.0));
        let permits = engine
            .jobs
            .slots
            .acquire_many(super::MAX_RUNNING_JOBS as u32)
            .await
            .unwrap();
        let JobsOutput::ParallelRunning {
            job_id,
            status: JobStatus::Queued,
            ..
        } = super::parallel(engine.clone(), vec![list_call(), list_call()], Some(100))
            .await
            .unwrap()
        else {
            panic!("expected a background job")
        };
        let job = super::lookup(&engine.jobs, &job_id).unwrap();
        assert_eq!(super::snapshot(&job).unwrap().status, JobStatus::Queued);
        drop(permits);
        let done = super::wait_for_snapshot(&job, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(done.status, JobStatus::Ok);
        assert_eq!(done.step_results.len(), 2);
        assert!(done.step_results.iter().all(|r| r.status == "ok"));
    }

    #[tokio::test]
    async fn parallel_worker_failure_cannot_be_reported_as_success() {
        use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta};

        let ws = TempDir::new("parallel-worker");
        let mut engine = WorkspaceEngine::for_tool_jobs(&ws.0);
        engine.registry.register_async(
            ToolMeta {
                name: "panic_test",
                capability: ToolCapability::Read,
                allow_in_job: true,
                description: ToolDescription::Static("test"),
                annotations: ToolAnnotations::Static(|| json!({})),
            },
            |_, _: serde_json::Value| async { panic!("test worker panic") },
            |_: &()| String::new(),
        );
        let calls = vec![
            list_call(),
            JobToolCall {
                tool: "panic_test".into(),
                arguments: json!({}),
            },
        ];
        let JobsOutput::ParallelDone {
            status, results, ..
        } = super::parallel(Arc::new(engine), calls, None)
            .await
            .unwrap()
        else {
            panic!("expected completed job")
        };
        assert_eq!(status, JobStatus::Failed);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].status, "ok");
        assert_eq!(results[1].index, 1);
        assert_eq!(
            results[1].error_code,
            Some(mcptun_protocol::ToolErrorCode::InternalError)
        );
    }

    #[tokio::test]
    async fn serial_and_parallel_share_admission_and_retention() {
        let ws = TempDir::new("admission");
        let engine = Arc::new(WorkspaceEngine::for_tool_jobs(&ws.0));
        let permits = engine
            .jobs
            .slots
            .acquire_many(super::MAX_RUNNING_JOBS as u32)
            .await
            .unwrap();
        let start = || super::start(engine.clone(), vec![list_step()], None, None, false);
        for _ in 0..super::MAX_RUNNING_JOBS + super::MAX_QUEUED_JOBS {
            start().await.unwrap();
        }
        assert!(
            start()
                .await
                .unwrap_err()
                .to_string()
                .contains("queue is full")
        );
        assert!(
            super::parallel(engine.clone(), vec![list_call()], Some(100))
                .await
                .unwrap_err()
                .to_string()
                .contains("queue is full")
        );
        drop(permits);
        engine.jobs.wait_for_active_runners().await;
        let oldest = {
            let map = engine.jobs.inner.lock().unwrap();
            let (id, job) = map.iter().next().unwrap();
            job.lock().unwrap().created_ms = 0;
            id.clone()
        };
        let existing = engine.jobs.inner.lock().unwrap().len();
        for _ in existing..=super::MAX_JOBS_RETAINED {
            super::parallel(engine.clone(), vec![list_call()], None)
                .await
                .unwrap();
        }
        let map = engine.jobs.inner.lock().unwrap();
        assert_eq!(map.len(), super::MAX_JOBS_RETAINED);
        assert!(!map.contains_key(&oldest));
    }

    #[tokio::test]
    async fn job_deadline_interrupts_an_inflight_async_tool_and_stops_the_plan() {
        use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta};
        let ws = TempDir::new("step-deadline");
        let mut engine = WorkspaceEngine::for_tool_jobs(&ws.0);
        let entered = Arc::new(Notify::new());
        let signal = entered.clone();
        engine.registry.register_async(
            ToolMeta {
                name: "pending_test",
                capability: ToolCapability::Read,
                allow_in_job: true,
                description: ToolDescription::Static("test"),
                annotations: ToolAnnotations::Static(|| json!({})),
            },
            move |_, _: serde_json::Value| {
                signal.notify_one();
                std::future::pending()
            },
            |_: &()| String::new(),
        );
        let engine = Arc::new(engine);
        let steps = vec![
            JobStep::Tool {
                tool: "pending_test".into(),
                arguments: json!({}),
            },
            list_step(),
        ];
        let JobsOutput::Started { job_id, .. } =
            super::start(engine.clone(), steps, None, Some(1000), true)
                .await
                .unwrap()
        else {
            panic!("expected job id")
        };
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        let JobsOutput::Snapshot(done) = super::wait(&engine.jobs, &job_id, Some(3000))
            .await
            .unwrap()
        else {
            panic!("expected snapshot")
        };
        assert_eq!(done.status, JobStatus::Timeout);
        assert_eq!(done.step_results.len(), 1);
        assert_eq!(done.step_results[0].status, "timeout");
        assert_eq!(
            engine.jobs.slots.available_permits(),
            super::MAX_RUNNING_JOBS
        );
    }

    #[tokio::test]
    async fn job_deadline_limits_nested_run_command() {
        let ws = TempDir::new("run-deadline");
        let engine = Arc::new(
            WorkspaceEngine::open(
                &ws.0,
                Capabilities {
                    net: true,
                    ..Capabilities::read_exec()
                },
            )
            .unwrap(),
        );
        if !engine.capabilities().exec {
            eprintln!("skipping nested command deadline test (no working read-only sandbox)");
            return;
        }
        let step = JobStep::Tool {
            tool: "run_command".into(),
            arguments: json!({
                "action":"run", "program":"sleep", "args":["4"], "timeout_ms":10000
            }),
        };
        let JobsOutput::Started { job_id, .. } =
            super::start(engine.clone(), vec![step], None, Some(1000), false)
                .await
                .unwrap()
        else {
            panic!("expected job id")
        };
        let JobsOutput::Snapshot(done) = super::wait(&engine.jobs, &job_id, Some(3000))
            .await
            .unwrap()
        else {
            panic!("expected snapshot")
        };
        assert_eq!(done.status, JobStatus::Timeout);
        assert_eq!(done.step_results[0].status, "timeout");
        assert!(done.output.contains("tool run_command"));
    }

    #[tokio::test]
    async fn job_deadline_closes_an_inflight_session_command() {
        use crate::session::{session_command, start_session};
        let ws = TempDir::new("session-deadline");
        let engine = Arc::new(
            WorkspaceEngine::open(
                &ws.0,
                Capabilities {
                    net: true,
                    ..Capabilities::read_exec()
                },
            )
            .unwrap(),
        );
        if !engine.capabilities().exec {
            eprintln!("skipping session deadline test (no working read-only sandbox)");
            return;
        }
        let id = start_session(&engine, None).await.unwrap().session_id;
        let step = JobStep::Tool {
            tool: "run_command".into(),
            arguments: json!({
                "action":"session_command", "session_id":id, "command":"sleep 4"
            }),
        };
        let JobsOutput::Started { job_id, .. } =
            super::start(engine.clone(), vec![step], None, Some(1000), false)
                .await
                .unwrap()
        else {
            panic!("expected job id")
        };
        let JobsOutput::Snapshot(done) = super::wait(&engine.jobs, &job_id, Some(3000))
            .await
            .unwrap()
        else {
            panic!("expected snapshot")
        };
        assert_eq!(done.status, JobStatus::Timeout);
        assert!(
            session_command(&engine, &id, "echo stale", None)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn job_deadline_wakes_a_queued_runner_without_a_free_slot() {
        let ws = TempDir::new("queue-deadline");
        let engine = Arc::new(WorkspaceEngine::for_tool_jobs(&ws.0));
        let _permits = engine
            .jobs
            .slots
            .acquire_many(super::MAX_RUNNING_JOBS as u32)
            .await
            .unwrap();
        let JobsOutput::Started { job_id, .. } =
            super::start(engine.clone(), vec![list_step()], None, Some(1000), false)
                .await
                .unwrap()
        else {
            panic!("expected job id")
        };
        let JobsOutput::Snapshot(job) = super::wait(&engine.jobs, &job_id, Some(3000))
            .await
            .unwrap()
        else {
            panic!("expected snapshot")
        };
        assert_eq!(job.status, JobStatus::Timeout);
        assert!(job.step_results.is_empty());
    }

    #[tokio::test]
    async fn serial_and_parallel_tool_steps_recheck_after_admission() {
        for parallel in [false, true] {
            let ws = TempDir::new("tool-recheck");
            let engine = Arc::new(WorkspaceEngine::for_tool_jobs(&ws.0));
            let args = if parallel {
                JobsArgs::Parallel {
                    calls: vec![JobToolCall {
                        tool: "list_dir".into(),
                        arguments: json!({}),
                    }],
                    timeout_ms: None,
                }
            } else {
                JobsArgs::Start {
                    steps: vec![JobStep::Tool {
                        tool: "list_dir".into(),
                        arguments: json!({}),
                    }],
                    group: None,
                    timeout_ms: None,
                    continue_on_error: None,
                }
            };
            // Both jobs spawn their runner before yielding on this single-thread runtime.
            let (result, ()) = tokio::join!(
                biased;
                execute(Arc::clone(&engine), args),
                async { fs::create_dir(ws.0.join(".env")).unwrap() }
            );
            let id = match result.unwrap() {
                JobsOutput::Started { job_id, .. } | JobsOutput::ParallelDone { job_id, .. } => {
                    job_id
                }
                other => panic!("unexpected job response: {other:?}"),
            };
            engine.jobs.wait_for_active_runners().await;
            let JobsOutput::Snapshot(job) = super::get(&engine.jobs, &id).unwrap() else {
                panic!("expected job snapshot");
            };
            assert_eq!(job.status, JobStatus::Failed);
            assert_eq!(job.step_results.len(), 1);
            assert_eq!(
                job.step_results[0].error_code,
                Some(mcptun_protocol::ToolErrorCode::PermissionDenied)
            );
            assert!(
                job.step_results[0]
                    .error
                    .as_deref()
                    .unwrap()
                    .contains("SensitiveFileMaskingUnavailable")
            );
            assert!(job.output.is_empty());
            assert!(engine.capabilities().exec);
            fs::remove_dir(ws.0.join(".env")).unwrap();
            let recovered = super::parallel(
                Arc::clone(&engine),
                vec![JobToolCall {
                    tool: "list_dir".into(),
                    arguments: json!({}),
                }],
                None,
            )
            .await
            .unwrap();
            assert!(matches!(
                recovered,
                JobsOutput::ParallelDone {
                    status: JobStatus::Ok,
                    ..
                }
            ));
        }
    }

    #[tokio::test]
    async fn finished_job_wakes_late_waiters_and_retains_tool_error_codes() {
        let ws = TempDir::new("completed");
        let state = TempDir::new("history");
        let open = || {
            Arc::new(
                WorkspaceEngine::for_tool_jobs(&ws.0)
                    .with_state_dir(&state.0, "proj")
                    .unwrap(),
            )
        };
        let engine = open();
        let JobsOutput::ParallelDone {
            job_id,
            results,
            output,
            ..
        } = execute(
            Arc::clone(&engine),
            JobsArgs::Parallel {
                calls: vec![JobToolCall {
                    tool: "read_files".into(),
                    arguments: json!({"files":[]}),
                }],
                timeout_ms: None,
            },
        )
        .await
        .unwrap()
        else {
            panic!("expected completed job");
        };
        assert_eq!(
            results[0].error_code,
            Some(mcptun_protocol::ToolErrorCode::InvalidInput)
        );
        engine.jobs.wait_for_active_runners().await;
        for instance in [engine, open()] {
            let JobsOutput::Snapshot(snap) = tokio::time::timeout(
                Duration::from_secs(1),
                super::wait(&instance.jobs, &job_id, None),
            )
            .await
            .expect("completed jobs must not wait for another notification")
            .unwrap() else {
                panic!("expected snapshot");
            };
            assert_eq!(snap.step_results, results);
            assert!(!output.is_empty());
            assert_eq!(snap.output, output);
            assert!(!snap.truncated);
        }
    }

    #[tokio::test]
    async fn restored_job_output_keeps_a_bounded_utf8_tail_and_truncation_flag() {
        let ws = TempDir::new("tail");
        let state = TempDir::new("history-tail");
        fs::write(ws.0.join("large"), "\u{20ac}".repeat(6000)).unwrap();
        let open = || {
            Arc::new(
                WorkspaceEngine::for_tool_jobs(&ws.0)
                    .with_state_dir(&state.0, "proj")
                    .unwrap(),
            )
        };
        let engine = open();
        let JobsOutput::ParallelDone { job_id, output, .. } = super::parallel(
            engine.clone(),
            vec![JobToolCall {
                tool: "read_files".into(),
                arguments: json!({"files":[{"path":"large"}]}),
            }],
            None,
        )
        .await
        .unwrap() else {
            panic!("expected completed job")
        };
        engine.jobs.wait_for_active_runners().await;
        let JobsOutput::Snapshot(restored) = super::get(&open().jobs, &job_id).unwrap() else {
            panic!("expected snapshot")
        };
        assert!(restored.truncated);
        assert!((8190..=8192).contains(&restored.output.len()));
        assert!(output.ends_with(&restored.output));
        assert_eq!(
            restored.elapsed_ms,
            restored.finished_ms.unwrap() - restored.created_ms
        );
    }

    #[test]
    fn reload_retains_newest_jobs_and_sweeps_all_unfinished_records() {
        let state = TempDir::new("reload");
        let dir = state.0.join("jobs/test");
        fs::create_dir_all(&dir).unwrap();
        for n in 0..super::MAX_JOBS_RETAINED + 10 {
            let file = json!({"id":format!("job_{n}"), "mode":"serial", "created_ms":n, "status":"running"});
            fs::write(dir.join(format!("job_{n}.json")), file.to_string()).unwrap();
        }
        let jobs = super::Jobs::new();
        jobs.configure_dir(dir.clone()).unwrap();
        assert_eq!(jobs.inner.lock().unwrap().len(), super::MAX_JOBS_RETAINED);
        for n in 0..super::MAX_JOBS_RETAINED + 10 {
            assert_eq!(super::lookup(&jobs, &format!("job_{n}")).is_ok(), n >= 10);
            let file: super::JobFile =
                serde_json::from_slice(&fs::read(dir.join(format!("job_{n}.json"))).unwrap())
                    .unwrap();
            assert_eq!(file.status, JobStatus::Cancelled);
            assert!(file.finished_ms.is_some());
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn temporary_root_read_error_only_fails_the_queued_job() {
        use std::os::unix::fs::PermissionsExt;

        for args in [
            JobsArgs::Start {
                steps: vec![JobStep::Tool {
                    tool: "list_dir".into(),
                    arguments: json!({}),
                }],
                group: None,
                timeout_ms: None,
                continue_on_error: None,
            },
            JobsArgs::Parallel {
                calls: vec![JobToolCall {
                    tool: "list_dir".into(),
                    arguments: json!({}),
                }],
                timeout_ms: None,
            },
        ] {
            let ws = TempDir::new("read-error");
            let state = TempDir::new("read-error-state");
            let eng = Arc::new(
                WorkspaceEngine::for_tool_jobs(&ws.0)
                    .with_state_dir(&state.0, "proj")
                    .unwrap(),
            );
            let perms = fs::metadata(&ws.0).unwrap().permissions();
            // Admit the job, then remove read permission before its runner gets polled.
            let (started, denied) = tokio::join!(
                biased;
                execute(Arc::clone(&eng), args),
                async {
                    fs::set_permissions(&ws.0, fs::Permissions::from_mode(0o100)).unwrap();
                    fs::read_dir(&ws.0).is_err()
                }
            );
            eng.jobs.wait_for_active_runners().await;
            fs::set_permissions(&ws.0, perms).unwrap();
            if !denied {
                return; // Privileged users can still read the directory.
            }
            let id = match started.unwrap() {
                JobsOutput::Started { job_id, .. } | JobsOutput::ParallelRunning { job_id, .. } => {
                    job_id
                }
                JobsOutput::Snapshot(s) => s.job_id,
                JobsOutput::ParallelDone { job_id, .. } => job_id,
                other => panic!("unexpected JobsOutput: {other:?}"),
            };
            let JobsOutput::Snapshot(job) = super::get(&eng.jobs, &id).unwrap() else {
                panic!("expected job snapshot");
            };
            assert_eq!(job.status, JobStatus::Failed);
            assert!(job.error.is_some());
            eng.check_root_live().expect("same root must remain usable");
            let dir = state
                .0
                .join("jobs")
                .join(eng.identity().job_namespace("proj"));
            assert!(dir.join(format!("{id}.json")).is_file());
        }
    }

    #[tokio::test]
    async fn parallel_job_checks_root_at_execution() {
        let parent = TempDir::new("par-root");
        let ws = parent.0.join("proj");
        fs::create_dir_all(&ws).unwrap();
        let eng = Arc::new(WorkspaceEngine::open(&ws, Capabilities::read_only()).unwrap());
        let runner_guard = eng.jobs.try_enter_runner().unwrap();

        let job = Arc::new(Mutex::new(Job {
            id: "job_par_test".into(),
            group: None,
            mode: JobMode::Parallel,
            steps: vec![JobStep::Tool {
                tool: "list_dir".into(),
                arguments: json!({}),
            }],
            status: JobStatus::Queued,
            cancel: CancelFlag::new(),
            deadline: Instant::now() + Duration::from_secs(10),
            continue_on_error: true,
            notify: Arc::new(Notify::new()),
            output: Arc::new(Mutex::new(CappedBuffer::new(JOB_OUT_CAP))),
            step_results: Vec::new(),
            error: None,
            created_ms: now_ms(),
            started: Instant::now(),
            finished_ms: None,
            reported: false,
            restored_truncated: false,
        }));

        fs::rename(&ws, parent.0.join("old")).unwrap();
        fs::create_dir_all(&ws).unwrap();

        run_job(Arc::clone(&eng), Arc::clone(&job), runner_guard).await;

        let j = job.lock().unwrap();
        assert_eq!(j.status, JobStatus::Failed);
        assert!(j.step_results.iter().all(|r| r.status != "ok"));
    }
}
