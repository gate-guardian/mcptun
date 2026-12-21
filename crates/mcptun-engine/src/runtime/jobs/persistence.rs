//! Job snapshots, recovery after a restart, and root-change archiving.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

use super::{
    ActiveRunnerGuard, Job, JobSnapshot, JobStatus, JobTable, Jobs, MAX_JOBS_RETAINED, now_ms,
    snapshot,
};
use crate::ToolError;
use crate::runtime::cancel::CancelFlag;
use crate::runtime::capbuf::CappedBuffer;
use crate::runtime::events::{EventLog, StreamKind};

const PERSISTED_TAIL_BYTES: usize = 8 * 1024;
const MAX_SNAPSHOT_BYTES: usize = 128 * 1024;
const ARCHIVE_MARKER_NAME: &str = ".mcptun-archive-pending";

pub(super) fn remove_snapshot(dir: &Path, id: &str) -> std::io::Result<()> {
    match fs::remove_file(dir.join(format!("{id}.json"))) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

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

fn archive_dir_atomically(old_dir: &Path) -> Result<(), ToolError> {
    let state_marker = state_archive_marker_path(old_dir);
    if !old_dir.try_exists()? {
        if let Some(ref sm) = state_marker {
            match fs::remove_file(sm) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(ToolError::Io(e)),
            }
        }
        return Ok(());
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
    Ok(())
}

impl Jobs {
    /// Enable persistence: enforce root-change quarantine (if any), sweep
    /// unfinished job files (agent restart -> outcome unknown), and load
    /// finished jobs back into the table for `get`/`list`.
    pub(crate) fn open_dir(dir: PathBuf) -> Result<Self, ToolError> {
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
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let path = entry.path();
            if path
                .file_name()
                .is_some_and(|n| n.as_encoded_bytes().starts_with(b".job-tmp-"))
            {
                fs::remove_file(path)?;
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("json")
                || entry.metadata()?.len() > MAX_SNAPSHOT_BYTES as u64
            {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(mut file) = serde_json::from_str::<JobSnapshot>(&text) else {
                continue;
            };
            if path.file_stem().and_then(|s| s.to_str()) != Some(&file.job_id)
                || !file.job_id.starts_with("job_")
            {
                continue;
            }
            if !file.status.is_done() {
                file.status = JobStatus::Unknown;
                file.finished_ms = Some(now_ms());
                file.error = Some("agent restarted before job completion".into());
                write_snapshot(&dir, &path, &file)?;
            }
            // Filesystem enumeration order is unrelated to job creation order.
            newest.insert((file.created_ms, file.job_id.clone()), file);
            if newest.len() > MAX_JOBS_RETAINED
                && let Some(((_, id), _)) = newest.pop_first()
            {
                remove_snapshot(&dir, &id)?;
            }
        }
        let jobs = newest
            .into_iter()
            .map(|((_, id), file)| (id, Arc::new(Mutex::new(file.into_loaded()))))
            .collect();
        Ok(Self {
            table: Mutex::new(JobTable {
                jobs,
                ..JobTable::default()
            }),
            dir: Some(dir),
            ..Self::new()
        })
    }

    /// Admission has stopped. Only active runners can still write history.
    pub(crate) async fn archive_after_runners_exit(&self) -> Result<(), ToolError> {
        self.wait_for_active_runners().await;
        if let Some(dir) = &self.dir {
            archive_dir_atomically(dir)?;
        }
        Ok(())
    }
}

impl JobSnapshot {
    fn into_loaded(self) -> Job {
        let mut output = CappedBuffer::new(PERSISTED_TAIL_BYTES);
        output.push(self.output.as_bytes());
        let mut events = EventLog::new();
        if !self.output.is_empty() {
            events.push(None, StreamKind::Combined, &self.output);
        }
        Job {
            id: self.job_id,
            admit_seq: 0,
            group: self.group,
            session_id: self.session_id,
            worktree_id: self.worktree_id,
            status: self.status,
            cancel: CancelFlag::new(),
            notify: Arc::new(Notify::new()),
            output: Arc::new(Mutex::new(output)),
            events,
            step_results: self.step_results,
            error: self.error,
            created_ms: self.created_ms,
            finished_ms: self.finished_ms,
            source_truncated: self.truncated,
            delivery: Default::default(),
            queued_cleanup: super::QueuedCleanup(None),
        }
    }
}

fn write_snapshot(dir: &Path, path: &Path, file: &JobSnapshot) -> std::io::Result<()> {
    let mut tmp = tempfile::Builder::new()
        .prefix(".job-tmp-")
        .tempfile_in(dir)?;
    let encoded = serde_json::to_vec(file)?;
    if encoded.len() > MAX_SNAPSHOT_BYTES {
        return Err(std::io::Error::other("job snapshot exceeds 128 KiB"));
    }
    tmp.write_all(&encoded)?;
    tmp.persist(path)?;
    Ok(())
}

impl ActiveRunnerGuard {
    pub(super) fn persist(&self, job: &Arc<Mutex<Job>>) {
        let Some(dir) = &self.jobs.dir else {
            return;
        };
        let Ok(mut file) = snapshot(job) else {
            return;
        };
        if file.output.len() > PERSISTED_TAIL_BYTES {
            let start = file
                .output
                .ceil_char_boundary(file.output.len() - PERSISTED_TAIL_BYTES);
            file.output.drain(..start);
            file.truncated = true;
        }
        if mcptun_protocol::encoded_size(&file) > MAX_SNAPSHOT_BYTES {
            // Keep status, codes and evidence for every step even for heavily escaped diagnostics.
            file.truncated = true;
            if let Some(error) = &mut file.error {
                error.truncate(error.floor_char_boundary(1024));
            }
            for step in &mut file.step_results {
                if let super::StepOutcome::Error { error, .. } = &mut step.outcome {
                    error.truncate(error.floor_char_boundary(128));
                }
            }
        }
        let path = dir.join(format!("{}.json", file.job_id));
        if let Err(err) = write_snapshot(dir, &path, &file) {
            eprintln!("could not persist job {}: {err}", file.job_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::json;

    use super::{JobSnapshot, JobStatus, Jobs, MAX_JOBS_RETAINED};
    use crate::WorkspaceEngine;
    use crate::runtime::jobs::{self, StepOutcome, StepResult};
    use crate::test_support::TempDir;
    use crate::tools::jobs::{JobToolCall, JobsArgs, JobsOutput, execute};

    #[test]
    fn reload_retains_newest_jobs_and_sweeps_all_unfinished_records() {
        let state = TempDir::new("reload");
        let dir = state.0.join("jobs/test");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(".job-tmp-abandoned"), b"partial").unwrap();
        for n in 0..MAX_JOBS_RETAINED + 10 {
            let file = json!({
                "job_id":format!("job_{n}"), "created_ms":n, "status":"running",
                "step_results":[], "output":"", "truncated":false
            });
            fs::write(dir.join(format!("job_{n}.json")), file.to_string()).unwrap();
        }
        let jobs = Jobs::open_dir(dir.clone()).unwrap();
        assert!(!dir.join(".job-tmp-abandoned").exists());
        assert_eq!(jobs.table().jobs.len(), MAX_JOBS_RETAINED);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), MAX_JOBS_RETAINED);
        for n in 0..MAX_JOBS_RETAINED + 10 {
            assert_eq!(jobs::lookup(&jobs, &format!("job_{n}")).is_ok(), n >= 10);
            if n < 10 {
                assert!(!dir.join(format!("job_{n}.json")).exists());
                continue;
            }
            let file: JobSnapshot =
                serde_json::from_slice(&fs::read(dir.join(format!("job_{n}.json"))).unwrap())
                    .unwrap();
            assert_eq!(file.status, JobStatus::Unknown);
            assert!(file.finished_ms.is_some());
        }
    }

    #[test]
    fn only_completed_writers_are_evictable_and_large_diagnostics_stay_bounded() {
        let state = TempDir::new("writer-retention");
        let dir = state.0.join("jobs/test");
        let mut jobs = Jobs::open_dir(dir.clone()).unwrap();
        jobs.max_retained = 1;
        let jobs = Arc::new(jobs);
        let admit = |n| {
            let file: JobSnapshot = serde_json::from_value(json!({
                "job_id":format!("job_{n}"), "created_ms":n, "status":"failed",
                "step_results":[{"index":0,"kind":"tool","status":"error","error":"\u{1}".repeat(100_000),"exit_code":13}],
                "output":"", "truncated":false
            })).unwrap();
            let id = file.job_id.clone();
            let job = Arc::new(std::sync::Mutex::new(file.into_loaded()));
            let guard = jobs.admit(id, Arc::clone(&job)).unwrap();
            guard.persist(&job);
            guard
        };
        let slow = admit(0);
        drop(admit(1));
        drop(admit(2));
        assert!(dir.join("job_0.json").is_file());
        assert!(!dir.join("job_1.json").exists());
        drop(slow);
        assert!(!dir.join("job_0.json").exists());
        let data = fs::read(dir.join("job_2.json")).unwrap();
        assert!(data.len() <= super::MAX_SNAPSHOT_BYTES);
        let result: JobSnapshot = serde_json::from_slice(&data).unwrap();
        assert!(result.truncated);
        assert_eq!(result.step_results[0].outcome.exit_code(), Some(13));
    }

    #[test]
    fn step_history_is_typed_and_unknown_records_are_left_untouched() {
        for record in [
            json!({"index":0,"kind":"exec","status":"ok","exit_code":0}),
            json!({"index":1,"kind":"tool","status":"error","error":"invalid input"}),
            json!({"index":2,"kind":"exec","status":"timeout"}),
            json!({"index":3,"kind":"tool","status":"cancelled"}),
        ] {
            let result: StepResult = serde_json::from_value(record.clone()).unwrap();
            assert_eq!(serde_json::to_value(result).unwrap(), record);
        }
        let state = TempDir::new("invalid-records");
        let dir = state.0.join("jobs/test");
        fs::create_dir_all(&dir).unwrap();
        for (kind, status) in [
            ("exec", "skipped"),
            ("unknown", "ok"),
            ("tool", "unexpected"),
        ] {
            let record = json!({
                "job_id":"job_1", "created_ms":1, "status":"running",
                "step_results":[{"index":0,"kind":kind,"status":status}],
                "output":"", "truncated":false
            })
            .to_string();
            let path = dir.join("job_1.json");
            fs::write(&path, &record).unwrap();
            let jobs = Jobs::open_dir(dir.clone()).unwrap();
            assert!(jobs.table().jobs.is_empty());
            assert_eq!(fs::read_to_string(&path).unwrap(), record);
        }
    }

    #[tokio::test]
    async fn admission_persists_only_the_snapshot_and_restart_never_replays_the_plan() {
        let ws = TempDir::new("admission");
        let state = TempDir::new("history-admission");
        let engine = Arc::new(
            WorkspaceEngine::for_tool_jobs(&ws.0)
                .with_state_dir(&state.0, "proj")
                .unwrap(),
        );
        let JobsOutput::Started { job_id, .. } = execute(
            engine.clone(),
            JobsArgs::Start {
                steps: vec![crate::tools::jobs::JobStep::Tool {
                    tool: "list_dirs".into(),
                    arguments: json!({"max_entries":42}),
                }],
                group: None,
                timeout_ms: None,
                continue_on_error: false,
                request_key: None,
            },
        )
        .await
        .unwrap() else {
            panic!("expected job id");
        };
        // Save the admission record before the runner gets its first poll.
        let name = format!("{job_id}.json");
        let path = engine.jobs.dir.as_ref().unwrap().join(&name);
        let queued = fs::read_to_string(&path).unwrap();
        assert_eq!(
            serde_json::from_str::<JobSnapshot>(&queued).unwrap().status,
            JobStatus::Queued
        );
        engine.jobs.wait_for_active_runners().await;
        let completed = fs::read_to_string(path).unwrap();
        assert_eq!(
            serde_json::from_str::<JobSnapshot>(&completed)
                .unwrap()
                .status,
            JobStatus::Ok
        );
        for record in [&queued, &completed] {
            let record: serde_json::Value = serde_json::from_str(record).unwrap();
            assert!(record.get("steps").is_none());
            assert!(record.get("arguments").is_none());
            assert!(!record.to_string().contains("max_entries"));
        }

        let restart = state.0.join("jobs/restart");
        fs::create_dir(&restart).unwrap();
        fs::write(restart.join(name), queued).unwrap();
        let jobs = Jobs::open_dir(restart).unwrap();
        let JobsOutput::Snapshot(cancelled) = jobs::get(&jobs, &job_id).unwrap() else {
            panic!("expected snapshot");
        };
        assert_eq!(cancelled.status, JobStatus::Unknown);
        assert!(cancelled.step_results.is_empty());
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
        let JobsOutput::Snapshot(done) = execute(
            Arc::clone(&engine),
            JobsArgs::Parallel {
                calls: vec![JobToolCall {
                    tool: "read_files".into(),
                    arguments: json!({"files":[]}),
                }],
                timeout_ms: None,
                request_key: None,
            },
        )
        .await
        .unwrap() else {
            panic!("expected completed job");
        };
        assert!(matches!(
            done.step_results[0].outcome,
            StepOutcome::Error {
                error_code: Some(mcptun_protocol::ToolErrorCode::InvalidInput),
                ..
            }
        ));
        assert!(!done.output.is_empty());
        assert!(!done.truncated);
        engine.jobs.wait_for_active_runners().await;
        for instance in [engine, open()] {
            let JobsOutput::Snapshot(snap) = tokio::time::timeout(
                Duration::from_secs(1),
                jobs::wait(&instance.jobs, &done.job_id, None),
            )
            .await
            .expect("completed jobs must not wait for another notification")
            .unwrap() else {
                panic!("expected snapshot");
            };
            assert_eq!(snap, done);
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
        let JobsOutput::Snapshot(done) = jobs::parallel(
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
        let JobsOutput::Snapshot(restored) = jobs::get(&open().jobs, &done.job_id).unwrap() else {
            panic!("expected snapshot")
        };
        assert!(restored.truncated);
        assert!((8190..=8192).contains(&restored.output.len()));
        assert!(done.output.ends_with(&restored.output));
        assert_eq!(restored.created_ms, done.created_ms);
        assert_eq!(restored.finished_ms, done.finished_ms);
    }
}
