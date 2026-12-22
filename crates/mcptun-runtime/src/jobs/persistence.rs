//! Job snapshots, recovery after a restart, and root-change archiving.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

use super::{
    ActiveRunnerGuard, Job, JobRegistry, JobSnapshot, JobStatus, JobTable, MAX_JOBS_RETAINED,
    now_ms, snapshot,
};
use crate::ToolError;
use crate::cancel::CancelFlag;
use crate::capbuf::CappedBuffer;
use crate::events::{EventLog, StreamKind};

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

impl JobRegistry {
    /// Enable persistence: enforce root-change quarantine (if any), sweep
    /// unfinished job files (agent restart -> outcome unknown), and load
    /// finished jobs back into the table for `get`/`list`.
    pub fn open_dir(dir: PathBuf) -> Result<Self, ToolError> {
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
            let Ok(mut file) = read_history(&text) else {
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
    pub async fn archive_after_runners_exit(&self) -> Result<(), ToolError> {
        self.wait_for_active_runners().await;
        if let Some(dir) = &self.dir {
            archive_dir_atomically(dir)?;
        }
        Ok(())
    }
}

// Import older snapshots on read. Keep multi-operation results in the
// transcript rather than attributing an arbitrary step's exit code to the job.
fn read_history(text: &str) -> serde_json::Result<JobSnapshot> {
    let mut raw: serde_json::Value = serde_json::from_str(text)?;
    let steps = raw
        .as_object_mut()
        .and_then(|record| record.remove("step_results"));
    let mut snapshot: JobSnapshot = serde_json::from_value(raw)?;
    if let Some(steps) = steps {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Kind {
            Exec,
            Tool,
        }
        #[derive(serde::Deserialize)]
        struct PreviousStep {
            index: usize,
            kind: Kind,
            #[serde(flatten)]
            outcome: super::Outcome,
        }
        let steps: Vec<PreviousStep> = serde_json::from_value(steps)?;
        if steps.len() == 1 {
            snapshot.outcome = steps.into_iter().next().map(|step| step.outcome);
        } else {
            for step in steps {
                let kind = match step.kind {
                    Kind::Exec => "exec",
                    Kind::Tool => "tool",
                };
                snapshot.output.push_str(&format!(
                    "\nstep {} {kind}: {}",
                    step.index,
                    serde_json::to_string(&step.outcome)?
                ));
            }
        }
    }
    Ok(snapshot)
}

impl JobSnapshot {
    fn into_loaded(self) -> Job {
        let mut output = CappedBuffer::new(PERSISTED_TAIL_BYTES);
        output.push(self.output.as_bytes());
        let mut events = EventLog::new();
        if !self.output.is_empty() {
            events.push(StreamKind::Combined, &self.output);
        }
        Job {
            cwd: self.cwd,
            name: if self.name.is_empty() {
                "job".into()
            } else {
                self.name
            },
            id: self.job_id,
            admit_seq: 0,
            session_id: self.session_id,
            worktree_id: self.worktree_id,
            status: self.status,
            cancel: CancelFlag::new(),
            notify: Arc::new(Notify::new()),
            output,
            events,
            outcome: self.outcome,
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
            // Keep status and codes even for heavily escaped diagnostics.
            file.truncated = true;
            if let Some(error) = &mut file.error {
                error.truncate(error.floor_char_boundary(1024));
            }
            if let Some(super::Outcome::Error { error, .. } | super::Outcome::Unknown { error }) =
                &mut file.outcome
            {
                error.truncate(error.floor_char_boundary(128));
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

    use serde_json::json;

    use super::{JobRegistry, JobSnapshot, JobStatus, MAX_JOBS_RETAINED};

    use crate::jobs;

    #[test]
    fn reload_retains_newest_jobs_and_sweeps_all_unfinished_records() {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("jobs/test");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(".job-tmp-abandoned"), b"partial").unwrap();
        for n in 0..MAX_JOBS_RETAINED + 10 {
            let file = json!({
                "job_id":format!("job_{n}"), "created_ms":n, "status":"running",
                "step_results":[], "output":"", "truncated":false
            });
            fs::write(dir.join(format!("job_{n}.json")), file.to_string()).unwrap();
        }
        let jobs = JobRegistry::open_dir(dir.clone()).unwrap();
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
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("jobs/test");
        let mut jobs = JobRegistry::open_dir(dir.clone()).unwrap();
        jobs.max_retained = 1;
        let jobs = Arc::new(jobs);
        let admit = |n| {
            let file: JobSnapshot = serde_json::from_value(json!({
                "job_id":format!("job_{n}"), "created_ms":n, "status":"failed",
                "outcome":{"status":"error","error":"\u{1}".repeat(100_000),"exit_code":13},
                "output":"", "truncated":false
            }))
            .unwrap();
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
        assert_eq!(result.outcome.unwrap().exit_code(), Some(13));
    }

    #[test]
    fn import_history_keeps_single_exit_codes_and_distinguishes_multi_command_transcripts() {
        let mut old = json!({
            "job_id":"job_old", "created_ms":1, "status":"failed",
            "step_results":[{"index":0,"kind":"tool","status":"error","error":"failed","exit_code":7}],
            "output":"diagnostic", "truncated":false
        });
        let single = super::read_history(&old.to_string()).unwrap();
        assert_eq!(single.outcome.unwrap().exit_code(), Some(7));
        old["step_results"]
            .as_array_mut()
            .unwrap()
            .push(json!({"index":1,"kind":"exec","status":"ok","exit_code":0}));
        let multi = super::read_history(&old.to_string()).unwrap();
        assert!(multi.outcome.is_none());
        assert!(multi.output.starts_with("diagnostic"));
        assert!(multi.output.contains("step 0 tool"));
        assert!(multi.output.contains("step 1 exec"));
        assert_eq!(multi.status, JobStatus::Failed);
    }

    #[test]
    fn unknown_records_are_left_untouched() {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("jobs/test");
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
            let jobs = JobRegistry::open_dir(dir.clone()).unwrap();
            assert!(jobs.table().jobs.is_empty());
            assert_eq!(fs::read_to_string(&path).unwrap(), record);
        }
    }
}
