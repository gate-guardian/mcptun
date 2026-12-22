#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;
    use std::time::Duration;

    use crate::Mount;
    use crate::jobs;
    use crate::test_support::TempDir;
    use mcptun_runtime::jobs::{JobRegistry, JobSnapshot, JobStatus};

    #[tokio::test]
    async fn admission_persists_only_the_snapshot_and_restart_never_replays_the_command() {
        let ws = TempDir::new("admission");
        let state = TempDir::new("history-admission");
        let engine = Arc::new(
            Mount::for_tool_jobs(&ws.0)
                .with_state_dir(&state.0, "proj")
                .unwrap(),
        );
        let job_id = jobs::test_job(&engine, Ok("hello".into())).await;
        let name = format!("{job_id}.json");
        let path = engine.tasks.jobs.history_dir().join(&name);
        let queued = fs::read_to_string(&path).unwrap();
        assert_eq!(
            serde_json::from_str::<JobSnapshot>(&queued).unwrap().status,
            JobStatus::Queued
        );
        engine.tasks.jobs.wait_for_active_runners().await;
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
        let jobs = JobRegistry::open_dir(restart).unwrap();
        let cancelled = jobs::get(&jobs, &job_id).unwrap();
        assert_eq!(cancelled.status, JobStatus::Unknown);
        assert!(cancelled.outcome.is_none());
    }

    #[tokio::test]
    async fn finished_job_wakes_late_waiters_and_retains_tool_error_codes() {
        let ws = TempDir::new("completed");
        let state = TempDir::new("history");
        let open = || {
            Arc::new(
                Mount::for_tool_jobs(&ws.0)
                    .with_state_dir(&state.0, "proj")
                    .unwrap(),
            )
        };
        let engine = open();
        let id = jobs::test_job(&engine, Err(crate::ToolError::InvalidInput("bad".into()))).await;
        let done = jobs::wait(&engine.tasks.jobs, &id, None).await.unwrap();
        assert!(matches!(
            done.outcome,
            Some(mcptun_runtime::report::Outcome::Error {
                error_code: Some(mcptun_protocol::ToolErrorCode::InvalidInput),
                ..
            })
        ));
        assert!(!done.output.is_empty());
        assert!(!done.truncated);
        engine.tasks.jobs.wait_for_active_runners().await;
        for instance in [engine, open()] {
            let snap = tokio::time::timeout(
                Duration::from_secs(1),
                jobs::wait(&instance.tasks.jobs, &done.job_id, None),
            )
            .await
            .expect("completed jobs must not wait for another notification")
            .unwrap();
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
                Mount::for_tool_jobs(&ws.0)
                    .with_state_dir(&state.0, "proj")
                    .unwrap(),
            )
        };
        let engine = open();
        let id = jobs::test_job(&engine, Ok(fs::read_to_string(ws.0.join("large")).unwrap())).await;
        let done = jobs::wait(&engine.tasks.jobs, &id, None).await.unwrap();
        engine.tasks.jobs.wait_for_active_runners().await;
        let restored = jobs::get(&open().tasks.jobs, &done.job_id).unwrap();
        assert!(restored.truncated);
        assert!((8190..=8192).contains(&restored.output.len()));
        assert!(done.output.ends_with(&restored.output));
        assert_eq!(restored.created_ms, done.created_ms);
        assert_eq!(restored.finished_ms, done.finished_ms);
    }
}
