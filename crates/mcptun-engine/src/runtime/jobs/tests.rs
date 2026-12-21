use std::fs;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mcptun_protocol::{ToolErrorCode, ToolOutcome};
use serde_json::json;
use tokio::sync::Notify;

use super::{JobStatus, StepOutcome};
use crate::WorkspaceEngine;
use crate::registry::JobVerification;
use crate::tools::jobs::{
    JobStep, JobTarget, JobToolCall, JobsArgs, JobsOutput, WaitMode, WakeOn, execute,
};

use crate::test_support::TempDir;

fn list_call() -> JobToolCall {
    JobToolCall {
        tool: "list_dirs".into(),
        arguments: json!({}),
    }
}

fn list_step() -> JobStep {
    JobStep::Tool {
        tool: "list_dirs".into(),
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
    let JobsOutput::Snapshot(queued) =
        super::parallel(engine.clone(), vec![list_call(), list_call()], Some(100))
            .await
            .unwrap()
    else {
        panic!("expected a background job")
    };
    assert_eq!(queued.status, JobStatus::Queued);
    let job = super::lookup(&engine.jobs, &queued.job_id).unwrap();
    assert_eq!(super::snapshot(&job).unwrap().status, JobStatus::Queued);
    drop(permits);
    let done = super::wait_for_snapshot(&job, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(done.status, JobStatus::Ok);
    assert_eq!(done.step_results.len(), 2);
    assert!(
        done.step_results
            .iter()
            .all(|r| matches!(r.outcome, StepOutcome::Ok { .. }))
    );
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
        |_| {
            (
                JobVerification::BeforeDispatch,
                crate::AdmissionClass::Execute,
            )
        },
    );
    let calls = vec![
        list_call(),
        JobToolCall {
            tool: "panic_test".into(),
            arguments: json!({}),
        },
    ];
    let JobsOutput::Snapshot(done) = super::parallel(Arc::new(engine), calls, None)
        .await
        .unwrap()
    else {
        panic!("expected completed job")
    };
    assert_eq!(done.status, JobStatus::Failed);
    let results = done.step_results;
    assert_eq!(results.len(), 2);
    assert!(matches!(results[0].outcome, StepOutcome::Ok { .. }));
    assert_eq!(results[1].index, 1);
    assert!(matches!(
        results[1].outcome,
        StepOutcome::Error {
            error_code: Some(ToolErrorCode::InternalError),
            ..
        }
    ));
}

#[tokio::test]
async fn serial_and_parallel_share_admission_and_retention() {
    let ws = TempDir::new("admission");
    let state = TempDir::new("retained-history");
    let engine = Arc::new(
        WorkspaceEngine::for_tool_jobs(&ws.0)
            .with_state_dir(&state.0, "proj")
            .unwrap(),
    );
    let dir = engine.jobs.dir.as_ref().unwrap();
    let permits = engine
        .jobs
        .slots
        .acquire_many(super::MAX_RUNNING_JOBS as u32)
        .await
        .unwrap();
    let start = || super::start(engine.clone(), vec![list_step()], None, None, false);
    for _ in 0..super::MAX_RUNNING_JOBS + super::MAX_QUEUED_JOBS {
        start().unwrap();
    }
    assert!(start().unwrap_err().to_string().contains("queue is full"));
    assert_eq!(
        fs::read_dir(dir).unwrap().count(),
        super::MAX_RUNNING_JOBS + super::MAX_QUEUED_JOBS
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
        let table = engine.jobs.table();
        let (id, job) = table.jobs.iter().next().unwrap();
        job.lock().unwrap().created_ms = 0;
        id.clone()
    };
    let existing = engine.jobs.table().jobs.len();
    for _ in existing..=super::MAX_JOBS_RETAINED {
        super::parallel(engine.clone(), vec![list_call()], None)
            .await
            .unwrap();
    }
    let table = engine.jobs.table();
    assert_eq!(table.jobs.len(), super::MAX_JOBS_RETAINED);
    assert!(!table.jobs.contains_key(&oldest));
    assert!(!dir.join(format!("{oldest}.json")).exists());
    assert_eq!(fs::read_dir(dir).unwrap().count(), super::MAX_JOBS_RETAINED);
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
        |_| {
            (
                JobVerification::BeforeDispatch,
                crate::AdmissionClass::Execute,
            )
        },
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
        super::start(engine.clone(), steps, None, Some(1000), true).unwrap()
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
    assert_eq!(done.error.as_deref(), Some("job exceeded its deadline"));
    assert_eq!(done.step_results.len(), 1);
    assert_eq!(done.step_results[0].outcome, StepOutcome::Timeout);
    assert_eq!(
        engine.jobs.slots.available_permits(),
        super::MAX_RUNNING_JOBS
    );
}

#[tokio::test]
async fn job_deadline_limits_nested_run_command() {
    let ws = TempDir::new("run-deadline");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };
    let step = JobStep::Tool {
        tool: "run_command".into(),
        arguments: json!({
            "action":"run", "program":"sleep", "args":["4"], "timeout_ms":10000
        }),
    };
    let JobsOutput::Started { job_id, .. } =
        super::start(engine.clone(), vec![step], None, Some(1000), false).unwrap()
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
    assert_eq!(done.step_results[0].outcome, StepOutcome::Timeout);
    assert!(done.output.contains("tool run_command"));
}

#[tokio::test]
async fn job_deadline_closes_an_inflight_session_command() {
    use crate::runtime::session::{session_command, start_session};
    let ws = TempDir::new("session-deadline");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };
    let id = start_session(&engine, None).await.unwrap().session_id;
    let step = JobStep::Tool {
        tool: "run_command".into(),
        arguments: json!({
            "action":"session_command", "session_id":id, "command":"sleep 4"
        }),
    };
    let JobsOutput::Started { job_id, .. } =
        super::start(engine.clone(), vec![step], None, Some(1000), false).unwrap()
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
        super::start(engine.clone(), vec![list_step()], None, Some(1000), false).unwrap()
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
async fn each_tool_action_verifies_once_per_job_step() {
    let ws = TempDir::new("step-verification");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };
    let step = async |tool: &str, arguments: serde_json::Value| {
        let before = engine.execution_checks.load(Ordering::Relaxed);
        let call = JobToolCall {
            tool: tool.into(),
            arguments,
        };
        let JobsOutput::Snapshot(job) = super::parallel(engine.clone(), vec![call], Some(5000))
            .await
            .unwrap()
        else {
            panic!("expected job snapshot");
        };
        assert_eq!(job.status, JobStatus::Ok, "{job:?}");
        assert_eq!(
            engine.execution_checks.load(Ordering::Relaxed),
            before + 1,
            "{job:?}"
        );
    };

    step("list_dirs", json!({})).await;
    step("run_command", json!({"action":"run","program":"true"})).await;
    step("run_command", json!({"action":"start_session"})).await;
    let id = engine
        .sessions
        .lock()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    step(
        "run_command",
        json!({"action":"session_command","session_id":id,"command":"true"}),
    )
    .await;
    step(
        "run_command",
        json!({"action":"close_session","session_id":id}),
    )
    .await;
    assert!(engine.sessions.lock().unwrap().is_empty());
}

#[tokio::test]
async fn queued_actions_verify_after_acquiring_their_slot_or_session_lock() {
    use crate::runtime::session;

    let ws = TempDir::new("queued-verification");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };
    for step in [
        JobStep::Tool {
            tool: "run_command".into(),
            arguments: json!({"action":"run","program":"true"}),
        },
        JobStep::Exec {
            program: "true".into(),
            args: vec![],
            cwd: None,
            timeout_ms: None,
            allowed_exit_codes: Default::default(),
        },
    ] {
        let slots = &engine.exec_semaphore;
        let permits = slots
            .acquire_many(slots.available_permits() as u32)
            .await
            .unwrap();
        let before = engine.execution_checks.load(Ordering::Relaxed);
        let cancel = super::CancelFlag::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let output = Arc::new(Mutex::new(super::CappedBuffer::new(1024)));
        let job = Arc::new(Mutex::new(super::Job {
            id: "job_q".into(),
            admit_seq: 0,
            group: None,
            session_id: None,
            worktree_id: None,
            status: JobStatus::Running,
            cancel: cancel.clone(),
            notify: Arc::new(tokio::sync::Notify::new()),
            output: Arc::clone(&output),
            events: super::EventLog::new(),
            step_results: Vec::new(),
            error: None,
            created_ms: 0,
            finished_ms: None,
            source_truncated: false,
            delivery: Default::default(),
            queued_cleanup: super::QueuedCleanup(None),
        }));
        let (result, ()) = tokio::join!(
            biased;
            super::run_step(&engine, &job, 0, step, &cancel, deadline),
            async {
                assert_eq!(engine.execution_checks.load(Ordering::Relaxed), before);
                fs::create_dir(ws.0.join(".env")).unwrap();
                drop(permits);
            }
        );
        let outcome = result.outcome;
        assert!(
            matches!(
                outcome,
                StepOutcome::Error {
                    error_code: Some(ToolErrorCode::PermissionDenied),
                    ..
                }
            ),
            "{outcome:?}"
        );
        assert_eq!(engine.execution_checks.load(Ordering::Relaxed), before + 1);
        fs::remove_dir(ws.0.join(".env")).unwrap();
    }

    // Top-level session_command queued behind full job slots verifies when its job slot opens.
    let id = session::start_session(&engine, None)
        .await
        .unwrap()
        .session_id;
    let job_permits = engine
        .jobs
        .slots
        .acquire_many(super::MAX_RUNNING_JOBS as u32)
        .await
        .unwrap();
    let before = engine.execution_checks.load(Ordering::Relaxed);
    let (res, ()) = tokio::join!(
        biased;
        engine.call(
            "run_command",
            json!({"action":"session_command","session_id":id,"command":"true"}),
        ),
        async {
            assert_eq!(engine.execution_checks.load(Ordering::Relaxed), before);
            fs::create_dir(ws.0.join(".env")).unwrap();
            drop(job_permits);
        }
    );
    assert!(matches!(
        res,
        mcptun_protocol::ToolOutcome::Report { is_error: true, structured, .. }
            if structured["error_code"] == "permission_denied" && structured["job_id"].is_string()
    ));
    assert_eq!(engine.execution_checks.load(Ordering::Relaxed), before + 1);
    fs::remove_dir(ws.0.join(".env")).unwrap();
    assert!(session::lookup(&engine.sessions, &id).is_err());
}

#[tokio::test]
async fn serial_and_parallel_tool_steps_recheck_after_admission() {
    for parallel in [false, true] {
        let ws = TempDir::new("tool-recheck");
        let engine = Arc::new(WorkspaceEngine::for_tool_jobs(&ws.0));
        let args = if parallel {
            JobsArgs::Parallel {
                calls: vec![JobToolCall {
                    tool: "list_dirs".into(),
                    arguments: json!({}),
                }],
                timeout_ms: None,
                request_key: None,
            }
        } else {
            JobsArgs::Start {
                steps: vec![JobStep::Tool {
                    tool: "list_dirs".into(),
                    arguments: json!({}),
                }],
                group: None,
                timeout_ms: None,
                continue_on_error: false,
                request_key: None,
            }
        };
        // Both jobs spawn their runner before yielding on this single-thread runtime.
        let (result, ()) = tokio::join!(
            biased;
            execute(Arc::clone(&engine), args),
            async { fs::create_dir(ws.0.join(".env")).unwrap() }
        );
        let id = match result.unwrap() {
            JobsOutput::Started { job_id, .. } => job_id,
            JobsOutput::Snapshot(s) => s.job_id,
            other => panic!("unexpected job response: {other:?}"),
        };
        engine.jobs.wait_for_active_runners().await;
        let JobsOutput::Snapshot(job) = super::get(&engine.jobs, &id).unwrap() else {
            panic!("expected job snapshot");
        };
        assert_eq!(job.status, JobStatus::Failed);
        assert_eq!(job.step_results.len(), 1);
        assert!(matches!(
            &job.step_results[0].outcome,
            StepOutcome::Error { error, error_code: Some(ToolErrorCode::PermissionDenied), .. }
                if error.contains("SensitiveFileMaskingUnavailable")
        ));
        assert!(job.output.is_empty());
        assert!(engine.capabilities().exec);
        fs::remove_dir(ws.0.join(".env")).unwrap();
        let recovered = super::parallel(
            Arc::clone(&engine),
            vec![JobToolCall {
                tool: "list_dirs".into(),
                arguments: json!({}),
            }],
            None,
        )
        .await
        .unwrap();
        assert!(matches!(recovered, JobsOutput::Snapshot(s) if s.status == JobStatus::Ok));
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn temporary_root_read_error_only_fails_the_queued_job() {
    use std::os::unix::fs::PermissionsExt;

    for args in [
        JobsArgs::Start {
            steps: vec![JobStep::Tool {
                tool: "list_dirs".into(),
                arguments: json!({}),
            }],
            group: None,
            timeout_ms: None,
            continue_on_error: false,
            request_key: None,
        },
        JobsArgs::Parallel {
            calls: vec![JobToolCall {
                tool: "list_dirs".into(),
                arguments: json!({}),
            }],
            timeout_ms: None,
            request_key: None,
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
            JobsOutput::Started { job_id, .. } => job_id,
            JobsOutput::Snapshot(s) => s.job_id,
            other => panic!("unexpected JobsOutput: {other:?}"),
        };
        let JobsOutput::Snapshot(job) = super::get(&eng.jobs, &id).unwrap() else {
            panic!("expected job snapshot");
        };
        assert_eq!(job.status, JobStatus::Failed);
        assert!(job.error.is_some());
        eng.check_root_live().expect("same root must remain usable");
        let dir = state.0.join("jobs").join(eng.root.job_namespace("proj"));
        assert!(dir.join(format!("{id}.json")).is_file());
    }
}

#[tokio::test]
async fn parallel_job_checks_root_at_execution() {
    let parent = TempDir::new("par-root");
    let ws = parent.0.join("proj");
    fs::create_dir_all(&ws).unwrap();
    let eng = Arc::new(WorkspaceEngine::for_tool_jobs(&ws));
    let (result, ()) = tokio::join!(
        biased;
        super::parallel(eng.clone(), vec![list_call()], Some(1000)),
        async {
            fs::rename(&ws, parent.0.join("old")).unwrap();
            fs::create_dir(&ws).unwrap();
        }
    );
    let JobsOutput::Snapshot(job) = result.unwrap() else {
        panic!("expected snapshot");
    };
    assert_eq!(job.status, JobStatus::Failed);
    assert!(job.step_results.is_empty());
    assert!(eng.is_root_replaced());
}

#[tokio::test]
async fn finish_on_cancel_step_preserves_report_when_cancelled_or_past_deadline() {
    use crate::ToolError;
    use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta};

    let setup = |fail: bool| {
        let ws = TempDir::new("finish-on-cancel");
        let mut engine = WorkspaceEngine::for_tool_jobs(&ws.0);
        let entered = Arc::new(Notify::new());
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let entered_hook = Arc::clone(&entered);
        let rx = Arc::new(std::sync::Mutex::new(rx));
        engine.registry.register_sync(
            ToolMeta {
                name: "sync_writer_test",
                capability: ToolCapability::Read,
                allow_in_job: true,
                description: ToolDescription::Static("test"),
                annotations: ToolAnnotations::Static(|| json!({})),
            },
            move |_, _: serde_json::Value| {
                entered_hook.notify_one();
                rx.lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
                if fail {
                    Err(ToolError::Conflict("rollback detail".into()))
                } else {
                    Ok("wrote-side-effect".to_string())
                }
            },
            |out| out.clone(),
        );
        (ws, Arc::new(engine), entered, tx)
    };

    let writer_step = || JobStep::Tool {
        tool: "sync_writer_test".into(),
        arguments: json!({}),
    };

    // 1. Single-step writer succeeds while cancel races in -> job is Ok and preserves output.
    {
        let (_ws, engine, entered, tx) = setup(false);
        let JobsOutput::Started { job_id, .. } =
            super::start(engine.clone(), vec![writer_step()], None, None, false).unwrap()
        else {
            panic!("expected job id");
        };
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        super::cancel(&engine.jobs, &job_id).unwrap();
        tx.send(()).unwrap();
        let JobsOutput::Snapshot(done) = super::wait(&engine.jobs, &job_id, Some(3000))
            .await
            .unwrap()
        else {
            panic!("expected snapshot");
        };
        assert_eq!(done.status, JobStatus::Ok);
        assert_eq!(done.step_results.len(), 1);
        assert_eq!(
            done.step_results[0].outcome,
            StepOutcome::Ok { exit_code: None }
        );
        assert!(done.output.contains("wrote-side-effect"), "{}", done.output);
    }

    // 2. Two-step plan cancelled mid-step-0 -> job is Cancelled, step 1 skipped, step 0 report kept.
    {
        let (_ws, engine, entered, tx) = setup(false);
        let JobsOutput::Started { job_id, .. } = super::start(
            engine.clone(),
            vec![writer_step(), list_step()],
            None,
            None,
            false,
        )
        .unwrap() else {
            panic!("expected job id");
        };
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        super::cancel(&engine.jobs, &job_id).unwrap();
        tx.send(()).unwrap();
        let JobsOutput::Snapshot(done) = super::wait(&engine.jobs, &job_id, Some(3000))
            .await
            .unwrap()
        else {
            panic!("expected snapshot");
        };
        assert_eq!(done.status, JobStatus::Cancelled);
        assert_eq!(done.error.as_deref(), Some("job cancelled"));
        assert_eq!(done.step_results.len(), 1);
        assert_eq!(
            done.step_results[0].outcome,
            StepOutcome::Ok { exit_code: None }
        );
        assert!(done.output.contains("wrote-side-effect"), "{}", done.output);
    }

    // 3. Single-step writer fails with rollback detail while cancelled -> job is Failed and keeps error.
    {
        let (_ws, engine, entered, tx) = setup(true);
        let JobsOutput::Started { job_id, .. } =
            super::start(engine.clone(), vec![writer_step()], None, None, false).unwrap()
        else {
            panic!("expected job id");
        };
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        super::cancel(&engine.jobs, &job_id).unwrap();
        tx.send(()).unwrap();
        let JobsOutput::Snapshot(done) = super::wait(&engine.jobs, &job_id, Some(3000))
            .await
            .unwrap()
        else {
            panic!("expected snapshot");
        };
        assert_eq!(done.status, JobStatus::Failed);
        assert_eq!(done.step_results.len(), 1);
        assert!(matches!(
            &done.step_results[0].outcome,
            StepOutcome::Error {
                error_code: Some(ToolErrorCode::Conflict),
                error,
                ..
            } if error.contains("rollback detail")
        ));
    }

    // 4. Two-step plan exceeds deadline during step 0 -> job is Timeout, step 1 skipped, step 0 kept.
    {
        let (_ws, engine, entered, tx) = setup(false);
        let JobsOutput::Started { job_id, .. } = super::start(
            engine.clone(),
            vec![writer_step(), list_step()],
            None,
            Some(1000),
            false,
        )
        .unwrap() else {
            panic!("expected job id");
        };
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        tx.send(()).unwrap();
        let JobsOutput::Snapshot(done) = super::wait(&engine.jobs, &job_id, Some(3000))
            .await
            .unwrap()
        else {
            panic!("expected snapshot");
        };
        assert_eq!(done.status, JobStatus::Timeout);
        assert_eq!(done.error.as_deref(), Some("job exceeded its deadline"));
        assert_eq!(done.step_results.len(), 1);
        assert_eq!(
            done.step_results[0].outcome,
            StepOutcome::Ok { exit_code: None }
        );
        assert!(done.output.contains("wrote-side-effect"), "{}", done.output);
    }
}

#[tokio::test]
async fn parent_jobs_filling_all_job_slots_still_run_nested_steps_without_deadlock() {
    let ws = TempDir::new("parent-full");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };

    let mut ids = Vec::new();
    for _ in 0..super::MAX_RUNNING_JOBS {
        let JobsOutput::Started { job_id, .. } = super::start(
            Arc::clone(&engine),
            vec![
                JobStep::Exec {
                    program: "true".into(),
                    args: vec![],
                    cwd: None,
                    timeout_ms: None,
                    allowed_exit_codes: Default::default(),
                },
                JobStep::Tool {
                    tool: "run_command".into(),
                    arguments: json!({"action":"run","program":"true"}),
                },
            ],
            None,
            Some(15_000),
            false,
        )
        .unwrap() else {
            panic!("expected job id");
        };
        ids.push(job_id);
    }

    for id in ids {
        let JobsOutput::Snapshot(snap) = tokio::time::timeout(
            Duration::from_secs(15),
            super::wait(&engine.jobs, &id, Some(15_000)),
        )
        .await
        .expect("parent job deadlocked waiting for child slot")
        .unwrap() else {
            panic!("expected snapshot");
        };
        assert_eq!(snap.status, JobStatus::Ok, "{snap:?}");
        assert_eq!(snap.step_results.len(), 2);
    }
}

#[tokio::test]
async fn classified_admission_preserves_control_and_query_under_wait_and_execute_saturation() {
    use crate::ToolError;
    use crate::runtime::admission::{DeviceRuntime, MAX_DEVICE_EXECUTE, MAX_MOUNT_WAITS};

    let ws_a = TempDir::new("quota-a");
    let ws_b = TempDir::new("quota-b");
    let runtime = Arc::new(DeviceRuntime::new());
    let eng_a =
        Arc::new(WorkspaceEngine::for_tool_jobs(&ws_a.0).with_runtime(Arc::clone(&runtime)));
    let eng_b =
        Arc::new(WorkspaceEngine::for_tool_jobs(&ws_b.0).with_runtime(Arc::clone(&runtime)));

    let _permits = eng_a
        .jobs
        .slots
        .acquire_many(super::MAX_RUNNING_JOBS as u32)
        .await
        .unwrap();
    let JobsOutput::Started { job_id: job_a, .. } =
        super::start(Arc::clone(&eng_a), vec![list_step()], None, None, false).unwrap()
    else {
        panic!("expected job_a");
    };
    let JobsOutput::Started { job_id: job_b, .. } =
        super::start(Arc::clone(&eng_b), vec![list_step()], None, None, false).unwrap()
    else {
        panic!("expected job_b");
    };

    // Launch 16 concurrent waits on Mount A: 4 admitted, 12 immediately Busy.
    let mut waiters_a = Vec::new();
    let mut busy_count = 0usize;
    for _ in 0..16 {
        let eng = Arc::clone(&eng_a);
        let jid = job_a.clone();
        match eng.admit(
            "jobs",
            json!({"action":"wait","targets":[{"job_id":jid}],"wait_ms":5000}),
            |_| {},
        ) {
            Ok(call) => {
                waiters_a.push(tokio::spawn(call.run()));
            }
            Err(ToolError::Busy(_)) => busy_count += 1,
            Err(err) => panic!("unexpected wait admission error: {err}"),
        }
    }
    assert_eq!(waiters_a.len(), MAX_MOUNT_WAITS);
    assert_eq!(busy_count, 16 - MAX_MOUNT_WAITS);

    // Fill Mount B's 4 waits as well (device wait quota 8/8 full).
    let mut waiters_b = Vec::new();
    for _ in 0..MAX_MOUNT_WAITS {
        let call = eng_b
            .admit(
                "jobs",
                json!({"action":"wait","targets":[{"job_id":job_b}],"wait_ms":5000}),
                |_| {},
            )
            .unwrap();
        waiters_b.push(tokio::spawn(call.run()));
    }
    assert!(matches!(
        eng_b.admit(
            "jobs",
            json!({"action":"wait","targets":[{"job_id":job_b}]}),
            |_| {}
        ),
        Err(ToolError::Busy(_))
    ));

    // Query and Control still succeed on both mounts while waits are 8/8 full.
    for eng in [&eng_a, &eng_b] {
        assert!(matches!(
            eng.call("jobs", json!({"action":"list"})).await,
            mcptun_protocol::ToolOutcome::Report { .. }
        ));
    }
    // Execute jobs.parallel under wait saturation still admits and returns job_id snapshot immediately.
    let par = eng_a
        .call(
            "jobs",
            json!({"action":"parallel","calls":[{"tool":"list_dirs","arguments":{}}]}),
        )
        .await;
    assert!(
        matches!(par.first_text(), Some(text) if text.contains("# job ")),
        "{par:?}"
    );

    // Saturate all 16 device Execute permits too; Query and Control remain available.
    let mut exec_permits = Vec::new();
    for _ in 0..MAX_DEVICE_EXECUTE {
        exec_permits.push(eng_a.admit("list_dirs", json!({}), |_| {}).unwrap());
    }
    assert!(matches!(
        eng_a.admit("list_dirs", json!({}), |_| {}),
        Err(ToolError::Busy(_))
    ));
    assert!(matches!(
        eng_a
            .call("jobs", json!({"action":"get","targets":[{"job_id":job_a}]}))
            .await,
        mcptun_protocol::ToolOutcome::Report { .. }
    ));
    assert!(matches!(
        eng_b.call("jobs", json!({"action":"cancel","job_id":job_b})).await.first_text(), Some(text) if text.contains("(cancelled)")
    ));
    assert!(matches!(
        eng_a.call("jobs", json!({"action":"cancel","job_id":job_a})).await.first_text(), Some(text) if text.contains("(cancelled)")
    ));
    assert!(matches!(
        eng_a
            .call(
                "run_command",
                json!({"action":"close_session","session_id":"missing"})
            )
            .await,
        mcptun_protocol::ToolOutcome::Report { .. }
    ));

    drop(exec_permits);
    for h in waiters_a.into_iter().chain(waiters_b) {
        let _ = h.await;
    }
}

#[tokio::test]
async fn top_level_command_foreground_wait_returns_job_id_and_continues_on_drop() {
    let ws = TempDir::new("fg-wait");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };

    let Some(text) = (engine
        .call(
            "run_command",
            json!({"action":"run","program":"sleep","args":["10"],"wait_ms":0}),
        )
        .await)
        .first_text()
        .map(str::to_owned)
    else {
        panic!("expected accepted snapshot");
    };
    let job_id = text
        .strip_prefix("# job ")
        .and_then(|s| s.split_whitespace().next())
        .expect("missing # job header")
        .to_string();

    // Wait briefly and drop the foreground wait future; job must keep running.
    let wait_fut = engine.call(
        "jobs",
        json!({"action":"wait","targets":[{"job_id":job_id}],"wait_ms":5000}),
    );
    let _ = tokio::time::timeout(Duration::from_millis(50), wait_fut).await;

    let JobsOutput::Snapshot(snap) = super::get(&engine.jobs, &job_id).unwrap() else {
        panic!("expected snapshot");
    };
    assert!(!snap.status.is_done(), "{snap:?}");

    let cancelled = super::cancel(&engine.jobs, &job_id).unwrap();
    assert!(matches!(
        cancelled,
        JobsOutput::Cancel { status, .. } if status == "cancelling" || status == "cancelled"
    ));
    let JobsOutput::Snapshot(final_snap) = super::wait(&engine.jobs, &job_id, Some(3000))
        .await
        .unwrap()
    else {
        panic!("expected snapshot");
    };
    assert_eq!(final_snap.status, JobStatus::Cancelled);
}

#[tokio::test]
async fn session_occupancy_blocks_concurrent_command_and_nonblocking_close_and_invalidates_cancelled_id()
 {
    use crate::runtime::session;

    let ws = TempDir::new("sess-occ");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };
    let sid = session::start_session(&engine, None)
        .await
        .unwrap()
        .session_id;
    let checks_before = engine.execution_checks.load(Ordering::Relaxed);

    let Some(text) = (engine
        .call(
            "run_command",
            json!({"action":"session_command","session_id":sid,"command":"sleep 10","wait_ms":0}),
        )
        .await)
        .first_text()
        .map(str::to_owned)
    else {
        panic!("expected accepted snapshot");
    };
    let job_id = text
        .strip_prefix("# job ")
        .and_then(|s| s.split_whitespace().next())
        .unwrap()
        .to_string();

    // Concurrent session_command and close_session fail immediately with Busy naming active job_id.
    for args in [
        json!({"action":"session_command","session_id":sid,"command":"echo nope"}),
        json!({"action":"close_session","session_id":sid}),
    ] {
        let out =
            tokio::time::timeout(Duration::from_millis(250), engine.call("run_command", args))
                .await
                .expect("busy session call must not block");
        assert!(
            matches!(
                out,
                mcptun_protocol::ToolOutcome::Rejected {
                    status: ToolErrorCode::Busy,
                    ref message
                } if message.contains(&job_id)
            ),
            "{out:?}"
        );
    }

    // Wait until the session_command job enters Running and starts execution
    // verification before cancelling it so the in-flight shell is killed and
    // the old session_id is invalidated.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let JobsOutput::Snapshot(s) = super::get(&engine.jobs, &job_id).unwrap() else {
                panic!("expected snapshot");
            };
            if s.status == JobStatus::Running
                && engine.execution_checks.load(Ordering::Relaxed) > checks_before
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("session_command job did not enter Running");
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Idle reaper must not reap an active session even with Duration::ZERO TTL.
    assert!(session::reap_idle_once(&engine.sessions, Duration::ZERO).is_empty());

    let _ = super::cancel(&engine.jobs, &job_id).unwrap();
    let JobsOutput::Snapshot(done) = super::wait(&engine.jobs, &job_id, Some(3000))
        .await
        .unwrap()
    else {
        panic!("expected snapshot");
    };
    assert_eq!(done.status, JobStatus::Cancelled);

    // Old session ID must be permanently invalidated and unusable.
    let stale = engine
        .call(
            "run_command",
            json!({"action":"session_command","session_id":sid,"command":"echo after"}),
        )
        .await;
    assert!(
        matches!(
            stale,
            mcptun_protocol::ToolOutcome::Rejected {
                status: ToolErrorCode::Conflict,
                ..
            }
        ),
        "{stale:?}"
    );
}

#[tokio::test]
async fn native_exec_shares_mount_exec_semaphore_with_commands() {
    let ws = TempDir::new("native-sem");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };
    let permits = engine
        .exec_semaphore
        .acquire_many(engine.exec_semaphore.available_permits() as u32)
        .await
        .unwrap();
    let before = engine.execution_checks.load(Ordering::Relaxed);
    let JobsOutput::Started { job_id, .. } = super::start(
        Arc::clone(&engine),
        vec![JobStep::Exec {
            program: "true".into(),
            args: vec![],
            cwd: None,
            timeout_ms: None,
            allowed_exit_codes: Default::default(),
        }],
        None,
        None,
        false,
    )
    .unwrap() else {
        panic!("expected started");
    };
    tokio::task::yield_now().await;
    assert_eq!(engine.execution_checks.load(Ordering::Relaxed), before);
    drop(permits);
    let JobsOutput::Snapshot(done) = super::wait(&engine.jobs, &job_id, Some(3000))
        .await
        .unwrap()
    else {
        panic!("expected snapshot");
    };
    assert_eq!(done.status, JobStatus::Ok);
    assert_eq!(engine.execution_checks.load(Ordering::Relaxed), before + 1);
}

#[tokio::test]
async fn distinct_termination_reasons_for_step_timeout_job_deadline_and_foreground_wait() {
    let ws = TempDir::new("three-timers");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };

    // 1. Foreground wait expires while job keeps running -> returns running snapshot.
    let Some(text) = (engine
        .call(
            "run_command",
            json!({"action":"run","program":"sleep","args":["2"],"timeout_ms":5000,"wait_ms":50}),
        )
        .await)
        .first_text()
        .map(str::to_owned)
    else {
        panic!("expected accepted snapshot");
    };
    assert!(
        text.contains("(running)") || text.contains("(queued)"),
        "{text}"
    );
    let jid = text
        .strip_prefix("# job ")
        .and_then(|s| s.split_whitespace().next())
        .unwrap()
        .to_string();
    let _ = super::cancel(&engine.jobs, &jid);
    let _ = super::wait(&engine.jobs, &jid, Some(3000)).await;

    // 2. Step timeout inside a longer job deadline.
    let JobsOutput::Started {
        job_id: step_jid, ..
    } = super::start(
        Arc::clone(&engine),
        vec![JobStep::Exec {
            program: "sleep".into(),
            args: vec!["5".into()],
            cwd: None,
            timeout_ms: Some(150),
            allowed_exit_codes: Default::default(),
        }],
        None,
        Some(10_000),
        false,
    )
    .unwrap()
    else {
        panic!("expected started");
    };
    let JobsOutput::Snapshot(step_done) = super::wait(&engine.jobs, &step_jid, Some(3000))
        .await
        .unwrap()
    else {
        panic!("expected snapshot");
    };
    assert_eq!(step_done.status, JobStatus::Timeout);
    assert!(step_done.error.is_none(), "{step_done:?}");

    // 3. Job deadline expires before step timeout.
    let JobsOutput::Started {
        job_id: job_jid, ..
    } = super::start(
        Arc::clone(&engine),
        vec![JobStep::Exec {
            program: "sleep".into(),
            args: vec!["5".into()],
            cwd: None,
            timeout_ms: Some(10_000),
            allowed_exit_codes: Default::default(),
        }],
        None,
        Some(1000),
        false,
    )
    .unwrap()
    else {
        panic!("expected started");
    };
    let JobsOutput::Snapshot(job_done) = super::wait(&engine.jobs, &job_jid, Some(3000))
        .await
        .unwrap()
    else {
        panic!("expected snapshot");
    };
    assert_eq!(job_done.status, JobStatus::Timeout);
    assert_eq!(job_done.error.as_deref(), Some("job exceeded its deadline"));
}

#[tokio::test]
async fn cancelled_or_expired_parent_job_does_not_spawn_session() {
    use crate::sandbox::TestScanHook;

    let ws = TempDir::new("parent-sess-cancel");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };

    for make_hook in [
        (|e, r| TestScanHook::PauseBeforeScan {
            entered: e,
            release: r,
        }) as fn(Arc<Notify>, Arc<Notify>) -> TestScanHook,
        |e, r| TestScanHook::PauseAfterScan {
            entered: e,
            release: r,
        },
    ] {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        *engine.scan_hook.lock().unwrap() =
            Some(make_hook(Arc::clone(&entered), Arc::clone(&release)));

        let JobsOutput::Started { job_id, .. } = super::start(
            Arc::clone(&engine),
            vec![JobStep::Tool {
                tool: "run_command".into(),
                arguments: json!({"action":"start_session"}),
            }],
            None,
            Some(10_000),
            false,
        )
        .unwrap() else {
            panic!("expected started");
        };

        tokio::time::timeout(Duration::from_secs(3), entered.notified())
            .await
            .expect("scan hook never entered");
        let _ = super::cancel(&engine.jobs, &job_id).unwrap();
        release.notify_one();

        let JobsOutput::Snapshot(done) = super::wait(&engine.jobs, &job_id, Some(3000))
            .await
            .unwrap()
        else {
            panic!("expected snapshot");
        };
        assert_eq!(done.status, JobStatus::Cancelled, "{done:?}");
        assert!(
            engine.sessions.lock().unwrap().is_empty(),
            "cancelled parent job must not leave a spawned session"
        );
    }

    // Deadline expiring during scan must likewise prevent spawning a session.
    *engine.scan_hook.lock().unwrap() = Some(TestScanHook::Delay(Duration::from_millis(1200)));
    let JobsOutput::Started { job_id, .. } = super::start(
        Arc::clone(&engine),
        vec![JobStep::Tool {
            tool: "run_command".into(),
            arguments: json!({"action":"start_session"}),
        }],
        None,
        Some(1000),
        false,
    )
    .unwrap() else {
        panic!("expected started");
    };
    let JobsOutput::Snapshot(done) = super::wait(&engine.jobs, &job_id, Some(4000))
        .await
        .unwrap()
    else {
        panic!("expected snapshot");
    };
    *engine.scan_hook.lock().unwrap() = None;
    assert_eq!(done.status, JobStatus::Timeout, "{done:?}");
    assert!(
        engine.sessions.lock().unwrap().is_empty(),
        "expired parent job must not spawn a session"
    );
}

#[tokio::test]
async fn scan_duration_counts_against_execution_deadline_for_commands_and_exec() {
    use crate::sandbox::TestScanHook;

    let ws = TempDir::new("scan-budget");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };
    *engine.scan_hook.lock().unwrap() = Some(TestScanHook::Delay(Duration::from_millis(550)));

    // Both entry points have only 150 ms left after the scan for a 500 ms sleep.
    let cmd = engine
        .call(
            "run_command",
            json!({"action":"run","program":"sh","args":["-c","sleep 0.5; echo finished-late"],"timeout_ms":700}),
        )
        .await;
    let cmd_text = cmd.first_text().unwrap();
    assert!(cmd_text.contains("timed_out=true"), "{cmd_text}");
    assert!(!cmd_text.contains("finished-late"), "{cmd_text}");

    let JobsOutput::Started { job_id, .. } = super::start(
        Arc::clone(&engine),
        vec![JobStep::Exec {
            program: "sh".into(),
            args: vec!["-c".into(), "sleep 0.5; echo finished-late".into()],
            cwd: None,
            timeout_ms: Some(700),
            allowed_exit_codes: Default::default(),
        }],
        None,
        Some(5_000),
        false,
    )
    .unwrap() else {
        panic!("expected started");
    };
    let JobsOutput::Snapshot(exec_snap) = super::wait(&engine.jobs, &job_id, Some(5000))
        .await
        .unwrap()
    else {
        panic!("expected snapshot");
    };
    *engine.scan_hook.lock().unwrap() = None;
    assert_eq!(exec_snap.status, JobStatus::Timeout, "{exec_snap:?}");
    assert!(
        !exec_snap.output.contains("finished-late"),
        "{}",
        exec_snap.output
    );
}

#[tokio::test]
async fn accepted_execution_errors_preserve_job_id_and_error_code() {
    use crate::runtime::session;

    let ws = TempDir::new("err-job-id");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };
    let sid = session::start_session(&engine, None)
        .await
        .unwrap()
        .session_id;

    // Pre-admission validation error never creates a job and carries no job ID.
    let pre = engine
        .call("run_command", json!({"action":"run","program":"/bin/cat"}))
        .await;
    assert!(
        matches!(
            pre,
            mcptun_protocol::ToolOutcome::Rejected {
                status: ToolErrorCode::PermissionDenied,
                ref message,
            } if !message.contains("[job=")
        ),
        "{pre:?}"
    );
    assert!(matches!(
        super::list(&engine.jobs, None).unwrap(),
        JobsOutput::List { jobs } if jobs.is_empty()
    ));

    // Introduce an unmaskable directory after registration so accepted jobs fail in execution.
    fs::create_dir_all(ws.0.join(".env.dir")).unwrap();

    for args in [
        json!({"action":"run","program":"echo","args":["hi"]}),
        json!({"action":"session_command","session_id":sid,"command":"echo hi"}),
    ] {
        let out = engine.call("run_command", args).await;
        let mcptun_protocol::ToolOutcome::Report {
            is_error: true,
            ref structured,
            ..
        } = out
        else {
            panic!("expected PermissionDenied with job id, got {out:?}");
        };
        assert_eq!(structured["error_code"], "permission_denied");
        let job_id = structured["job_id"].as_str().unwrap();
        assert!(
            out.first_text()
                .unwrap()
                .ends_with(&format!("[job={job_id}]"))
        );
        let JobsOutput::Snapshot(snap) = super::get(&engine.jobs, job_id).unwrap() else {
            panic!("expected snapshot for {job_id}");
        };
        assert_eq!(snap.status, JobStatus::Failed, "{snap:?}");
    }
}

#[tokio::test]
async fn multi_job_wait_any_and_all_with_live_streaming_cursors_gap_and_shared_budget() {
    let ws = TempDir::new("1c-wait-stream");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };

    let JobsOutput::Started {
        job_id: fast_id, ..
    } = super::dispatch(
        Arc::clone(&engine),
        JobsArgs::Start {
            steps: vec![JobStep::Exec {
                program: "echo".into(),
                args: vec!["fast-done".into()],
                cwd: None,
                timeout_ms: None,
                allowed_exit_codes: Default::default(),
            }],
            group: None,
            timeout_ms: None,
            continue_on_error: false,
            request_key: None,
        },
    )
    .await
    .unwrap()
    else {
        panic!("expected Started");
    };

    let JobsOutput::Started {
        job_id: stream_id, ..
    } = super::dispatch(
        Arc::clone(&engine),
        JobsArgs::Start {
            steps: vec![JobStep::Exec {
                program: "sh".into(),
                args: vec![
                    "-c".into(),
                    "printf 'chunk-one\\n'; sleep 0.45; printf 'chunk-two\\n'".into(),
                ],
                cwd: None,
                timeout_ms: None,
                allowed_exit_codes: Default::default(),
            }],
            group: None,
            timeout_ms: None,
            continue_on_error: false,
            request_key: None,
        },
    )
    .await
    .unwrap()
    else {
        panic!("expected Started");
    };

    // mode=any, wake_on=done wakes when fast_id finishes while stream_id is still active.
    let JobsOutput::Observation(any_obs) = super::dispatch(
        Arc::clone(&engine),
        JobsArgs::Wait {
            targets: vec![
                JobTarget {
                    job_id: fast_id.clone(),
                    cursor: 0,
                },
                JobTarget {
                    job_id: stream_id.clone(),
                    cursor: 0,
                },
            ],
            mode: WaitMode::Any,
            wake_on: WakeOn::Done,
            wait_ms: Some(5000),
            max_bytes: None,
        },
    )
    .await
    .unwrap() else {
        panic!("expected Observation");
    };
    assert_eq!(any_obs.wake, Some((super::WakeReason::Done, WaitMode::Any)));
    assert_eq!(any_obs.jobs[0].job_id, fast_id);
    assert_eq!(any_obs.jobs[0].status, JobStatus::Ok);
    assert_eq!(any_obs.jobs[1].job_id, stream_id);
    assert!(!any_obs.jobs[1].status.is_done(), "{any_obs:?}");

    // wake_on=output wakes live on stdout emission before chunk-two / completion.
    let JobsOutput::Observation(out_obs) = super::dispatch(
        Arc::clone(&engine),
        JobsArgs::Wait {
            targets: vec![JobTarget {
                job_id: stream_id.clone(),
                cursor: 0,
            }],
            mode: WaitMode::Any,
            wake_on: WakeOn::Output,
            wait_ms: Some(5000),
            max_bytes: None,
        },
    )
    .await
    .unwrap() else {
        panic!("expected Observation");
    };
    assert_eq!(
        out_obs.wake,
        Some((super::WakeReason::Output, WaitMode::Any))
    );
    assert_eq!(out_obs.jobs[0].status, JobStatus::Running);
    let live_text: String = out_obs.jobs[0]
        .events
        .iter()
        .map(|e| e.text.as_str())
        .collect();
    assert!(live_text.contains("chunk-one"), "{live_text}");
    assert!(!live_text.contains("chunk-two"), "{live_text}");
    let c1 = out_obs.jobs[0].next_cursor;
    assert!(c1 > 0);

    // Waiting from cursor c1 delivers chunk-two without repeating chunk-one.
    let JobsOutput::Observation(all_obs) = super::dispatch(
        Arc::clone(&engine),
        JobsArgs::Wait {
            targets: vec![
                JobTarget {
                    job_id: fast_id.clone(),
                    cursor: 0,
                },
                JobTarget {
                    job_id: stream_id.clone(),
                    cursor: c1,
                },
            ],
            mode: WaitMode::All,
            wake_on: WakeOn::Done,
            wait_ms: Some(5000),
            max_bytes: None,
        },
    )
    .await
    .unwrap() else {
        panic!("expected Observation");
    };
    assert_eq!(all_obs.wake, Some((super::WakeReason::Done, WaitMode::All)));
    assert_eq!(all_obs.jobs[0].status, JobStatus::Ok);
    assert_eq!(all_obs.jobs[1].status, JobStatus::Ok);
    let tail_text: String = all_obs.jobs[1]
        .events
        .iter()
        .map(|e| e.text.as_str())
        .collect();
    assert!(tail_text.contains("chunk-two"), "{tail_text}");
    assert!(!tail_text.contains("chunk-one"), "{tail_text}");

    // Paginating with a small shared max_bytes across both jobs preserves every sequence number.
    let mut cursors = [0u64, 0u64];
    let mut seqs = [Vec::new(), Vec::new()];
    let mut pages = 0usize;
    loop {
        pages += 1;
        assert!(pages < 64, "pagination did not converge");
        let JobsOutput::Observation(page) = super::dispatch(
            Arc::clone(&engine),
            JobsArgs::Wait {
                targets: vec![
                    JobTarget {
                        job_id: fast_id.clone(),
                        cursor: cursors[0],
                    },
                    JobTarget {
                        job_id: stream_id.clone(),
                        cursor: cursors[1],
                    },
                ],
                mode: WaitMode::All,
                wake_on: WakeOn::Done,
                wait_ms: Some(5000),
                max_bytes: Some(25),
            },
        )
        .await
        .unwrap() else {
            panic!("expected Observation");
        };
        let delivered: usize = page
            .jobs
            .iter()
            .flat_map(|j| &j.events)
            .map(|e| e.bytes)
            .sum();
        assert!(delivered <= 25, "{page:?}");
        let mut any_more = false;
        for (idx, obs) in page.jobs.iter().enumerate() {
            for ev in &obs.events {
                seqs[idx].push(ev.seq);
            }
            cursors[idx] = obs.next_cursor;
            any_more |= obs.has_more;
        }
        if !any_more {
            break;
        }
    }
    assert!(pages >= 2, "expected multiple pages under 25-byte cap");
    for (idx, collected) in seqs.iter().enumerate() {
        let expected: Vec<u64> = (1..=cursors[idx]).collect();
        assert_eq!(collected, &expected);
    }

    // Ring overflow (>64 KiB) surfaces EventGap on stale cursors without crashing.
    let JobsOutput::Started { job_id: big_id, .. } = super::dispatch(
        Arc::clone(&engine),
        JobsArgs::Start {
            steps: vec![JobStep::Exec {
                program: "sh".into(),
                args: vec![
                    "-c".into(),
                    "yes abcdefghij0123456789 | head -n 4500".into(),
                ],
                cwd: None,
                timeout_ms: None,
                allowed_exit_codes: Default::default(),
            }],
            group: None,
            timeout_ms: None,
            continue_on_error: false,
            request_key: None,
        },
    )
    .await
    .unwrap() else {
        panic!("expected Started");
    };
    let JobsOutput::Observation(big_done) = super::dispatch(
        Arc::clone(&engine),
        JobsArgs::Wait {
            targets: vec![JobTarget {
                job_id: big_id.clone(),
                cursor: 0,
            }],
            mode: WaitMode::Any,
            wake_on: WakeOn::Done,
            wait_ms: Some(5000),
            max_bytes: None,
        },
    )
    .await
    .unwrap() else {
        panic!("expected Observation");
    };
    assert_eq!(big_done.jobs[0].status, JobStatus::Ok);
    assert!(big_done.jobs[0].truncated);

    let JobsOutput::Observation(gap_obs) = super::dispatch(
        Arc::clone(&engine),
        JobsArgs::Get {
            targets: vec![JobTarget {
                job_id: big_id.clone(),
                cursor: 0,
            }],
            max_bytes: Some(4096),
        },
    )
    .await
    .unwrap() else {
        panic!("expected Observation");
    };
    let gjob = &gap_obs.jobs[0];
    let gap = gjob.gap.expect("expected gap after ring eviction");
    assert_eq!(gap.missed_from, 1);
    assert!(gap.missed_through >= 1);
    assert_eq!(gap.available_from, gap.missed_through + 1);
    assert_eq!(gap.available_through, gjob.latest_cursor);
    assert!(gjob.has_more);
    assert!(gjob.next_cursor >= gap.available_from);

    let JobsOutput::Observation(cont_obs) = super::dispatch(
        Arc::clone(&engine),
        JobsArgs::Get {
            targets: vec![JobTarget {
                job_id: big_id,
                cursor: gjob.next_cursor,
            }],
            max_bytes: Some(65536),
        },
    )
    .await
    .unwrap() else {
        panic!("expected Observation");
    };
    assert!(cont_obs.jobs[0].gap.is_none());
    assert_eq!(cont_obs.jobs[0].events[0].seq, gjob.next_cursor + 1);
}

#[tokio::test]
async fn cancelled_and_timed_out_queued_submissions_replay_the_original_terminal_state() {
    let ws = TempDir::new("queued-replay");
    let engine = Arc::new(WorkspaceEngine::for_tool_jobs(&ws.0));
    let _slots = engine
        .jobs
        .slots
        .acquire_many(super::MAX_RUNNING_JOBS as u32)
        .await
        .unwrap();
    for (args, status) in [
        (
            json!({"action":"run","program":"true","request_key":"expired","timeout_ms":100}),
            "timeout",
        ),
        (
            json!({"action":"run","program":"true","request_key":"cancel","wait_ms":0}),
            "cancelled",
        ),
    ] {
        let Some(text) = (engine.call("run_command", args.clone()).await)
            .first_text()
            .map(str::to_owned)
        else {
            panic!("expected queued job");
        };
        let id = text
            .strip_prefix("# job ")
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap();
        if status == "cancelled" {
            super::cancel(&engine.jobs, id).unwrap();
        }
        tokio::time::timeout(
            Duration::from_secs(2),
            engine.jobs.wait_for_active_runners(),
        )
        .await
        .unwrap();
        let Some(replay) = (engine.call("run_command", args).await)
            .first_text()
            .map(str::to_owned)
        else {
            panic!("expected replayed terminal job");
        };
        assert!(
            replay.starts_with(&format!("# job {id} ({status})")),
            "{replay}"
        );
        assert!(replay.contains("while queued"), "{replay}");
    }
    assert_eq!(engine.jobs.table().jobs.len(), 2);
    assert_eq!(engine.execution_checks.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn undersized_shared_budget_keeps_the_next_target_at_its_cursor() {
    let ws = TempDir::new("shared-budget");
    let engine = Arc::new(WorkspaceEngine::for_tool_jobs(&ws.0));
    let _slots = engine
        .jobs
        .slots
        .acquire_many(super::MAX_RUNNING_JOBS as u32)
        .await
        .unwrap();
    let mut targets = Vec::new();
    for bytes in [10, 2048] {
        let JobsOutput::Started { job_id, .. } =
            super::start(engine.clone(), vec![list_step()], None, None, false).unwrap()
        else {
            panic!("expected job")
        };
        let job = super::lookup(&engine.jobs, &job_id).unwrap();
        let cursor = job.lock().unwrap().events.latest_seq();
        super::push_event(&job, Some(0), super::StreamKind::Stdout, &"x".repeat(bytes));
        targets.push(JobTarget { job_id, cursor });
    }
    let JobsOutput::Observation(page) = execute(
        engine.clone(),
        JobsArgs::Wait {
            targets: targets.clone(),
            mode: WaitMode::All,
            wake_on: WakeOn::Output,
            wait_ms: Some(1000),
            max_bytes: Some(11),
        },
    )
    .await
    .unwrap() else {
        panic!("expected observation");
    };
    let JobsOutput::Observation(immediate) = execute(
        engine.clone(),
        JobsArgs::Get {
            targets: targets.clone(),
            max_bytes: Some(11),
        },
    )
    .await
    .unwrap() else {
        panic!("expected observation");
    };
    assert_eq!(page.jobs, immediate.jobs);
    assert_eq!(immediate.wake, None);
    assert_eq!(page.jobs[0].events[0].bytes, 10);
    let second = &page.jobs[1];
    assert!(second.events.is_empty() && second.has_more);
    assert_eq!(second.next_cursor, targets[1].cursor);
    assert_eq!(second.required_bytes, Some(2048));
    let get = |max_bytes| {
        json!({
            "action":"get","targets":[{"job_id":second.job_id,"cursor":second.next_cursor}],"max_bytes":max_bytes
        })
    };
    let Some(text) = (engine.call("jobs", get(1)).await)
        .first_text()
        .map(str::to_owned)
    else {
        panic!("expected observation");
    };
    assert!(
        text.contains("has_more=true required_bytes=2048") && !text.contains("stdout:"),
        "{text}"
    );
    let Some(text) = (engine.call("jobs", get(2048)).await)
        .first_text()
        .map(str::to_owned)
    else {
        panic!("expected observation");
    };
    assert!(text.contains(&"x".repeat(2048)) && !text.contains("has_more"));
    for target in targets {
        super::cancel(&engine.jobs, &target.job_id).unwrap();
    }
    engine.jobs.wait_for_active_runners().await;
}

#[tokio::test]
async fn idempotent_concurrent_submissions_conflict_history_eviction_and_restart_unknown() {
    use crate::SandboxBackend;
    use crate::error::ToolError;
    use crate::runtime::jobs::RecoverStatus;
    use crate::sandbox::scan::SensitiveScanBudget;
    use mcptun_protocol::Capabilities;

    let ws = TempDir::new("1c-idempotent");
    let backend = SandboxBackend::detect();
    let net = match &backend {
        SandboxBackend::Bubblewrap { net_isolated, .. } => !net_isolated,
        SandboxBackend::Landlock { abi: 3.., .. } => true,
        _ => {
            eprintln!("skipping command test (requires a read-only sandbox)");
            return;
        }
    };
    let engine = Arc::new(
        WorkspaceEngine::open_with_sandbox_and_budget(
            &ws.0,
            Capabilities {
                net,
                ..Capabilities::read_exec()
            },
            backend,
            SensitiveScanBudget::default(),
        )
        .unwrap()
        .with_job_retention(1)
        .with_receipt_limits(4, Duration::from_millis(250)),
    );

    let before_checks = engine.execution_checks.load(Ordering::Relaxed);
    let call_a = engine.call(
        "run_command",
        json!({
            "action": "run",
            "program": "sh",
            "args": ["-c", "sleep 0.1; echo hello-once"],
            "wait_ms": 5000,
            "request_key": "cmd-once-1"
        }),
    );
    let call_b = engine.call(
        "run_command",
        json!({
            "request_key": "cmd-once-1",
            "wait_ms": 1000,
            "args": ["-c", "sleep 0.1; echo hello-once"],
            "program": "sh",
            "action": "run"
        }),
    );
    let (res_a, res_b) = tokio::join!(call_a, call_b);
    let (Some(text_a), Some(text_b)) = (res_a.first_text(), res_b.first_text()) else {
        panic!("expected both concurrent calls to succeed");
    };
    assert!(text_a.contains("hello-once"), "{text_a}");
    assert!(text_b.contains("hello-once"), "{text_b}");
    assert_eq!(
        engine.execution_checks.load(Ordering::Relaxed),
        before_checks + 1
    );

    let JobsOutput::List { jobs } = super::list(&engine.jobs, None).unwrap() else {
        panic!("expected list");
    };
    assert_eq!(jobs.len(), 1, "concurrent retry created >1 job: {jobs:?}");
    let first_job_id = jobs[0].job_id.clone();

    // Reusing key with different params must reject with Conflict.
    let conflict = engine
        .call(
            "run_command",
            json!({
                "action": "run",
                "program": "echo",
                "args": ["different"],
                "request_key": "cmd-once-1"
            }),
        )
        .await;
    assert!(
        matches!(
            conflict,
            mcptun_protocol::ToolOutcome::Rejected {
                status: ToolErrorCode::Conflict,
                ..
            }
        ),
        "{conflict:?}"
    );

    // Run a second job with a different key to evict first_job_id (max_retained=1).
    let second = engine
        .call(
            "run_command",
            json!({
                "action": "run",
                "program": "echo",
                "args": ["evictor"],
                "request_key": "cmd-two-2"
            }),
        )
        .await;
    assert!(matches!(
        second,
        mcptun_protocol::ToolOutcome::Report { .. }
    ));
    assert!(matches!(
        super::get(&engine.jobs, &first_job_id),
        Err(ToolError::InvalidInput(_))
    ));

    // Independent receipt survives job history eviction and marks history_expired=true.
    let JobsOutput::Recovered(rep) = super::dispatch(
        Arc::clone(&engine),
        JobsArgs::Recover {
            request_key: "cmd-once-1".into(),
        },
    )
    .await
    .unwrap() else {
        panic!("expected Recovered");
    };
    assert_eq!(rep.status, RecoverStatus::Ok);
    assert_eq!(rep.job_id.as_deref(), Some(first_job_id.as_str()));
    assert!(rep.history_expired);
    assert!(rep.summary.as_deref().unwrap_or("").contains("hello-once"));

    // Accepted failure preserves original ToolErrorCode and job_id across retries and recover.
    fs::create_dir_all(ws.0.join(".env.dir")).unwrap();
    let fail_1 = engine
        .call(
            "run_command",
            json!({
                "action": "run",
                "program": "echo",
                "args": ["fail"],
                "request_key": "cmd-fail-1"
            }),
        )
        .await;
    let fail_2 = engine
        .call(
            "run_command",
            json!({
                "action": "run",
                "program": "echo",
                "args": ["fail"],
                "request_key": "cmd-fail-1"
            }),
        )
        .await;
    assert_eq!(fail_1, fail_2);
    assert!(
        matches!(fail_1, ToolOutcome::Report { is_error: true, ref structured, .. }
        if structured["error_code"] == "permission_denied" && structured["job_id"].is_string())
    );
    assert!(fail_1.first_text().unwrap().contains("[job="));

    // After receipt TTL expiry, recover returns unknown without creating any job.
    tokio::time::sleep(Duration::from_millis(280)).await;
    let JobsOutput::Recovered(expired_rep) = super::dispatch(
        Arc::clone(&engine),
        JobsArgs::Recover {
            request_key: "cmd-once-1".into(),
        },
    )
    .await
    .unwrap() else {
        panic!("expected Recovered");
    };
    assert_eq!(expired_rep.status, RecoverStatus::Unknown);
    assert_eq!(engine.jobs.active_runner_count(), 0);

    // Simulating restart: fresh engine returns unknown for prior keys and creates zero jobs.
    let restarted = Arc::new(
        WorkspaceEngine::open(&ws.0, mcptun_protocol::Capabilities::read_write()).unwrap(),
    );
    let JobsOutput::Recovered(restarted_rep) = super::dispatch(
        Arc::clone(&restarted),
        JobsArgs::Recover {
            request_key: "cmd-once-1".into(),
        },
    )
    .await
    .unwrap() else {
        panic!("expected Recovered");
    };
    assert_eq!(restarted_rep.status, RecoverStatus::Unknown);
    let JobsOutput::List { jobs: after_list } = super::list(&restarted.jobs, None).unwrap() else {
        panic!("expected List");
    };
    assert!(after_list.is_empty());
}

#[tokio::test]
async fn disconnected_writer_retains_its_key_and_admission_until_commit() {
    use crate::runtime::admission::MAX_DEVICE_EXECUTE;
    use mcptun_protocol::Capabilities;

    let ws = TempDir::new("edit-disconnect");
    let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_write()).unwrap());
    let args = |path| {
        json!({
            "request_key":"write-once",
            "writes":[{"path":path,"content":"written"}]
        })
    };
    let recover = || {
        engine.call(
            "jobs",
            json!({"action":"recover","request_key":"write-once"}),
        )
    };
    let occupied: Vec<_> = (1..MAX_DEVICE_EXECUTE)
        .map(|_| engine.admit("change_files", args("a"), |_| {}).unwrap())
        .collect();

    // One poll on the current-thread runtime registers the write, before its worker runs.
    let mut call = Box::pin(engine.call("change_files", args("a")));
    std::future::poll_fn(|cx| {
        assert!(call.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(call);
    assert!(matches!(recover().await.first_text(), Some(text) if text.contains("status=running")));
    assert!(matches!(
        engine.admit("change_files", args("b"), |_| {}),
        Err(crate::ToolError::Busy(_))
    ));
    drop(occupied);
    assert!(matches!(
        engine.call("change_files", args("b")).await,
        ToolOutcome::Rejected {
            status: ToolErrorCode::Conflict,
            ..
        }
    ));
    let replay = tokio::time::timeout(
        Duration::from_secs(3),
        engine.call("change_files", args("a")),
    )
    .await
    .unwrap();
    assert!(matches!(replay.first_text(), Some(text) if text.contains("## created a ")));
    assert!(matches!(recover().await.first_text(), Some(text) if text.contains("status=ok")));
    assert_eq!(fs::read_to_string(ws.0.join("a")).unwrap(), "written");
    assert!(!ws.0.join("b").exists());
    let released: Vec<_> = (0..MAX_DEVICE_EXECUTE)
        .map(|_| engine.admit("change_files", args("a"), |_| {}).unwrap())
        .collect();
    assert_eq!(released.len(), MAX_DEVICE_EXECUTE);
}

#[tokio::test]
async fn stopping_waits_for_a_detached_writer_and_rejects_further_admissions() {
    let ws = TempDir::new("writer-drain");
    let engine = Arc::new(
        WorkspaceEngine::open(&ws.0, mcptun_protocol::Capabilities::read_write()).unwrap(),
    );
    let (release, held) = tokio::sync::oneshot::channel();
    let (entered, ready) = tokio::sync::oneshot::channel();
    let writer = Arc::clone(&engine);
    let front = tokio::spawn(async move {
        crate::runtime::receipts::run_direct(
            &writer,
            crate::runtime::context::ExecutionContext::top_level(writer.root_cancel.clone()),
            None,
            async move {
                entered.send(()).unwrap();
                held.await.unwrap();
                Ok(String::new().into())
            },
        )
        .await
    });
    ready.await.unwrap();
    front.abort();
    let _ = front.await;
    engine.stop();
    assert!(engine.admit("list_dirs", json!({}), |_| {}).is_err());
    let drain = engine.drain();
    tokio::pin!(drain);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut drain)
            .await
            .is_err()
    );
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), drain)
        .await
        .unwrap();
}

#[tokio::test]
async fn edit_only_mount_recovers_file_write_once_and_rejects_jobs_start() {
    use mcptun_protocol::Capabilities;

    let ws = TempDir::new("1c-edit-recover");
    let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_write()).unwrap());

    let jobs_def = engine
        .tools()
        .into_iter()
        .find(|t| t.name == "jobs")
        .expect("jobs tool should be registered on edit-only mount");
    assert!(jobs_def.description.contains("recover"));

    let denied = engine
        .call(
            "jobs",
            json!({
                "action": "start",
                "steps": [{"kind":"tool","tool":"list_dirs"}]
            }),
        )
        .await;
    assert!(
        matches!(
            denied,
            mcptun_protocol::ToolOutcome::Rejected {
                status: ToolErrorCode::PermissionDenied,
                ..
            }
        ),
        "{denied:?}"
    );

    let write_args = json!({
        "writes": [{
            "path": "once.txt",
            "content": "created-once\n"
        }],
        "request_key": "edit-create-1"
    });
    let first = engine.call("change_files", write_args.clone()).await;
    let Some(first_text) = (first).first_text().map(str::to_owned) else {
        panic!("expected first write to succeed: {first:?}");
    };
    assert!(first_text.contains("## created once.txt"), "{first_text}");

    // A second create would conflict if the receipt were not replayed.
    let second = engine.call("change_files", write_args).await;
    let Some(second_text) = (second).first_text().map(str::to_owned) else {
        panic!("expected idempotent retry to succeed: {second:?}");
    };
    assert!(second_text.contains("## created once.txt"), "{second_text}");
    assert_eq!(
        fs::read_to_string(ws.0.join("once.txt")).unwrap(),
        "created-once\n"
    );

    let conflict = engine
        .call(
            "change_files",
            json!({
                "writes": [{
                    "path": "once.txt",
                    "content": "mutated\n"
                }],
                "request_key": "edit-create-1"
            }),
        )
        .await;
    assert!(matches!(
        conflict,
        mcptun_protocol::ToolOutcome::Rejected {
            status: ToolErrorCode::Conflict,
            ..
        }
    ));

    let recovered = engine
        .call(
            "jobs",
            json!({"action": "recover", "request_key": "edit-create-1"}),
        )
        .await;
    let Some(rec_text) = (recovered).first_text().map(str::to_owned) else {
        panic!("expected jobs.recover to succeed on edit mount: {recovered:?}");
    };
    assert!(
        rec_text.contains("status=ok tool=change_files")
            && rec_text.contains("## created once.txt"),
        "{rec_text}"
    );
}

#[tokio::test]
async fn session_command_and_worktree_create_deduplicate_by_request_key() {
    use mcptun_protocol::Capabilities;

    let ws = TempDir::new("1c-sess-wt");
    let Some(exec_engine) = ws.read_exec_engine() else {
        return;
    };

    // Reject request_key inside job steps.
    let started = exec_engine
        .call(
            "jobs",
            json!({
                "action": "start",
                "steps": [{
                    "kind": "tool",
                    "tool": "run_command",
                    "arguments": {
                        "action": "run",
                        "program": "true",
                        "request_key": "nested-bad"
                    }
                }]
            }),
        )
        .await;
    let Some(started_txt) = (started).first_text().map(str::to_owned) else {
        panic!("expected start: {started:?}");
    };
    let bad_jid = started_txt
        .strip_prefix("# job ")
        .unwrap()
        .split(' ')
        .next()
        .unwrap()
        .to_string();
    let Some(snap_txt) = (exec_engine
        .call(
            "jobs",
            json!({"action":"wait","targets":[{"job_id":bad_jid}]}),
        )
        .await)
        .first_text()
        .map(str::to_owned)
    else {
        panic!("expected wait");
    };
    assert!(
        snap_txt.contains("request_key is only supported on top-level calls"),
        "{snap_txt}"
    );

    // start_session + session_command deduplication proves single shell execution.
    let s1 = exec_engine
        .call(
            "run_command",
            json!({"action":"start_session","request_key":"sess-init-1"}),
        )
        .await;
    let s2 = exec_engine
        .call(
            "run_command",
            json!({"action":"start_session","request_key":"sess-init-1","cwd":"."}),
        )
        .await;
    let (Some(s1_txt), Some(s2_txt)) = (s1.first_text(), s2.first_text()) else {
        panic!("expected start_session ok");
    };
    assert_eq!(s1_txt, s2_txt);
    let sid = s1_txt
        .strip_prefix("# session ")
        .unwrap()
        .split(' ')
        .next()
        .unwrap()
        .to_string();

    let cmd_args = json!({
        "action": "session_command",
        "session_id": sid,
        "command": "export MCPTUN_CNT=$((${MCPTUN_CNT:-0}+1)); echo CNT=$MCPTUN_CNT",
        "request_key": "sess-step-1"
    });
    let r1 = exec_engine.call("run_command", cmd_args.clone()).await;
    let r2 = exec_engine.call("run_command", cmd_args).await;
    let (Some(r1_txt), Some(r2_txt)) = (r1.first_text(), r2.first_text()) else {
        panic!("expected session_command ok");
    };
    assert!(r1_txt.contains("CNT=1"), "{r1_txt}");
    assert!(r2_txt.contains("CNT=1"), "{r2_txt}");

    let r3 = exec_engine
        .call(
            "run_command",
            json!({
                "action": "session_command",
                "session_id": sid,
                "command": "echo NEXT=$MCPTUN_CNT"
            }),
        )
        .await;
    let Some(r3_txt) = (r3).first_text().map(str::to_owned) else {
        panic!("expected follow-up ok");
    };
    assert!(
        r3_txt.contains("NEXT=1"),
        "expected single increment: {r3_txt}"
    );

    // worktrees.create deduplicates by request_key in a temporary git repo.
    let git_ws = TempDir::new("1c-wt-git");
    for args in [
        &["init"][..],
        &["config", "user.email", "test@example.com"],
        &["config", "user.name", "Test"],
    ] {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(&git_ws.0)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    }
    fs::write(git_ws.0.join("README.md"), "hi\n").unwrap();
    for args in [&["add", "."][..], &["commit", "-m", "init"]] {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(&git_ws.0)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    }

    let wt_engine = Arc::new(WorkspaceEngine::open(&git_ws.0, Capabilities::read_write()).unwrap());
    let mut first = Box::pin(wt_engine.call(
        "worktrees",
        json!({"action":"create","to":"wt-once","request_key":"wt-create-1"}),
    ));
    std::future::poll_fn(|cx| {
        assert!(first.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(first);
    let wt1 = wt_engine
        .call(
            "jobs",
            json!({"action":"recover","request_key":"wt-create-1"}),
        )
        .await;
    assert!(matches!(wt1.first_text(), Some(text) if text.contains("status=running")));
    let wt2 = wt_engine
        .call(
            "worktrees",
            json!({"action":"create","to":"wt-once","ref":"HEAD","request_key":"wt-create-1"}),
        )
        .await;
    let Some(wt2_txt) = (wt2).first_text().map(str::to_owned) else {
        panic!("expected worktrees.create idempotency");
    };
    assert!(wt2_txt.contains("wt-once"));
    assert!(git_ws.0.join("wt-once/README.md").is_file());
    let recovered = wt_engine
        .call(
            "jobs",
            json!({"action":"recover","request_key":"wt-create-1"}),
        )
        .await;
    assert!(matches!(recovered.first_text(), Some(text)
        if text.contains("status=ok") && text.contains(&wt2_txt)));

    let wt_conflict = wt_engine
        .call(
            "worktrees",
            json!({"action":"create","to":"wt-other","request_key":"wt-create-1"}),
        )
        .await;
    assert!(matches!(
        wt_conflict,
        mcptun_protocol::ToolOutcome::Rejected {
            status: ToolErrorCode::Conflict,
            ..
        }
    ));
}
