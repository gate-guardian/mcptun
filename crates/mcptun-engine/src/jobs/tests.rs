use std::fs;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use mcptun_protocol::{ToolErrorCode, ToolOutcome};
use serde_json::json;

use super::JobStatus;
use crate::Mount;
use crate::tools::jobs::{JobsArgs, JobsOutput, execute};
use mcptun_runtime::jobs::{JobTarget, WaitMode, WakeOn};

use crate::test_support::TempDir;

#[tokio::test]
async fn queued_actions_verify_after_acquiring_their_slot_or_session_lock() {
    use crate::execution::session;

    let ws = TempDir::new("queued-verification");
    let Some(backend) = crate::test_support::require_sandbox("queued verification test") else {
        return;
    };
    let engine = Arc::new(
        Mount::open_with_sandbox(
            &ws.0,
            mcptun_protocol::Capabilities::read_edit_exec(),
            backend,
        )
        .unwrap(),
    );
    assert!(engine.capabilities().exec);
    // Top-level session_command queued behind full job slots verifies when its job slot opens.
    let id = session::start_session(&engine, None)
        .await
        .unwrap()
        .session_id;
    let job_permits = engine
        .tasks
        .jobs
        .slots()
        .acquire_many(super::MAX_RUNNING_JOBS as u32)
        .await
        .unwrap();
    let before = engine.execution_checks.load(Ordering::Relaxed);
    let (res, ()) = tokio::join!(
        biased;
        engine.call(
            "shell",
            json!({"action":"exec","session_id":id,"command":"true"}),
        ),
        async {
            assert_eq!(engine.execution_checks.load(Ordering::Relaxed), before);
            std::os::unix::fs::symlink(".",ws.0.join(".git")).unwrap();
            drop(job_permits);
        }
    );
    assert!(matches!(
        res,
        mcptun_protocol::ToolOutcome::Report { is_error: true, structured, .. }
            if structured["error_code"] == "permission_denied" && structured["job_id"].is_string()
    ));
    assert_eq!(engine.execution_checks.load(Ordering::Relaxed), before + 1);
    fs::remove_file(ws.0.join(".git")).unwrap();
    assert!(session::lookup(&engine.execution.sessions, &id).is_err());
}

#[tokio::test]
async fn classified_admission_preserves_control_and_query_under_wait_and_execute_saturation() {
    use crate::ToolError;
    use mcptun_runtime::admission::{DeviceRuntime, MAX_DEVICE_EXECUTE, MAX_MOUNT_WAITS};

    let ws_a = TempDir::new("quota-a");
    let ws_b = TempDir::new("quota-b");
    let runtime = Arc::new(DeviceRuntime::new());
    let eng_a = Arc::new(Mount::for_tool_jobs(&ws_a.0).with_runtime(Arc::clone(&runtime)));
    let eng_b = Arc::new(Mount::for_tool_jobs(&ws_b.0).with_runtime(Arc::clone(&runtime)));

    let _permits = eng_a
        .tasks
        .jobs
        .slots()
        .acquire_many(super::MAX_RUNNING_JOBS as u32)
        .await
        .unwrap();

    let job_a = super::test_job(&eng_a, Ok("a".into())).await;
    let job_b = super::test_job(&eng_b, Ok("b".into())).await;
    // Launch 16 concurrent waits on Mount A: 4 admitted, 12 immediately Busy.
    let mut waiters_a = Vec::new();
    let mut busy_count = 0usize;
    for _ in 0..16 {
        let eng = Arc::clone(&eng_a);
        let jid = job_a.clone();
        match eng.admit(
            "jobs",
            json!({"action":"observe","targets":[{"job_id":jid}],"wait_ms":5000}),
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
                json!({"action":"observe","targets":[{"job_id":job_b}],"wait_ms":5000}),
                |_| {},
            )
            .unwrap();
        waiters_b.push(tokio::spawn(call.run()));
    }
    assert!(matches!(
        eng_b.admit(
            "jobs",
            json!({"action":"observe","wait_ms":30000,"targets":[{"job_id":job_b}]}),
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
    // Saturate all 16 device Execute permits too; Query and Control remain available.
    let mut exec_permits = Vec::new();
    for _ in 0..MAX_DEVICE_EXECUTE {
        exec_permits.push(eng_a.admit("find_files", json!({}), |_| {}).unwrap());
    }
    assert!(matches!(
        eng_a.admit("find_files", json!({}), |_| {}),
        Err(ToolError::Busy(_))
    ));
    assert!(matches!(
        eng_a
            .call(
                "jobs",
                json!({"action":"observe","targets":[{"job_id":job_a}]})
            )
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
            .call("shell", json!({"action":"close","session_id":"missing"}))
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
            json!({"program":"sleep","args":["10"],"wait_ms":0}),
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
        json!({"action":"observe","targets":[{"job_id":job_id}],"wait_ms":5000}),
    );
    let _ = tokio::time::timeout(Duration::from_millis(50), wait_fut).await;

    let snap = super::get(&engine.tasks.jobs, &job_id).unwrap();
    assert!(!snap.status.is_done(), "{snap:?}");

    let cancelled = super::cancel(&engine.tasks.jobs, &job_id, 0).await.unwrap();
    assert!(matches!(
        cancelled,
        super::Cancellation { status, .. } if status == "cancelling" || status == "cancelled"
    ));
    let final_snap = super::wait(&engine.tasks.jobs, &job_id, Some(3000))
        .await
        .unwrap();
    assert_eq!(final_snap.status, JobStatus::Cancelled);
}

#[tokio::test]
async fn session_occupancy_blocks_concurrent_command_and_nonblocking_close_and_invalidates_cancelled_id()
 {
    use crate::execution::session;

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
            "shell",
            json!({"action":"exec","session_id":sid,"command":"sleep 10","wait_ms":0}),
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
        json!({"action":"exec","session_id":sid,"command":"echo nope"}),
        json!({"action":"close","session_id":sid}),
    ] {
        let out = tokio::time::timeout(Duration::from_millis(250), engine.call("shell", args))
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
            let s = super::get(&engine.tasks.jobs, &job_id).unwrap();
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
    assert!(session::reap_idle_once(&engine.execution.sessions, Duration::ZERO).is_empty());

    let _ = super::cancel(&engine.tasks.jobs, &job_id, 0).await.unwrap();
    let done = super::wait(&engine.tasks.jobs, &job_id, Some(3000))
        .await
        .unwrap();
    assert_eq!(done.status, JobStatus::Cancelled);

    // Old session ID must be permanently invalidated and unusable.
    let stale = engine
        .call(
            "shell",
            json!({"action":"exec","session_id":sid,"command":"echo after"}),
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
async fn verification_duration_counts_against_execution_deadline() {
    let ws = TempDir::new("verification-budget");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };
    *engine.verification_delay.lock().unwrap() = Some(Duration::from_millis(550));

    // The command has only 150 ms left after verification for a 500 ms sleep.
    let cmd = engine
        .call(
            "run_command",
            json!({"program":"sh","args":["-c","sleep 0.5; echo finished-late"],"timeout_ms":700}),
        )
        .await;
    let cmd_text = cmd.first_text().unwrap();
    assert!(cmd_text.contains("timed_out=true"), "{cmd_text}");
    assert!(!cmd_text.contains("finished-late"), "{cmd_text}");
}

#[tokio::test]
async fn accepted_execution_errors_preserve_job_id_and_error_code() {
    use crate::execution::session;

    let ws = TempDir::new("err-job-id");
    let Some(backend) = crate::test_support::require_sandbox("accepted execution error test")
    else {
        return;
    };
    let engine = Arc::new(
        Mount::open_with_sandbox(
            &ws.0,
            mcptun_protocol::Capabilities::read_edit_exec(),
            backend,
        )
        .unwrap(),
    );
    assert!(engine.capabilities().exec);
    let sid = session::start_session(&engine, None)
        .await
        .unwrap()
        .session_id;

    // Pre-admission validation error never creates a job and carries no job ID.
    let pre = engine
        .call("run_command", json!({"program":"/bin/cat"}))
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
        super::list(&engine.tasks.jobs, Default::default(), 20, None).unwrap(),
        super::JobPage { jobs, .. } if jobs.is_empty()
    ));

    // Introduce a symlinked Git directory after registration so accepted jobs fail in execution.
    std::os::unix::fs::symlink(".", ws.0.join(".git")).unwrap();

    for args in [
        json!({"program":"echo","args":["hi"]}),
        json!({"action":"exec","session_id":sid,"command":"echo hi"}),
    ] {
        let out = engine
            .call(
                if args.get("session_id").is_some() {
                    "shell"
                } else {
                    "run_command"
                },
                args,
            )
            .await;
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
        let snap = super::get(&engine.tasks.jobs, job_id).unwrap();
        assert_eq!(snap.status, JobStatus::Failed, "{snap:?}");
    }
}

#[tokio::test]
async fn multi_job_wait_any_and_all_with_live_streaming_cursors_gap_and_shared_budget() {
    let ws = TempDir::new("1c-wait-stream");
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };

    let spawn = |command: &str| {
        engine.call(
            "run_command",
            json!({"program":"sh","args":["-c",command],"wait_ms":0}),
        )
    };
    let id = |response| {
        let ToolOutcome::Report { structured, .. } = response else {
            panic!("expected admission")
        };
        structured["job_id"].as_str().unwrap().to_owned()
    };
    let fast_id = id(spawn("echo fast-done").await);
    let stream_id = id(spawn("printf 'chunk-one\\n'; sleep 0.45; printf 'chunk-two\\n'").await);
    // mode=any, wake_on=done wakes when fast_id finishes while stream_id is still active.
    let JobsOutput::Observation(any_obs) = crate::tools::jobs::execute(
        Arc::clone(&engine),
        JobsArgs::Observe {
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
    let JobsOutput::Observation(out_obs) = crate::tools::jobs::execute(
        Arc::clone(&engine),
        JobsArgs::Observe {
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
    let JobsOutput::Observation(all_obs) = crate::tools::jobs::execute(
        Arc::clone(&engine),
        JobsArgs::Observe {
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
        let JobsOutput::Observation(page) = crate::tools::jobs::execute(
            Arc::clone(&engine),
            JobsArgs::Observe {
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
    let big_id = id(spawn("yes abcdefghij0123456789 | head -n 4500").await);
    let JobsOutput::Observation(big_done) = crate::tools::jobs::execute(
        Arc::clone(&engine),
        JobsArgs::Observe {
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

    let JobsOutput::Observation(gap_obs) = crate::tools::jobs::execute(
        Arc::clone(&engine),
        JobsArgs::Observe {
            mode: Default::default(),
            wake_on: Default::default(),
            wait_ms: None,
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

    let JobsOutput::Observation(cont_obs) = crate::tools::jobs::execute(
        Arc::clone(&engine),
        JobsArgs::Observe {
            mode: Default::default(),
            wake_on: Default::default(),
            wait_ms: None,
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
    let engine = Arc::new(Mount::for_tool_jobs(&ws.0));
    let _slots = engine
        .tasks
        .jobs
        .slots()
        .acquire_many(super::MAX_RUNNING_JOBS as u32)
        .await
        .unwrap();
    for (args, status) in [
        (
            json!({"program":"true","request_key":"expired","timeout_ms":100}),
            "timeout",
        ),
        (
            json!({"program":"true","request_key":"cancel","wait_ms":0}),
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
            super::cancel(&engine.tasks.jobs, id, 0).await.unwrap();
        }
        tokio::time::timeout(
            Duration::from_secs(2),
            engine.tasks.jobs.wait_for_active_runners(),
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
    assert_eq!(
        super::list(&engine.tasks.jobs, Default::default(), 100, None)
            .unwrap()
            .jobs
            .len(),
        2
    );
    assert_eq!(engine.execution_checks.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn undersized_shared_budget_keeps_the_next_target_at_its_cursor() {
    let ws = TempDir::new("shared-budget");
    let engine = Arc::new(Mount::for_tool_jobs(&ws.0));
    let _slots = engine
        .tasks
        .jobs
        .slots()
        .acquire_many(super::MAX_RUNNING_JOBS as u32)
        .await
        .unwrap();
    let mut targets = Vec::new();
    for bytes in [10, 2048] {
        let job_id = super::test_job(&engine, Ok("done".into())).await;

        let cursor = engine.tasks.jobs.emit(&job_id, &"x".repeat(bytes));

        targets.push(JobTarget { job_id, cursor });
    }
    let JobsOutput::Observation(page) = execute(
        engine.clone(),
        JobsArgs::Observe {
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
        JobsArgs::Observe {
            mode: Default::default(),
            wake_on: Default::default(),
            wait_ms: None,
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
            "action":"observe","targets":[{"job_id":second.job_id,"cursor":second.next_cursor}],"max_bytes":max_bytes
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
        super::cancel(&engine.tasks.jobs, &target.job_id, 0)
            .await
            .unwrap();
    }
    engine.tasks.jobs.wait_for_active_runners().await;
}

#[tokio::test]
async fn observers_reject_invalid_targets_and_bounds() {
    let ws = TempDir::new("job-selectors");
    let engine = Arc::new(Mount::for_tool_jobs(&ws.0));
    let id = super::test_job(&engine, Ok("done".into())).await;
    let target = json!({"job_id": id});
    let reject = async |args: serde_json::Value, expected_substr: &str| {
        let out = engine.call("jobs", args).await;
        match out {
            ToolOutcome::Rejected {
                status: ToolErrorCode::InvalidInput,
                message,
            } => assert!(
                message.to_ascii_lowercase().contains(expected_substr),
                "expected '{expected_substr}' in: {message}"
            ),
            other => panic!("expected InvalidInput containing '{expected_substr}', got {other:?}"),
        }
    };
    for (targets, expected) in [
        (json!([]), "targets"),
        (json!([target, target]), "repeats"),
        (json!(vec![target.clone(); 33]), "targets"),
        (json!([{"job_id": id, "cursor": u64::MAX}]), "cursor"),
        (json!([{"job_id": id}, {"job_id": "unknown"}]), "unknown"),
    ] {
        reject(json!({"action": "observe", "targets": targets}), expected).await;
    }
    for (extra, expected) in [
        (json!({"max_bytes": 0}), "max_bytes"),
        (json!({"max_bytes": 65537}), "max_bytes"),
        (json!({"wait_ms": 300001}), "wait_ms"),
    ] {
        let mut args = json!({"action": "observe", "targets": [target]});
        args.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        reject(args, expected).await;
    }
    engine.tasks.jobs.wait_for_active_runners().await;
}

fn open_idempotent_engine(ws: &TempDir, reason: &str, max_retained: usize) -> Option<Arc<Mount>> {
    let backend = crate::test_support::require_sandbox(reason)?;
    Some(Arc::new(
        Mount::open_with_sandbox(
            &ws.0,
            mcptun_protocol::Capabilities::read_edit_exec(),
            backend,
        )
        .unwrap()
        .with_job_retention(max_retained),
    ))
}

#[tokio::test]
async fn concurrent_retries_execute_once() {
    let ws = TempDir::new("idempotent-concurrent");
    let Some(engine) = open_idempotent_engine(&ws, "concurrent retry test", 4) else {
        return;
    };

    let before_checks = engine.execution_checks.load(Ordering::Relaxed);
    let call_a = engine.call(
        "run_command",
        json!({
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
            "program": "sh"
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
    let super::JobPage { jobs, .. } =
        super::list(&engine.tasks.jobs, Default::default(), 20, None).unwrap();
    assert_eq!(jobs.len(), 1, "concurrent retry created >1 job: {jobs:?}");
}

#[tokio::test]
async fn conflicting_arguments_reject_reused_key() {
    let ws = TempDir::new("idempotent-conflict");
    let Some(engine) = open_idempotent_engine(&ws, "conflicting key test", 4) else {
        return;
    };

    let first = engine
        .call(
            "run_command",
            json!({"program": "echo", "args": ["first"], "request_key": "cmd-key"}),
        )
        .await;
    assert!(matches!(
        first,
        ToolOutcome::Report {
            is_error: false,
            ..
        }
    ));

    let conflict = engine
        .call(
            "run_command",
            json!({"program": "echo", "args": ["different"], "request_key": "cmd-key"}),
        )
        .await;
    assert!(
        matches!(
            conflict,
            ToolOutcome::Rejected {
                status: ToolErrorCode::Conflict,
                ..
            }
        ),
        "{conflict:?}"
    );
}

#[tokio::test]
async fn receipt_survives_history_eviction() {
    let ws = TempDir::new("idempotent-eviction");
    let Some(engine) = open_idempotent_engine(&ws, "history eviction test", 1) else {
        return;
    };

    let first = engine
        .call(
            "run_command",
            json!({"program": "echo", "args": ["hello-once"], "request_key": "cmd-once-1"}),
        )
        .await;
    assert!(matches!(
        first,
        ToolOutcome::Report {
            is_error: false,
            ..
        }
    ));
    let super::JobPage { jobs, .. } =
        super::list(&engine.tasks.jobs, Default::default(), 20, None).unwrap();
    let first_job_id = jobs[0].job_id.clone();

    let second = engine
        .call(
            "run_command",
            json!({"program": "echo", "args": ["evictor"], "request_key": "cmd-two-2"}),
        )
        .await;
    assert!(matches!(
        second,
        ToolOutcome::Report {
            is_error: false,
            ..
        }
    ));
    assert!(matches!(
        super::get(&engine.tasks.jobs, &first_job_id),
        Err(crate::error::ToolError::InvalidInput(_))
    ));

    let JobsOutput::Recovered(rep) = execute(
        Arc::clone(&engine),
        JobsArgs::Recover {
            request_key: "cmd-once-1".into(),
        },
    )
    .await
    .unwrap() else {
        panic!("expected Recovered");
    };
    assert_eq!(rep.status, JobStatus::Ok);
    assert_eq!(rep.job_id.as_deref(), Some(first_job_id.as_str()));
    assert!(rep.history_expired);
    assert!(rep.summary.as_deref().unwrap_or("").contains("hello-once"));
}

#[tokio::test]
async fn accepted_failure_replays_original_error() {
    let ws = TempDir::new("idempotent-failure");
    let Some(engine) = open_idempotent_engine(&ws, "accepted failure replay test", 4) else {
        return;
    };

    std::os::unix::fs::symlink(".", ws.0.join(".git")).unwrap();
    let args = json!({"program": "echo", "args": ["fail"], "request_key": "cmd-fail-1"});
    let fail_1 = engine.call("run_command", args.clone()).await;
    let fail_2 = engine.call("run_command", args).await;
    assert_eq!(fail_1, fail_2);
    assert!(
        matches!(fail_1, ToolOutcome::Report { is_error: true, ref structured, .. }
            if structured["error_code"] == "permission_denied" && structured["job_id"].is_string())
    );
    assert!(fail_1.first_text().unwrap().contains("[job="));
}

#[tokio::test]
async fn restart_forgets_in_memory_receipts() {
    let ws = TempDir::new("idempotent-restart");
    let Some(engine) = open_idempotent_engine(&ws, "restart receipt test", 4) else {
        return;
    };

    let ran = engine
        .call(
            "run_command",
            json!({"program": "echo", "args": ["before-restart"], "request_key": "cmd-restart-1"}),
        )
        .await;
    assert!(matches!(
        ran,
        ToolOutcome::Report {
            is_error: false,
            ..
        }
    ));

    // Confirm the live instance can still recover the receipt before simulating restart.
    let JobsOutput::Recovered(before) = execute(
        Arc::clone(&engine),
        JobsArgs::Recover {
            request_key: "cmd-restart-1".into(),
        },
    )
    .await
    .unwrap() else {
        panic!("expected Recovered");
    };
    assert_eq!(before.status, JobStatus::Ok);

    // Fresh engine on the same workspace must return unknown and create zero jobs.
    let restarted =
        Arc::new(Mount::open(&ws.0, mcptun_protocol::Capabilities::read_write()).unwrap());
    let JobsOutput::Recovered(after) = execute(
        Arc::clone(&restarted),
        JobsArgs::Recover {
            request_key: "cmd-restart-1".into(),
        },
    )
    .await
    .unwrap() else {
        panic!("expected Recovered");
    };
    assert_eq!(after.status, JobStatus::Unknown);
    let super::JobPage { jobs, .. } =
        super::list(&restarted.tasks.jobs, Default::default(), 20, None).unwrap();
    assert!(jobs.is_empty());
}

#[tokio::test]
async fn disconnected_writer_retains_its_key_and_admission_until_commit() {
    use mcptun_protocol::Capabilities;
    use mcptun_runtime::admission::MAX_DEVICE_EXECUTE;

    let ws = TempDir::new("edit-disconnect");
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_write()).unwrap());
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
    let engine = Arc::new(Mount::open(&ws.0, mcptun_protocol::Capabilities::read_write()).unwrap());
    let (release, held) = tokio::sync::oneshot::channel();
    let (entered, ready) = tokio::sync::oneshot::channel();
    let writer = Arc::clone(&engine);
    let front = tokio::spawn(async move {
        crate::receipts::run_direct(
            &writer,
            mcptun_runtime::context::ExecutionContext::top_level(
                writer.lifecycle.root_cancel.clone(),
            ),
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
    assert!(engine.admit("find_files", json!({}), |_| {}).is_err());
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
async fn edit_only_mount_recovers_file_write_once_and_rejects_job_control() {
    use mcptun_protocol::Capabilities;

    let ws = TempDir::new("1c-edit-recover");
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_write()).unwrap());

    let jobs_def = engine
        .tools()
        .into_iter()
        .find(|t| t.name == "jobs")
        .expect("jobs tool should be registered on edit-only mount");
    assert!(jobs_def.description.contains("Recover"));

    let denied = engine
        .call(
            "jobs",
            json!({
                "action": "list"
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
async fn session_command_and_worktree_checkout_deduplicate_by_request_key() {
    use mcptun_protocol::Capabilities;

    let ws = TempDir::new("1c-sess-wt");
    let Some(exec_engine) = ws.read_exec_engine() else {
        return;
    };

    // start_session + session_command deduplication proves single shell execution.
    let s1 = exec_engine
        .call(
            "shell",
            json!({"action":"start","request_key":"sess-init-1"}),
        )
        .await;
    let s2 = exec_engine
        .call(
            "shell",
            json!({"action":"start","request_key":"sess-init-1","cwd":"."}),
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
        "action":"exec",
        "session_id": sid,
        "command": "export MCPTUN_CNT=$((${MCPTUN_CNT:-0}+1)); echo CNT=$MCPTUN_CNT",
        "request_key": "sess-step-1"
    });
    let r1 = exec_engine.call("shell", cmd_args.clone()).await;
    let r2 = exec_engine.call("shell", cmd_args).await;
    let (Some(r1_txt), Some(r2_txt)) = (r1.first_text(), r2.first_text()) else {
        panic!("expected session_command ok");
    };
    assert!(r1_txt.contains("CNT=1"), "{r1_txt}");
    assert!(r2_txt.contains("CNT=1"), "{r2_txt}");

    let r3 = exec_engine
        .call(
            "shell",
            json!({
                "action":"exec",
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

    // worktrees.checkout deduplicates by request_key in a temporary git repo.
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

    let state = TempDir::new("wt-state");
    let wt_engine = Arc::new(
        Mount::open(&git_ws.0, Capabilities::read_write())
            .unwrap()
            .with_state_dir(&state.0, "test")
            .unwrap(),
    );
    let mut first = Box::pin(wt_engine.call(
        "worktrees",
        json!({"action":"checkout","path":".","request_key":"wt-checkout-1"}),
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
            json!({"action":"recover","request_key":"wt-checkout-1"}),
        )
        .await;
    assert!(matches!(wt1.first_text(), Some(text) if text.contains("status=running")));
    let wt2 = wt_engine
        .call(
            "worktrees",
            json!({"action":"checkout","path":".","ref":"HEAD","request_key":"wt-checkout-1"}),
        )
        .await;
    let Some(wt2_txt) = (wt2).first_text().map(str::to_owned) else {
        panic!("expected worktrees.checkout idempotency");
    };
    let checkout: serde_json::Value = serde_json::from_str(&wt2_txt).unwrap();
    let (ws, _) = wt_engine
        .target(checkout["path"].as_str().unwrap())
        .unwrap();
    assert!(ws.root.root().join("README.md").is_file());
    let recovered = wt_engine
        .call(
            "jobs",
            json!({"action":"recover","request_key":"wt-checkout-1"}),
        )
        .await;
    assert!(matches!(recovered.first_text(), Some(text)
        if text.contains("status=ok") && text.contains(&wt2_txt)));

    let wt_conflict = wt_engine
        .call(
            "worktrees",
            json!({"action":"checkout","path":".","ref":"other","request_key":"wt-checkout-1"}),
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

#[tokio::test]
async fn list_pages_keep_order_across_completion_and_reject_mismatched_cursors() {
    let ws = TempDir::new("list-pages");
    let engine = Arc::new(Mount::for_tool_jobs(&ws.0));
    for _ in 0..21 {
        super::test_job(&engine, Ok("private result".into())).await;
    }
    let failed = super::test_job(
        &engine,
        Err(crate::ToolError::InvalidInput("private error".into())),
    )
    .await;
    engine.tasks.jobs.wait_for_active_runners().await;
    let permits = engine
        .tasks
        .jobs
        .slots()
        .acquire_many(super::MAX_RUNNING_JOBS as u32)
        .await
        .unwrap();
    let active = super::test_job(&engine, Ok("active".into())).await;
    let list = |args| engine.call("jobs", args);
    let first = list(json!({"action":"list"})).await;
    assert!(!first.first_text().unwrap().contains("private"));
    let ToolOutcome::Report { structured, .. } = first else {
        panic!()
    };
    let page = structured["jobs"].as_array().unwrap();
    assert_eq!(page.len(), 20);
    assert_eq!(page[0]["job_id"], active);
    assert_eq!(page[0]["name"], "test");
    let cursor = &structured["next_cursor"];
    assert!(cursor.is_string());
    for (filter, count) in [("active", 1), ("failed", 1), ("finished", 22)] {
        let ToolOutcome::Report { structured, .. } =
            list(json!({"action":"list","status":filter,"limit":100})).await
        else {
            panic!()
        };
        assert_eq!(structured["jobs"].as_array().unwrap().len(), count);
        if filter == "failed" {
            assert_eq!(structured["jobs"][0]["job_id"], failed);
        }
    }
    drop(permits);
    engine.tasks.jobs.wait_for_active_runners().await;
    super::test_job(&engine, Ok("new".into())).await;
    let ToolOutcome::Report {
        structured: second, ..
    } = list(json!({"action":"list","cursor":cursor})).await
    else {
        panic!()
    };
    let rest = second["jobs"].as_array().unwrap();
    assert_eq!(rest.len(), 3);
    assert!(second.get("next_cursor").is_none());
    assert!(
        rest.iter()
            .all(|r| page.iter().all(|p| r["job_id"] != p["job_id"]))
    );
    for request in [
        json!({"action":"list","cursor":cursor,"status":"active"}),
        json!({"action":"list","cursor":"invalid"}),
        json!({"action":"list","limit":0}),
        json!({"action":"list","limit":101}),
    ] {
        assert!(matches!(
            list(request).await,
            ToolOutcome::Rejected {
                status: ToolErrorCode::InvalidInput,
                ..
            }
        ));
    }
    engine.tasks.jobs.wait_for_active_runners().await;
}
