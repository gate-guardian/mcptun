use std::fs;
use std::path::Path;
use std::sync::Arc;

use mcptun_protocol::{Capabilities, ProbeResult, ToolErrorCode, ToolOutcome};
use serde_json::json;

use crate::WorkspaceEngine;
use crate::runtime::jobs::JobStatus;
use crate::tools::jobs::{JobStep, JobTarget, JobsArgs, JobsOutput, execute as exec_jobs};

use crate::test_support::TempDir;

fn assert_archived(parent: &Path, namespace: &str, job_id: &str) {
    let archived: Vec<_> = fs::read_dir(parent)
        .unwrap()
        .map(Result::unwrap)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(&format!("{namespace}.archived-"))
        })
        .collect();
    assert_eq!(archived.len(), 1);
    assert!(archived[0].path().join(format!("{job_id}.json")).exists());
}

async fn start_list_dirs_job(eng: &Arc<WorkspaceEngine>) -> String {
    match exec_jobs(
        Arc::clone(eng),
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
    )
    .await
    .unwrap()
    {
        JobsOutput::Started { job_id, .. } => job_id,
        other => panic!("expected Started, got {other:?}"),
    }
}

async fn wait_job(eng: &Arc<WorkspaceEngine>, job_id: &str, wait_ms: Option<u64>) -> JobStatus {
    match exec_jobs(
        Arc::clone(eng),
        JobsArgs::Wait {
            targets: vec![JobTarget {
                job_id: job_id.into(),
                cursor: 0,
            }],
            mode: Default::default(),
            wake_on: Default::default(),
            wait_ms,
            max_bytes: None,
        },
    )
    .await
    .unwrap()
    {
        JobsOutput::Observation(obs) => obs.jobs[0].status,
        other => panic!("expected Observation, got {other:?}"),
    }
}

async fn list_jobs(eng: &Arc<WorkspaceEngine>) -> Vec<crate::runtime::jobs::JobListEntry> {
    match exec_jobs(Arc::clone(eng), JobsArgs::List { group: None })
        .await
        .unwrap()
    {
        JobsOutput::List { jobs } => jobs,
        other => panic!("expected List, got {other:?}"),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn queued_job_checks_root_at_execution() {
    let parent = TempDir::new("queued");
    let ws = parent.0.join("proj");
    fs::create_dir(&ws).unwrap();
    let eng = Arc::new(WorkspaceEngine::for_tool_jobs(&ws));
    let started = eng
        .call(
            "jobs",
            json!({
                "action":"start","steps":[{"kind":"tool","tool":"list_dirs","arguments":{}}]
            }),
        )
        .await;
    assert!(matches!(started, ToolOutcome::Report { .. }));
    fs::rename(&ws, parent.0.join("old")).unwrap();
    fs::create_dir(&ws).unwrap();
    let rows = list_jobs(&eng).await;
    let id = &rows[0].job_id;
    let status = wait_job(&eng, id, Some(1000)).await;
    assert_ne!(status, JobStatus::Ok, "job was executed after root changed");
}

#[tokio::test]
async fn root_replacement_waits_for_running_job_before_archiving() {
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
    let ns = eng.root.job_namespace("proj");

    let done_id = start_list_dirs_job(&eng).await;
    let _ = wait_job(&eng, &done_id, None).await;

    let slow_id = match exec_jobs(
        Arc::clone(&eng),
        JobsArgs::Start {
            steps: vec![JobStep::Exec {
                program: "sleep".into(),
                args: vec!["30".into()],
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
    {
        JobsOutput::Started { job_id, .. } => job_id,
        other => panic!("expected Started, got {other:?}"),
    };

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let JobsOutput::Observation(obs) = exec_jobs(
                Arc::clone(&eng),
                JobsArgs::Get {
                    targets: vec![JobTarget {
                        job_id: slow_id.clone(),
                        cursor: 0,
                    }],
                    max_bytes: None,
                },
            )
            .await
            .unwrap() else {
                panic!("expected Observation");
            };
            let snap = &obs.jobs[0];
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

    let JobsOutput::Observation(obs) = exec_jobs(
        Arc::clone(&eng),
        JobsArgs::Get {
            targets: vec![JobTarget {
                job_id: slow_id,
                cursor: 0,
            }],
            max_bytes: None,
        },
    )
    .await
    .unwrap() else {
        panic!("expected Observation");
    };
    let snap_after = &obs.jobs[0];
    assert_ne!(snap_after.status, JobStatus::Running);
    assert_ne!(snap_after.status, JobStatus::Ok);

    let jobs_parent = state_dir.0.join("jobs");
    assert!(
        !jobs_parent.join(&ns).exists(),
        "active jobs dir must not be recreated by late writes after archive"
    );
    assert_archived(&jobs_parent, &ns, &done_id);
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
        eng1.root.job_namespace("same-id"),
        eng2.root.job_namespace("same-id")
    );

    let jid = start_list_dirs_job(&eng1).await;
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
    let ns = eng.root.job_namespace("proj");

    let jid = start_list_dirs_job(&eng).await;
    assert_eq!(wait_job(&eng, &jid, None).await, JobStatus::Ok);

    // Replace workspace directory at the same path
    let moved_old = parent.0.join("proj-old");
    fs::rename(&ws_path, &moved_old).unwrap();
    fs::create_dir_all(&ws_path).unwrap();
    fs::write(ws_path.join("new.txt"), "new\n").unwrap();

    // probe() and call() detect replacement and archive history atomically
    assert!(matches!(eng.probe().await, ProbeResult::Err { .. }));
    assert!(matches!(
        eng.call("list_dirs", json!({})).await,
        ToolOutcome::Rejected {
            status: ToolErrorCode::Conflict,
            ..
        }
    ));

    let jobs_parent = state_dir.0.join("jobs");
    assert!(!jobs_parent.join(&ns).exists());
    assert_archived(&jobs_parent, &ns, &jid);

    let eng_new = Arc::new(
        WorkspaceEngine::for_tool_jobs(&ws_path)
            .with_state_dir(&state_dir.0, "proj")
            .unwrap(),
    );
    assert_ne!(eng_new.root_fingerprint(), orig_fp);
    assert!(list_jobs(&eng_new).await.is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn archive_failure_quarantines_history_until_normal_reopen_can_archive_it() {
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
    let ns = eng.root.job_namespace("proj");
    let jobs_parent = state_dir.0.join("jobs");
    let jid = start_list_dirs_job(&eng).await;
    assert_eq!(wait_job(&eng, &jid, None).await, JobStatus::Ok);

    // Make jobs_parent read-only so rename into archived dir fails
    let orig_perms = fs::metadata(&jobs_parent).unwrap().permissions();
    let mut ro_perms = orig_perms.clone();
    ro_perms.set_mode(0o555);
    fs::set_permissions(&jobs_parent, ro_perms).unwrap();

    fs::rename(&ws_path, parent.0.join("proj-moved")).unwrap();
    fs::create_dir_all(&ws_path).unwrap();

    let outcome = eng.call("list_dirs", json!({})).await;
    let probe_outcome = eng.probe().await;
    match outcome {
        ToolOutcome::Rejected { status, message } => {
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
    drop(eng);

    // While archive is still blocked, normal open().with_state_dir() refuses to load old jobs.
    let blocked_reopen =
        WorkspaceEngine::for_tool_jobs(&ws_path).with_state_dir(&state_dir.0, "proj");
    assert!(
        blocked_reopen
            .unwrap_err()
            .to_string()
            .contains("refusing to load")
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
    assert_archived(&jobs_parent, &ns, &jid);
}
