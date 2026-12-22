use std::path::Path;
use std::sync::Mutex;

use mcptun_protocol::{ExtensionGrants, PresetGrant, ToolErrorCode, ToolOutcome, WorkspaceMode};
use mcptun_runtime::admission::ScopedPermit;
use mcptun_runtime::context::ExecutionContext;
use tokio::sync::oneshot;
use tokio::time::timeout;

use super::*;
use crate::DeviceRuntime;
use crate::harness::{Conversation, Harness, HarnessCapabilities, HarnessFuture};
use crate::test_support::TempDir;

struct Controlled;

struct Peer {
    active: Mutex<Option<(String, oneshot::Sender<String>)>>,
    _permit: ScopedPermit,
}

impl Harness for Controlled {
    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            adapter: "controlled",
            resume: false,
            steer: true,
            cancel: true,
            incremental: true,
        }
    }

    fn open(&self, _: &Path, permit: ScopedPermit) -> Result<Box<dyn Conversation>, ToolError> {
        Ok(Box::new(Peer {
            active: Mutex::new(None),
            _permit: permit,
        }))
    }
}

impl Conversation for Peer {
    fn turn(&self, ctx: ExecutionContext, prompt: String) -> HarnessFuture<'_, Report> {
        Box::pin(async move {
            if prompt != "hold" {
                return Report::from(prompt);
            }
            let (tx, rx) = oneshot::channel();
            *self.active.lock().unwrap() = Some((ctx.job_id.clone().unwrap(), tx));
            ctx.output
                .as_ref()
                .unwrap()
                .emit(mcptun_runtime::events::StreamKind::Combined, "ready");
            let result = tokio::select! {
                text = rx => Report::from(text.unwrap()),
                _ = ctx.cancel.notified() => Outcome::Cancelled.into(),
                _ = ctx.sleep_until_deadline() => Outcome::Timeout.into(),
            };
            self.active.lock().unwrap().take();
            result
        })
    }

    fn steer(&self, job: &str, message: &str) -> Result<(), ToolError> {
        let mut active = self.active.lock().unwrap();
        if active.as_ref().is_none_or(|(id, _)| id != job) {
            return Err(ToolError::Conflict("turn is not active".into()));
        }
        active.take().unwrap().1.send(message.into()).unwrap();
        Ok(())
    }

    fn is_alive(&self) -> bool {
        true
    }
    fn close(&self) -> HarnessFuture<'_, ()> {
        Box::pin(async {})
    }
}

fn mount(dir: &TempDir, device: &Arc<DeviceRuntime>) -> Arc<Mount> {
    let mut grants = ExtensionGrants::default();
    for (provider, mode) in [
        ("coder", WorkspaceMode::Current),
        ("isolated", WorkspaceMode::Worktree),
    ] {
        grants.agents.insert(
            provider.into(),
            PresetGrant {
                fingerprint: "b".repeat(64),
                workspaces: [mode].into(),
            },
        );
    }
    let providers = grants
        .agents
        .keys()
        .map(|id| (id.clone(), Arc::new(Controlled) as Arc<dyn Harness>))
        .collect();
    Arc::new(
        Mount::for_tool_jobs(&dir.0)
            .with_runtime(device.clone())
            .with_extensions(grants, providers, Default::default())
            .unwrap(),
    )
}

fn facts(result: ToolOutcome) -> Value {
    let ToolOutcome::Report {
        structured,
        is_error: false,
        ..
    } = result
    else {
        panic!("{result:?}");
    };
    Value::Object(structured)
}

fn start() -> Value {
    json!({"action":"start","provider":"coder","task":"work"})
}

#[tokio::test]
async fn steer_requires_the_exact_live_job_and_does_not_create_a_turn() {
    let dir = TempDir::new("steer");
    let engine = mount(&dir, &Arc::default());
    let call = |args| engine.call("subagent", args);
    let first = facts(call(json!({"action":"start","task":"hold","provider":"coder","request_key":"start","wait_ms":0})).await);
    assert_eq!(first["git_before"]["status"], "not_repository");
    let id = &first["agent_id"];
    let mut job = first["job_id"].clone();
    let steer = |job: Value| {
        call(json!({"action":"steer","agent_id":id,"job_id":job,"message":"correction accepted"}))
    };
    for round in 1..=2 {
        if round == 2 {
            let next = facts(
                call(json!({"action":"message","agent_id":id,"message":"hold","wait_ms":0})).await,
            );
            assert_eq!(next["agent_id"], *id);
            assert_ne!(next["job_id"], job);
            assert!(matches!(
                steer(job).await,
                ToolOutcome::Rejected {
                    status: ToolErrorCode::Conflict,
                    ..
                }
            ));
            job = next["job_id"].clone();
        }
        timeout(Duration::from_secs(2), async {
            loop {
                let seen = engine
                    .call(
                        "jobs",
                        json!({"action":"observe","targets":[{"job_id":job,"cursor":0}]}),
                    )
                    .await;
                if seen.first_text().unwrap().contains("ready") {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let accepted = facts(steer(job.clone()).await);
        assert_eq!(accepted["job_id"], job);
        let done = engine
            .call(
                "jobs",
                json!({"action":"observe","targets":[{"job_id":job}],"wait_ms":2000}),
            )
            .await;
        assert!(done.first_text().unwrap().contains("correction accepted"));
        assert_eq!(facts(done)["jobs"][0]["status"], "ok");
        assert!(matches!(
            steer(job.clone()).await,
            ToolOutcome::Rejected {
                status: ToolErrorCode::Conflict,
                ..
            }
        ));
    }
    let all = facts(engine.call("jobs", json!({"action":"list"})).await);
    assert_eq!(all["jobs"].as_array().unwrap().len(), 2);
    facts(call(json!({"action":"close","agent_id":id})).await);
    assert!(
        facts(call(json!({"action":"list"})).await)["sessions"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn mount_and_device_limits_count_queued_agents_and_release_on_close_or_abort() {
    let dir = TempDir::new("agent-quota");
    let device = Arc::default();
    let [a, b, c] = std::array::from_fn(|_| mount(&dir, &device));
    let reserved = a
        .adapters
        .agents
        .start("coder".into(), "queued", &a.tasks.quotas, false)
        .unwrap();
    let first = facts(a.call("subagent", start()).await);
    assert!(
        matches!(a.call("subagent", start()).await, ToolOutcome::Rejected {
        status: ToolErrorCode::Busy, message
    } if message.contains("mount"))
    );
    reserved.queued_abort()();
    let next = facts(a.call("subagent", start()).await);
    drop(reserved);
    for _ in 0..2 {
        facts(b.call("subagent", start()).await);
    }
    assert!(
        matches!(c.call("subagent", start()).await, ToolOutcome::Rejected {
        status: ToolErrorCode::Busy, message
    } if message.contains("device"))
    );
    facts(
        a.call(
            "subagent",
            json!({"action":"close","agent_id":first["agent_id"]}),
        )
        .await,
    );
    facts(c.call("subagent", start()).await);
    let stale = a
        .adapters
        .agents
        .message(next["agent_id"].as_str().unwrap().into(), "old")
        .unwrap();
    stale.queued_abort()();
    let current = a.adapters.agents.message(stale.id.clone(), "new").unwrap();
    drop(stale);
    assert_eq!(a.adapters.agents.list()[0]["active_job_id"], "new");
    drop(current);
    a.stop();
    a.drain().await;
    facts(c.call("subagent", start()).await);
}

#[tokio::test]
async fn presets_and_workspaces_are_closed_and_plans_are_rejected() {
    let dir = TempDir::new("agent-modes");
    let engine = mount(&dir, &Arc::default());
    let providers = facts(engine.call("subagent", json!({"action":"list"})).await);
    assert_eq!(providers["providers"].as_array().unwrap().len(), 1);
    for (key, value) in [
        ("provider", json!("isolated")),
        ("provider", json!("missing")),
        ("workspace", json!("worktree")),
        ("cwd", json!("/tmp")),
        ("command", json!("other")),
        ("env", json!({})),
        ("model", json!("other")),
        ("mcpServers", json!([])),
        ("task", json!("  ")),
    ] {
        let mut args = start();
        args[key] = value;
        assert!(
            matches!(
                engine.call("subagent", args).await,
                ToolOutcome::Rejected { .. }
            ),
            "{key}"
        );
    }
    for args in [
        json!({"action":"start","steps":[{"kind":"tool","tool":"subagent","arguments":start()}]}),
        json!({"action":"parallel","calls":[{"tool":"subagent","arguments":start()}]}),
    ] {
        assert!(matches!(
            engine.call("jobs", args).await,
            ToolOutcome::Rejected {
                status: ToolErrorCode::InvalidInput,
                ..
            }
        ));
    }
    assert_eq!(
        facts(engine.call("jobs", json!({"action":"list"})).await)["jobs"],
        json!([])
    );
}

#[test]
fn shared_start_counts_skip_rename_sources_and_never_report_conflicts_as_clean() {
    let output = concat!(
        "# branch.oid abc\0",
        "2 RM N... 100644 100644 100644 abc def R100 new\0? old\0"
    );
    let summary = count_changes(output);
    assert_eq!(
        summary,
        json!({
            "status":"ok", "head":"abc", "staged":1, "unstaged":1, "untracked":0, "truncated":false
        })
    );
    assert_eq!(
        count_changes("u UU N... conflict\0")["status"],
        "unavailable"
    );
}

#[tokio::test]
async fn git_preflight_is_bounded_and_records_the_shared_start_state() {
    use std::fs;
    use std::process::Command;
    let dir = TempDir::new("agent-git");
    let git = |args: &[&str]| {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&dir.0)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap()
                .status
                .success()
        );
    };
    git(&["init"]);
    fs::write(dir.0.join("tracked"), "first").unwrap();
    git(&["add", "tracked"]);
    git(&[
        "-c",
        "user.name=fixture",
        "-c",
        "user.email=fixture@example.com",
        "commit",
        "-m",
        "base",
    ]);
    fs::write(dir.0.join("tracked"), "second").unwrap();
    git(&["add", "tracked"]);
    fs::write(dir.0.join("tracked"), "third").unwrap();
    fs::write(dir.0.join("untracked"), "extra").unwrap();
    let engine = mount(&dir, &Arc::default());
    let before = facts(engine.call("subagent", start()).await)["git_before"].clone();
    assert_eq!(before["status"], "ok");
    assert!(before["head"].as_str().unwrap().len() >= 40);
    for field in ["staged", "unstaged", "untracked"] {
        assert_eq!(before[field], 1, "{before}");
    }
    for i in 0..501 {
        fs::write(dir.0.join(format!("new-{i}")), "data").unwrap();
    }
    assert_eq!(git_summary(&engine).await["truncated"], true);
    assert_eq!(summarize(std::future::pending()).await["status"], "timeout");
}
