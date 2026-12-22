use std::fs;
use std::sync::Arc;

use mcptun_engine::Mount;
use mcptun_protocol::{ToolErrorCode, ToolOutcome};
use serde_json::{Value, json};
use tokio::time::timeout;

use super::*;
use crate::{MountBuilder, load_mounts};

const HANDSHAKE: &str = r#"
    set -eu
    echo "$$" > pid
    read -r init
    echo '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{}}}'
    read -r create
    echo '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"fixture"}}'
    read -r prompt
"#;

fn fixture(script: &str) -> (tempfile::TempDir, Arc<Mount>) {
    fixture_with_modes(script, false)
}

fn fixture_with_modes(script: &str, worktrees: bool) -> (tempfile::TempDir, Arc<Mount>) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir(&root).unwrap();
    let path = dir.path().join("agent.sh");
    fs::write(&path, format!("{HANDSHAKE}\n{script}")).unwrap();
    let config = dir.path().join("mount.toml");
    let modes = if worktrees {
        r#"["current", "worktree"]"#
    } else {
        r#"["current"]"#
    };
    let caps = if worktrees {
        r#"["read", "edit"]"#
    } else {
        r#"["read"]"#
    };
    fs::write(
        &config,
        format!(
            r#"
        [profiles.acp]
        agents = ["coder"]
        capabilities = {caps}
        [agents.coder]
        adapter = "acp"
        command = "sh"
        args = [{path:?}]
        workspaces = {modes}
        [mounts.a]
        path = {root:?}
        profile = "acp"
    "#
        ),
    )
    .unwrap();
    let spec = load_mounts(&config, &[]).unwrap().pop().unwrap();
    let engine = MountBuilder::default().open(&spec).unwrap();
    let engine = if worktrees {
        engine.with_state_dir(dir.path(), "a").unwrap()
    } else {
        engine
    };
    (dir, Arc::new(engine))
}

#[tokio::test]
async fn isolated_acp_turn_survives_detach_and_keeps_edits_on_cancellation() {
    let (_dir, engine) = fixture_with_modes(
        r#"
        echo isolated > changes
        echo '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"fixture","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"edited"}}}}'
        read -r cancel
        echo '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"cancelled"}}'
    "#,
        true,
    );
    let parent = engine.root_path();
    for args in [
        vec!["init"],
        vec!["commit", "--allow-empty", "-m", "initial"],
    ] {
        assert!(
            std::process::Command::new("git")
                .args([
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.org",
                    "-c",
                    "commit.gpgsign=false"
                ])
                .args(args)
                .current_dir(parent)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    let caller = tokio::spawn({
        let engine = engine.clone();
        let mut args = start();
        args["workspace"] = json!("worktree");
        async move { engine.call("subagent", args).await }
    });
    let recovered = timeout(Duration::from_secs(5), async {
        loop {
            let info = facts(
                &engine
                    .call("jobs", json!({"action":"recover","request_key":"one"}))
                    .await,
            );
            if let Some(job) = info["job_id"].as_str() {
                let progress = engine
                    .call(
                        "jobs",
                        json!({"action":"observe","targets":[{"job_id":job,"cursor":0}]}),
                    )
                    .await;
                if progress.first_text().unwrap().contains("edited") {
                    break info;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    assert!(!parent.join("changes").exists());
    let job = &recovered["job_id"];
    let id = &recovered["worktree_id"];
    engine
        .call("jobs", json!({"action":"cancel","job_id":job}))
        .await;
    let done = facts(
        &engine
            .call(
                "jobs",
                json!({"action":"observe","wait_ms":30000,"targets":[{"job_id":job}]}),
            )
            .await,
    );
    assert_eq!(done["jobs"][0]["status"], "cancelled");
    assert_eq!(done["jobs"][0]["worktree_id"], *id);
    let result = engine
        .call("worktrees", json!({"action":"diff","worktree_id":id}))
        .await;
    assert!(result.first_text().unwrap().contains("+isolated"));
    let review = facts(&result);
    let applied = facts(
        &engine
            .call(
                "worktrees",
                json!({"action":"apply","change_id":review["change_id"],"paths":["changes"]}),
            )
            .await,
    );
    assert_eq!(applied["applied"], json!(["changes"]));
    assert_eq!(fs::read(parent.join("changes")).unwrap(), b"isolated\n");
    let removed = facts(
        &engine
            .call(
                "worktrees",
                json!({"action":"remove","worktree_id":id,"discard":true}),
            )
            .await,
    );
    assert_eq!(removed["removed"], true);
}

fn start() -> Value {
    json!({"action":"start","provider":"coder","task":"act","request_key":"one"})
}

fn facts(out: &ToolOutcome) -> Value {
    let ToolOutcome::Report { structured, .. } = out else {
        panic!("{out:?}")
    };
    Value::Object(structured.clone())
}

fn assert_reaped(root: &Path) {
    let pid = fs::read_to_string(root.join("pid")).unwrap();
    assert!(!Path::new(&format!("/proc/{}", pid.trim())).exists());
}

#[tokio::test]
async fn deadline_requires_confirmation_and_never_restarts_a_lost_conversation() {
    for (response, expected) in [
        (
            r#"echo '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"cancelled"}}'"#,
            "timeout",
        ),
        ("sleep 30", "unknown"),
    ] {
        let (_dir, engine) = fixture(&format!(
            "read -r cancel\nprintf '%s' \"$cancel\" > cancel\n{response}"
        ));
        let mut args = start();
        args["timeout_ms"] = json!(500);
        let out = timeout(
            Duration::from_secs(5),
            engine.call("subagent", args.clone()),
        )
        .await
        .unwrap();
        let first = facts(&out);
        assert_eq!(first["status"], expected, "{out:?}");
        assert_reaped(engine.root_path());
        let cancel: Value =
            serde_json::from_slice(&fs::read(engine.root_path().join("cancel")).unwrap()).unwrap();
        assert_eq!(cancel["method"], "session/cancel");
        assert_eq!(cancel["params"]["sessionId"], "fixture");
        let retry = facts(&engine.call("subagent", args.clone()).await);
        for name in ["job_id", "agent_id", "status"] {
            assert_eq!(retry[name], first[name]);
        }
        args["task"] = json!("different");
        assert!(matches!(
            engine.call("subagent", args).await,
            ToolOutcome::Rejected {
                status: ToolErrorCode::Conflict,
                ..
            }
        ));
        let list = facts(&engine.call("subagent", json!({"action":"list"})).await);
        assert_eq!(list["sessions"], json!([]));
    }
}

#[tokio::test]
async fn broken_prompt_transport_is_bounded_even_with_inherited_stdout() {
    for fault in [
        "sleep 30 &\nexit 0",
        "head -c 1048577 /dev/zero\nsleep 30",
        r#"echo '{"jsonrpc":"2.0","id":4,"result":{"stopReason":"end_turn"}}'"#,
    ] {
        let (_dir, engine) = fixture(fault);
        let out = timeout(Duration::from_secs(3), engine.call("subagent", start()))
            .await
            .unwrap();
        assert_eq!(facts(&out)["status"], "unknown", "{out:?}");
        assert_reaped(engine.root_path());
    }
}

#[tokio::test]
async fn large_text_keeps_truncation_visible_and_idle_close_reaps_the_process() {
    let (_dir, engine) = fixture(
        r#"
        printf '%s' '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"fixture","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"begin-'
        printf '%070000d' 0
        echo '-end"}}}}'
        echo '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}'
        read -r pending
    "#,
    );
    let first = engine.call("subagent", start()).await;
    let info = facts(&first);
    assert_eq!(info["truncated"], true);
    let text = first.first_text().unwrap();
    assert!(text.contains("begin-") && text.contains("-end") && text.contains("bytes truncated"));
    assert!(text.len() < 64 * 1024);

    // A late observer can still read the retained events, including the end of the reply.
    let mut cursor = 0;
    loop {
        let page = engine
            .call(
                "jobs",
                json!({
                    "action":"observe","targets":[{"job_id":info["job_id"],"cursor":cursor}]
                }),
            )
            .await;
        let job = &facts(&page)["jobs"][0];
        assert_eq!(job["truncated"], true);
        assert_eq!(job["gap"].is_object(), cursor == 0);
        let next = job["next_cursor"].as_u64().unwrap();
        assert!(next > cursor);
        cursor = next;
        let text = page.first_text().unwrap();
        assert!(!text.contains("bytes truncated"));
        if job["has_more"] == false {
            assert_eq!(cursor, job["latest_cursor"]);
            assert!(text.contains("-end"));
            break;
        }
        assert!(!text.contains("-end"));
    }
    let close = engine
        .call(
            "subagent",
            json!({"action":"close","agent_id":info["agent_id"]}),
        )
        .await;
    assert_eq!(facts(&close)["status"], "ok");
    assert_reaped(engine.root_path());
}

#[tokio::test]
async fn dropping_the_caller_keeps_an_accepted_turn_until_root_replacement() {
    let (dir, engine) = fixture(
        r#"
        : > ready
        read -r cancel
        echo '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"cancelled"}}'
    "#,
    );
    let caller = tokio::spawn({
        let engine = engine.clone();
        async move { engine.call("subagent", start()).await }
    });
    timeout(Duration::from_secs(3), async {
        while !engine.root_path().join("ready").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    let recover = facts(
        &engine
            .call("jobs", json!({"action":"recover","request_key":"one"}))
            .await,
    );
    assert_eq!(recover["status"], "running");
    let mut retry = start();
    retry["wait_ms"] = json!(0);
    let pending = facts(&engine.call("subagent", retry).await);
    assert_eq!(pending["agent_id"], recover["agent_id"]);
    assert_eq!(pending["job_id"], recover["job_id"]);
    let old = dir.path().join("old");
    fs::rename(engine.root_path(), &old).unwrap();
    fs::create_dir(engine.root_path()).unwrap();
    let probe = timeout(
        Duration::from_secs(3),
        engine.call("subagent", json!({"action":"list"})),
    )
    .await
    .unwrap();
    assert!(matches!(
        probe,
        ToolOutcome::Rejected {
            status: ToolErrorCode::Conflict,
            ..
        }
    ));
    assert_reaped(&old);
    assert!(old.join("ready").exists());
}
