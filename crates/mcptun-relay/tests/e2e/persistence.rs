use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use mcptun_agent::{AgentConfig, AgentExit, join_until, load_mounts};
use mcptun_relay::{RelayConfig, RelayState, serve_relay};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::runtime::invoke;
use super::support::oauth::{OAuthClient, VERIFIER};
use super::support::{TempDir, mcp_url, rotate_token};

struct Relay {
    state: Arc<RelayState>,
    task: JoinHandle<anyhow::Result<()>>,
}

impl Relay {
    async fn start(path: &Path, addr: SocketAddr) -> Self {
        let public = TcpListener::bind(addr).await.unwrap();
        let admin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let state = RelayState::open(
            RelayConfig {
                listen: public.local_addr().unwrap(),
                admin_listen: admin.local_addr().unwrap(),
                public_url: None,
                admin_token: "admin".into(),
                require_mcp_auth: true,
                bootstrap_pair: false,
            },
            path,
        )
        .unwrap();
        let task = tokio::spawn(serve_relay(public, admin, Arc::clone(&state)));
        Self { state, task }
    }

    async fn online(&self, online: bool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let snap = self.state.status_snapshot().await;
                if snap.total_devices == 1 && snap.online_devices == usize::from(online) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("unexpected device state");
    }

    async fn stop(self) {
        let weak = Arc::downgrade(&self.state);
        self.task.abort();
        let _ = self.task.await;
        drop(self.state);
        tokio::time::timeout(Duration::from_secs(3), async {
            while weak.strong_count() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Relay still has live connections");
    }
}

struct Agent {
    stop: oneshot::Sender<()>,
    task: JoinHandle<anyhow::Result<AgentExit>>,
}

impl Agent {
    fn start(dir: &Path, base: &str, pair_token: Option<String>) -> Self {
        let (stop, rx) = oneshot::channel();
        let home = dir.join("agent");
        let config = AgentConfig {
            relay_url: base.to_string(),
            pair_token,
            device_token: None,
            device_name: "laptop".into(),
            workspaces: load_mounts(&dir.join("profile.toml"), &[]).unwrap(),
        };
        let task = tokio::spawn(async move {
            join_until(
                config,
                &home,
                || panic!("unexpected pairing prompt"),
                async {
                    let _ = rx.await;
                },
            )
            .await
        });
        Self { stop, task }
    }

    async fn shutdown(self) {
        self.stop.send(()).unwrap();
        assert!(matches!(exit(self.task).await, AgentExit::Stopped));
    }
}

async fn exit(task: JoinHandle<anyhow::Result<AgentExit>>) -> AgentExit {
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap()
}

fn setup(dir: &Path) -> PathBuf {
    let root = dir.join("project");
    fs::create_dir(&root).unwrap();
    for args in [
        vec!["init", "-q"],
        vec![
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--allow-empty",
            "-qm",
            "initial",
        ],
    ] {
        assert!(
            Command::new("git")
                .current_dir(&root)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
    let script = dir.join("acp.sh");
    fs::write(&script, include_str!("support/acp.sh")).unwrap();
    fs::write(
        dir.join("profile.toml"),
        format!(
            r#"
        [profiles.dev]
        capabilities = ["read","edit"]
        agents = ["coder"]
        [agents.coder]
        adapter = "acp"
        command = "sh"
        args = [{script:?}]
        workspaces = ["worktree"]
        env = {{ PRIVATE_FIXTURE = "fixture" }}
        [mounts.main]
        path = {root:?}
        profile = "dev"
    "#
        ),
    )
    .unwrap();
    root
}

async fn call(client: &reqwest::Client, base: &str, token: &str, name: &str, args: Value) -> Value {
    let reply = invoke(client, &mcp_url(base, "main"), token, name, args).await;
    assert!(reply["result"]["structuredContent"].is_object(), "{reply}");
    reply["result"]["structuredContent"].clone()
}

#[tokio::test]
async fn restart_preserves_authorization_history_and_checkout_but_not_sessions_or_reviews() {
    let dir = TempDir::new("persistence");
    let root = setup(&dir.0);
    let db = dir.0.join("relay/state.sqlite3");
    let relay = Relay::start(&db, "127.0.0.1:0".parse().unwrap()).await;
    let addr = relay.state.config.listen;
    let base = format!("http://{addr}");
    let pair = relay.state.mint_pair_token().await.unwrap().pair_token;
    let agent = Agent::start(&dir.0, &base, Some(pair.clone()));
    relay.online(true).await;
    let device = relay.state.status_snapshot().await.devices[0].id.clone();
    let static_token = rotate_token(&relay.state, "main").await;
    let scope = relay
        .state
        .get_workspace_for_mcp("main", Some(&static_token))
        .await
        .unwrap()
        .scope_id;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let oauth = OAuthClient::register(&client, &base).await;
    let code = oauth.code("admin", "main", &[]).await;
    let tokens: Value = oauth.exchange(&code, VERIFIER).await.json().await.unwrap();
    let access = tokens["access_token"].as_str().unwrap();
    let refresh = tokens["refresh_token"].as_str().unwrap();
    let unexchanged = oauth.code("admin", "main", &[]).await;
    let start = call(
        &client,
        &base,
        access,
        "subagent",
        json!({"action":"start","provider":"coder","task":"begin","request_key":"turn"}),
    )
    .await;
    assert_eq!(start["status"], "ok", "{start}");
    let tree = &start["worktree_id"];
    let diff = json!({"action":"diff","worktree_id":tree});
    let old = call(&client, &base, &static_token, "worktrees", diff.clone()).await;
    assert!(old["change_id"].is_string(), "{old}");
    agent.shutdown().await;
    relay.online(false).await;
    relay.stop().await;

    let relay = Relay::start(&db, addr).await;
    relay.online(false).await;
    assert!(
        relay
            .state
            .get_workspace_for_mcp("main", Some(access))
            .await
            .unwrap()
            .conn_id
            .is_none()
    );
    assert_eq!(oauth.exchange(&unexchanged, VERIFIER).await.status(), 400);
    let rotated: Value = oauth.refresh(refresh).await.json().await.unwrap();
    let new_access = rotated["access_token"].as_str().unwrap();
    let new_refresh = rotated["refresh_token"].as_str().unwrap();
    let bad = Agent::start(&dir.0, &base, Some(pair));
    assert!(matches!(exit(bad.task).await, AgentExit::Rejected(_)));
    let agent = Agent::start(&dir.0, &base, None);
    relay.online(true).await;
    let restored = relay
        .state
        .get_workspace_for_mcp("main", Some(&static_token))
        .await
        .unwrap();
    assert_eq!(restored.device_id, device);
    assert_eq!(restored.scope_id, scope);
    let job = call(
        &client,
        &base,
        new_access,
        "jobs",
        json!({"action":"get","targets":[{"job_id":start["job_id"]}]}),
    )
    .await;
    assert_eq!(job["jobs"][0]["status"], "ok", "{job}");
    assert_eq!(job["jobs"][0]["worktree_id"], *tree);
    assert_eq!(job["jobs"][0]["agent_id"], start["agent_id"]);
    assert!(job["jobs"][0]["next_cursor"].as_u64().unwrap() > 0);
    let receipt = call(
        &client,
        &base,
        new_access,
        "jobs",
        json!({"action":"recover","request_key":"turn"}),
    )
    .await;
    assert_eq!(receipt["status"], "unknown", "{receipt}");
    let message = call(
        &client,
        &base,
        new_access,
        "subagent",
        json!({"action":"message","agent_id":start["agent_id"],"message":"again"}),
    )
    .await;
    assert!(message["error_code"].is_string(), "{message}");
    let apply = |id: &Value| json!({"action":"apply","change_id":id,"paths":["transcript"]});
    let stale = call(
        &client,
        &base,
        new_access,
        "worktrees",
        apply(&old["change_id"]),
    )
    .await;
    assert_eq!(stale["error_code"], "conflict");
    let fresh = call(&client, &base, &static_token, "worktrees", diff).await;
    assert_eq!(fresh["files"], old["files"]);
    let result = call(
        &client,
        &base,
        new_access,
        "worktrees",
        apply(&fresh["change_id"]),
    )
    .await;
    assert_eq!(result["applied"], json!(["transcript"]));
    assert_eq!(
        fs::read_to_string(root.join("transcript")).unwrap(),
        "1 begin\n"
    );
    let next_token = rotate_token(&relay.state, "main").await;
    agent.shutdown().await;
    relay.online(false).await;
    relay.stop().await;

    let relay = Relay::start(&db, addr).await;
    assert_eq!(oauth.refresh(refresh).await.status(), 400);
    for invalid in [access, &static_token] {
        assert!(
            relay
                .state
                .get_workspace_for_mcp("main", Some(invalid))
                .await
                .is_err()
        );
    }
    for valid in [new_access, &next_token] {
        assert!(
            relay
                .state
                .get_workspace_for_mcp("main", Some(valid))
                .await
                .is_ok()
        );
    }
    fs::rename(&root, dir.0.join("previous")).unwrap();
    fs::create_dir(&root).unwrap();
    let agent = Agent::start(&dir.0, &base, None);
    relay.online(true).await;
    assert_eq!(relay.state.status_snapshot().await.devices[0].id, device);
    for invalid in [new_access, &next_token] {
        assert!(
            relay
                .state
                .get_workspace_for_mcp("main", Some(invalid))
                .await
                .is_err()
        );
    }
    assert_eq!(oauth.refresh(new_refresh).await.status(), 400);
    let changed = rotate_token(&relay.state, "main").await;
    assert_ne!(
        relay
            .state
            .get_workspace_for_mcp("main", Some(&changed))
            .await
            .unwrap()
            .scope_id,
        scope
    );
    let gone = call(
        &client,
        &base,
        &changed,
        "jobs",
        json!({"action":"get","targets":[{"job_id":start["job_id"]}]}),
    )
    .await;
    assert!(gone["error_code"].is_string(), "{gone}");
    agent.shutdown().await;
    relay.online(false).await;
    assert!(relay.state.revoke_device(&device).await.unwrap());
    relay.stop().await;
    let relay = Relay::start(&db, addr).await;
    let agent = Agent::start(&dir.0, &base, None);
    assert!(matches!(exit(agent.task).await, AgentExit::Revoked(_)));
    assert!(relay.state.status_snapshot().await.devices[0].revoked);
    assert_eq!(oauth.refresh(new_refresh).await.status(), 400);
    relay.stop().await;
}
