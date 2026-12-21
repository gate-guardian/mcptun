use super::support::agent::{MockAgent, Registration};
use std::fs;

use mcptun_agent::{AgentConfig, run_agent};
use mcptun_engine::{SandboxBackend, WorkspaceEngine};
use mcptun_protocol::Capabilities;
use serde_json::{Value, json};

use super::support::oauth::{OAuthClient, VERIFIER, oauth_approve};
use super::support::{
    TempDir, assert_tool_ok, call_tool, list_tools, local_client, mcp_post, mcp_url, start_relay,
    tool_text, wait_status, ws_spec,
};

use mcptun_protocol::WorkspaceRegistration;

fn degraded_workspace() -> (TempDir, Capabilities, WorkspaceEngine) {
    // On a no-network capable host only exec changes. Landlock needs explicit net.
    let backend = SandboxBackend::detect();
    let requested_exec = Capabilities {
        net: !matches!(
            backend,
            SandboxBackend::Bubblewrap {
                net_isolated: true,
                ..
            }
        ),
        ..Capabilities::read_exec()
    };

    let ws_deg = TempDir::new("e2e-degraded-exec");
    // Directory named `.env` fails sensitive-file masking/avoidance under both Bubblewrap and Landlock.
    fs::create_dir_all(ws_deg.0.join(".env")).unwrap();
    let degraded = WorkspaceEngine::open(&ws_deg.0, requested_exec).unwrap();
    assert_eq!(degraded.capabilities(), Capabilities::read_only());
    (ws_deg, requested_exec, degraded)
}

#[tokio::test]
async fn running_agent_stays_degraded_when_the_blocker_disappears() {
    let (ws_deg, requested_exec, _degraded) = degraded_workspace();
    let (state, public_base, admin_base) = start_relay("deg-admin", None).await;
    let client = local_client();
    let pair1 = state.mint_pair_token().await.unwrap();
    let agent1 = tokio::spawn(run_agent(AgentConfig {
        relay_url: public_base.clone(),
        pair_token: Some(pair1.pair_token),
        device_token: None,
        device_name: "deg-agent-1".into(),
        workspaces: vec![ws_spec("degws", ws_deg.0.clone(), requested_exec)],
    }));

    let snap1 = wait_status(&client, &admin_base, "deg-admin", |s| {
        s.online_devices == 1 && s.total_workspaces == 1
    })
    .await;
    assert!(!snap1.workspaces[0].capabilities.exec);
    let deg_tok = super::support::rotate_token(&state, "degws").await;

    let deg_tools = list_tools(&client, &public_base, "degws", &deg_tok).await;
    assert!(!deg_tools.iter().any(|t| t == "run_command"));
    assert!(deg_tools.iter().any(|t| t == "jobs"));
    let hidden_run = call_tool(
        &client,
        &public_base,
        "degws",
        &deg_tok,
        "run_command",
        json!({ "action": "run", "program": "echo", "args": ["nope"] }),
    )
    .await;
    assert_eq!(hidden_run["error"]["code"], -32602);
    let listing = call_tool(
        &client,
        &public_base,
        "degws",
        &deg_tok,
        "list_dirs",
        json!({}),
    )
    .await;
    assert_tool_ok(&listing);
    let start = || {
        call_tool(
            &client,
            &public_base,
            "degws",
            &deg_tok,
            "jobs",
            json!({"action":"start","steps":[{"kind":"exec","program":"true"}]}),
        )
    };
    assert_eq!(start().await["result"]["isError"], true);

    // Removing the blocker on disk must NOT auto-restore exec on the running agent instance.
    fs::remove_dir_all(ws_deg.0.join(".env")).unwrap();
    assert_eq!(start().await["result"]["isError"], true);
    agent1.abort();
}

#[tokio::test]
async fn recovered_execution_requires_new_authorization_on_reconnect() {
    let (ws_deg, requested_exec, degraded) = degraded_workspace();
    let backend = SandboxBackend::detect();
    let (state, public_base, admin_base) = start_relay("deg-admin", None).await;
    let client = local_client();
    let pair2 = state.mint_pair_token().await.unwrap();
    let agent = MockAgent::connect(
        &public_base,
        "rec-agent",
        Registration::Pair(pair2.pair_token),
        vec![WorkspaceRegistration {
            extensions: Default::default(),
            agent_workspace_id: "recws".into(),
            scope_id: "scope_recws".into(),
            admission: Default::default(),
            name: "recws".into(),
            root_label: degraded.root_path().display().to_string(),
            root_fingerprint: degraded.root_fingerprint().into(),
            capabilities: degraded.capabilities(),
            tools: degraded.tools(),
        }],
    )
    .await;
    let mount_id = agent.mount("recws").mount_id.clone();
    let mcp_tok_1 = agent.mount("recws").mcp_token.clone().unwrap();
    let rec_dev_id = agent.device_id;
    let device_token = agent.device_token;
    // Approve an OAuth Grant, mint an unexchanged auth code, and open a consent page before recovery.
    let oauth = OAuthClient::register(&client, &public_base).await;
    let code = oauth.code("deg-admin", &mount_id, &[]).await;
    let tokens = oauth.exchange(&code, VERIFIER).await;
    assert_eq!(tokens.status(), 200);
    let tokens: Value = tokens.json().await.unwrap();
    let access = tokens["access_token"].as_str().unwrap();
    let refresh = tokens["refresh_token"].as_str().unwrap();
    let unexchanged_code = oauth.code("deg-admin", &mount_id, &[]).await;
    let stale_csrf = oauth.consent(&[]).await;
    drop(agent.socket);
    wait_status(&client, &admin_base, "deg-admin", |s| {
        s.devices
            .iter()
            .find(|d| d.id == rec_dev_id)
            .is_some_and(|d| !d.online)
    })
    .await;

    // Reconnect with the SAME device_token using real run_agent on the now-clean workspace.
    fs::remove_dir_all(ws_deg.0.join(".env")).unwrap();
    let recovered = WorkspaceEngine::open(&ws_deg.0, requested_exec).unwrap();
    assert_eq!(recovered.root_fingerprint(), degraded.root_fingerprint());
    let agent2 = tokio::spawn(run_agent(AgentConfig {
        relay_url: public_base.clone(),
        pair_token: None,
        device_token: Some(device_token),
        device_name: "rec-agent".into(),
        workspaces: vec![ws_spec("recws", ws_deg.0.clone(), requested_exec)],
    }));

    let snap2 = wait_status(&client, &admin_base, "deg-admin", |s| {
        s.devices
            .iter()
            .find(|d| d.id == rec_dev_id)
            .is_some_and(|d| d.online)
    })
    .await;
    let rec_ws = snap2
        .workspaces
        .iter()
        .find(|w| w.id == mount_id)
        .expect("recovered mount_id preserved");
    assert_eq!(rec_ws.capabilities, recovered.capabilities());
    if matches!(
        backend,
        SandboxBackend::Unavailable { .. } | SandboxBackend::Landlock { abi: ..=2, .. }
    ) {
        assert_eq!(rec_ws.capabilities, degraded.capabilities());
        assert!(
            state
                .get_workspace_for_mcp(&mount_id, Some(&mcp_tok_1))
                .await
                .is_ok()
        );
        eprintln!("skipping recovered exec on unsupported host: {backend:?}");
        agent2.abort();
        return;
    }
    assert_eq!(rec_ws.capabilities, requested_exec);

    // Old static token, OAuth token, unexchanged code, refresh token, and consent page are all invalidated.
    let old_static_resp = mcp_post(
        &client,
        &mcp_url(&public_base, &mount_id),
        Some(&mcp_tok_1),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(old_static_resp.status(), 401);

    let old_oauth_resp = mcp_post(
        &client,
        &mcp_url(&public_base, &mount_id),
        Some(access),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(old_oauth_resp.status(), 401);

    let stale_code_resp = oauth.exchange(&unexchanged_code, VERIFIER).await;
    assert_eq!(stale_code_resp.status(), 400);

    let refresh_resp = oauth.refresh(refresh).await;
    assert_eq!(refresh_resp.status(), 400);

    let toctou_post =
        oauth_approve(&client, &public_base, &stale_csrf, "deg-admin", &mount_id).await;
    assert_eq!(toctou_post.status(), 409);

    // New static token exposes and executes run_command.
    let mcp_tok_2 = super::support::rotate_token(&state, &mount_id).await;
    assert_ne!(mcp_tok_2, mcp_tok_1);
    let listed2 = list_tools(&client, &public_base, &mount_id, &mcp_tok_2).await;
    assert!(listed2.iter().any(|t| t == "run_command"));
    let exec_ok = call_tool(
        &client,
        &public_base,
        &mount_id,
        &mcp_tok_2,
        "run_command",
        json!({ "action": "run", "program": "echo", "args": ["reauth-exec-ok"] }),
    )
    .await;
    assert_tool_ok(&exec_ok);
    assert!(tool_text(&exec_ok).contains("reauth-exec-ok"));

    agent2.abort();
}
