use super::support::agent::{MockAgent, Registration};
use std::fs;

use mcptun_agent::{AgentConfig, run_agent};
use mcptun_protocol::Capabilities;
use serde_json::{Value, json};

use super::support::oauth::{OAuthClient, VERIFIER, oauth_approve};
use super::support::{
    TempDir, call_tool, list_tools, local_client, mcp_post, mcp_url, start_relay, tool_text,
    wait_status, ws_spec,
};

#[tokio::test]
async fn extension_narrowing_retires_scope_but_only_expansion_or_replacement_revokes_access() {
    use futures_util::StreamExt;
    use mcptun_protocol::{RelayMessage, WorkspaceRegistration};
    let (state, base, _) = start_relay("extensions", None).await;
    state.set_public_url(base.clone()).await;
    let client = local_client();
    let mut reg = WorkspaceRegistration {
        agent_workspace_id: "test".into(),
        scope_id: "first".into(),
        name: "test".into(),
        root_label: "/tmp/test".into(),
        root_fingerprint: "root".into(),
        capabilities: Capabilities::read_only(),
        admission: Default::default(),
        tools: Vec::new(),
        extensions: serde_json::from_value(json!({
            "mcp":{"issues":{"fingerprint":"a".repeat(64),"tools":["*"]}},
            "agents":{"coder":{"fingerprint":"b".repeat(64),"workspaces":["current","worktree"]}}
        }))
        .unwrap(),
    };
    let paired = MockAgent::connect(
        &base,
        "extensions",
        Registration::Pair(state.mint_pair_token().await.unwrap().pair_token),
        vec![reg.clone()],
    )
    .await;
    let old = paired.mount("test").mcp_token.clone().unwrap();
    let reconnect = || Registration::Reconnect(paired.device_token.clone());
    let mut unchanged =
        MockAgent::connect(&base, "extensions", reconnect(), vec![reg.clone()]).await;
    assert!(unchanged.mount("test").mcp_token.is_none());
    let oauth = OAuthClient::register(&client, &base).await;
    let html = oauth.consent_html(&[]).await;
    assert!(
        html.contains("Built-ins: read-only")
            && html.contains("MCP issues: all current and future tools")
    );
    assert!(
        html.contains("Agent coder: current, worktree") && html.contains("Extensions may write")
    );
    assert!(!html.contains(&"a".repeat(64)));
    let code = oauth.code("extensions", "test", &[]).await;
    let tokens: Value = oauth.exchange(&code, VERIFIER).await.json().await.unwrap();
    let access = tokens["access_token"].as_str().unwrap();
    reg.scope_id = "narrow".into();
    reg.extensions.mcp.get_mut("issues").unwrap().tools = ["get".into()].into();
    reg.extensions.agents.get_mut("coder").unwrap().workspaces =
        [mcptun_protocol::WorkspaceMode::Current].into();
    let narrow = MockAgent::connect(&base, "extensions", reconnect(), vec![reg.clone()]).await;
    assert!(narrow.mount("test").mcp_token.is_none());
    let msg = unchanged
        .socket
        .next()
        .await
        .unwrap()
        .unwrap()
        .into_text()
        .unwrap();
    assert!(
        matches!(serde_json::from_str(&msg).unwrap(), RelayMessage::Superseded { retired_scopes } if retired_scopes == ["first"])
    );
    for token in [old.as_str(), access] {
        assert_eq!(
            state
                .get_workspace_for_mcp("test", Some(token))
                .await
                .unwrap()
                .scope_id,
            "narrow"
        );
    }
    let csrf = oauth.consent(&[]).await;
    let stale_code = oauth.code("extensions", "test", &[]).await;
    reg.scope_id = "expanded".into();
    reg.extensions
        .mcp
        .get_mut("issues")
        .unwrap()
        .tools
        .insert("update".into());
    let expanded = MockAgent::connect(&base, "extensions", reconnect(), vec![reg.clone()]).await;
    let new = expanded.mount("test").mcp_token.as_deref().unwrap();
    assert_ne!(old, new);
    for token in [old.as_str(), access] {
        assert!(
            state
                .get_workspace_for_mcp("test", Some(token))
                .await
                .is_err()
        );
    }
    assert_eq!(oauth.exchange(&stale_code, VERIFIER).await.status(), 400);
    assert_eq!(
        oauth_approve(&client, &base, &csrf, "extensions", "test")
            .await
            .status(),
        409
    );
    let csrf = oauth.consent(&[]).await;
    reg.scope_id = "new_identity".into();
    reg.extensions.agents.get_mut("coder").unwrap().fingerprint = "c".repeat(64);
    let replaced = MockAgent::connect(&base, "extensions", reconnect(), vec![reg]).await;
    assert_ne!(replaced.mount("test").mcp_token.as_deref().unwrap(), new);
    assert!(
        state
            .get_workspace_for_mcp("test", Some(new))
            .await
            .is_err()
    );
    assert_eq!(
        oauth_approve(&client, &base, &csrf, "extensions", "test")
            .await
            .status(),
        409
    );
}

#[tokio::test]
async fn cross_device_collision_reconnect_expansion_and_oauth_toctou() {
    use futures_util::{SinkExt, StreamExt};
    use mcptun_protocol::{
        AgentMessage, RelayMessage, ToolDefinition, ToolOutcome, WorkspaceRegistration,
    };
    use tokio_tungstenite::tungstenite::Message;

    let dir_a = TempDir::new("col-a");
    fs::write(dir_a.0.join("a.txt"), "from-a\n").unwrap();
    let (state, public_base, admin_base) = start_relay("col-admin", None).await;
    state.set_public_url(public_base.clone()).await;

    // Device A mounts "app" via real run_agent
    let pair_a = state.mint_pair_token().await.unwrap();
    let handle_a = tokio::spawn(run_agent(AgentConfig {
        relay_url: public_base.clone(),
        pair_token: Some(pair_a.pair_token),
        device_token: None,
        device_name: "dev-a".into(),
        workspaces: vec![ws_spec("app", dir_a.0.clone(), Capabilities::read_only())],
    }));

    let client = local_client();

    let snap_a = wait_status(&client, &admin_base, "col-admin", |s| {
        s.total_workspaces == 1
    })
    .await;
    let mount_a = snap_a.workspaces[0].id.clone();
    let dev_a_id = snap_a.workspaces[0].device_id.clone();
    assert_eq!(mount_a, "app");
    let tok_a = super::support::rotate_token(&state, &mount_a).await;

    // Device B mounts colliding "app" + "beta" via mock WS Agent so we can reconnect with same device_token
    let pair_b = state.mint_pair_token().await.unwrap();
    let reg_b_app = WorkspaceRegistration {
        extensions: Default::default(),
        agent_workspace_id: "app".into(),
        scope_id: "scope_app".into(),
        admission: Default::default(),
        name: "app".into(),
        root_label: "/tmp/b".into(),
        root_fingerprint: "fp-b-1".into(),
        capabilities: Capabilities::read_only(),
        tools: vec![ToolDefinition {
            name: "list_dirs".into(),
            description: "List".into(),
            input_schema: json!({ "type": "object" }),
            annotations: Value::Null,
            extra: Default::default(),
        }],
    };
    let reg_b_beta = WorkspaceRegistration {
        extensions: Default::default(),
        agent_workspace_id: "beta".into(),
        scope_id: "scope_beta".into(),
        admission: Default::default(),
        name: "beta".into(),
        root_label: "/tmp/beta".into(),
        root_fingerprint: "fp-beta-1".into(),
        capabilities: Capabilities::read_only(),
        tools: reg_b_app.tools.clone(),
    };

    let initial = MockAgent::connect(
        &public_base,
        "dev-b",
        Registration::Pair(pair_b.pair_token),
        vec![reg_b_app.clone(), reg_b_beta.clone()],
    )
    .await;
    let mount_b_app = initial.mount("app").mount_id.clone();
    let mount_b_beta = initial.mount("beta").mount_id.clone();
    let tok_b_app_1 = initial.mount("app").mcp_token.clone().unwrap();
    let tok_b_beta_1 = initial.mount("beta").mcp_token.clone().unwrap();
    assert_ne!(mount_b_app, "app");
    assert!(mount_b_app.starts_with("app-"));
    let dev_b_tok = initial.device_token;
    let mut ws_b1 = initial.socket;
    // Serve one round of calls on ws_b1 -> verifies agent_workspace_id routing on suffixed mount_id
    let b1_task = tokio::spawn(async move {
        while let Some(Ok(Message::Text(t))) = ws_b1.next().await {
            if let Ok(RelayMessage::InvokeTool {
                request_id,
                scope_id,
                workspace_id,
                ..
            }) = serde_json::from_str(&t)
            {
                let reply = AgentMessage::ToolResult {
                    request_id,
                    scope_id,
                    workspace_id: workspace_id.clone(),
                    outcome: ToolOutcome::text(format!("b1:{workspace_id}")),
                };
                let _ = ws_b1
                    .send(Message::Text(serde_json::to_string(&reply).unwrap().into()))
                    .await;
            }
        }
    });

    let call_a = call_tool(
        &client,
        &public_base,
        &mount_a,
        &tok_a,
        "list_dirs",
        json!({}),
    )
    .await;
    assert!(tool_text(&call_a).contains("a.txt"));
    let call_b = call_tool(
        &client,
        &public_base,
        &mount_b_app,
        &tok_b_app_1,
        "list_dirs",
        json!({}),
    )
    .await;
    assert_eq!(tool_text(&call_b), "b1:app");

    // Device A disconnects -> catalog stays listable, calls fail offline;
    // Device B keeps its suffixed mount_id even after Device A leaves!
    handle_a.abort();
    wait_status(&client, &admin_base, "col-admin", |s| s.online_devices == 1).await;

    let cached_list_a = list_tools(&client, &public_base, &mount_a, &tok_a).await;
    assert!(cached_list_a.iter().any(|n| n == "list_dirs"));
    let offline_call_a = call_tool(
        &client,
        &public_base,
        &mount_a,
        &tok_a,
        "list_dirs",
        json!({}),
    )
    .await;
    assert_eq!(offline_call_a["error"]["code"], -32002);

    // Explicitly revoke Device A (freeing the unsuffixed "app" name) before reconnecting Device B.
    let rev_a = client
        .post(format!("{admin_base}/api/admin/devices/{dev_a_id}/revoke"))
        .bearer_auth("col-admin")
        .send()
        .await
        .unwrap();
    assert_eq!(rev_a.status(), 200);

    // Issue a multi-workspace OAuth grant for Device B's [mount_b_app, mount_b_beta] plus a second pending code for mount_b_app
    let oauth = OAuthClient::register(&client, &public_base).await;
    let code = oauth.code("col-admin", "__all__", &[]).await;
    let tokens = oauth.exchange(&code, VERIFIER).await;
    assert_eq!(tokens.status(), 200);
    let tokens: Value = tokens.json().await.unwrap();
    let access = tokens["access_token"].as_str().unwrap();
    let refresh = tokens["refresh_token"].as_str().unwrap();
    let target = mcp_url(&public_base, &mount_b_app);
    let pending_params = &[("resource", target.as_str())];
    let unexchanged_code = oauth.code("col-admin", &mount_b_app, pending_params).await;
    let stale_csrf = oauth.consent(pending_params).await;

    // Reconnect Device B with unchanged caps first -> keeps mount_b_app, mount_b_beta, and tokens!
    b1_task.abort();

    let mut unchanged = MockAgent::connect(
        &public_base,
        "dev-b",
        Registration::Reconnect(dev_b_tok.clone()),
        vec![reg_b_app.clone(), reg_b_beta.clone()],
    )
    .await;
    assert_eq!(unchanged.mount("app").mount_id, mount_b_app);
    assert!(unchanged.mount("app").mcp_token.is_none());
    assert_eq!(unchanged.mount("app").scope_id, reg_b_app.scope_id);
    assert_eq!(unchanged.mount("beta").mount_id, mount_b_beta);
    assert!(unchanged.mount("beta").mcp_token.is_none());
    // Now expand capability on "app" (read_only -> read_write) and keep "beta" unchanged!
    let mut expanded_b_app = reg_b_app.clone();
    expanded_b_app.capabilities = Capabilities::read_write();
    expanded_b_app.scope_id = "app_expanded".into();
    let mut expanded = MockAgent::connect(
        &public_base,
        "dev-b",
        Registration::Reconnect(dev_b_tok.clone()),
        vec![expanded_b_app, reg_b_beta.clone()],
    )
    .await;
    assert_eq!(expanded.mount("app").mount_id, mount_b_app);
    assert_eq!(expanded.mount("beta").mount_id, mount_b_beta);
    let tok_b_app_3 = expanded.mount("app").mcp_token.clone().unwrap();
    assert_ne!(tok_b_app_3, tok_b_app_1);
    assert!(expanded.mount("beta").mcp_token.is_none());
    let retired = unchanged
        .socket
        .next()
        .await
        .unwrap()
        .unwrap()
        .into_text()
        .unwrap();
    assert!(
        matches!(serde_json::from_str(&retired).unwrap(), RelayMessage::Superseded { retired_scopes } if retired_scopes == ["scope_app"])
    );

    let mut reduced = reg_b_app.clone();
    reduced.scope_id = "app_reduced".into();
    let reduced = MockAgent::connect(
        &public_base,
        "dev-b",
        Registration::Reconnect(dev_b_tok.clone()),
        vec![reduced, reg_b_beta.clone()],
    )
    .await;
    assert!(reduced.mount("app").mcp_token.is_none());
    let retired = expanded
        .socket
        .next()
        .await
        .unwrap()
        .unwrap()
        .into_text()
        .unwrap();
    assert!(
        matches!(serde_json::from_str(&retired).unwrap(), RelayMessage::Superseded { retired_scopes } if retired_scopes == ["app_expanded"])
    );
    let authorized = state
        .get_workspace_for_mcp(&mount_b_app, Some(&tok_b_app_3))
        .await
        .unwrap();
    assert_eq!(authorized.scope_id, "app_reduced");
    assert_eq!(authorized.capabilities, Capabilities::read_only());

    // Old static token for expanded mount_b_app -> 401; multi-grant lost mount_b_app (403) but kept mount_b_beta (200)
    let old_static_on_app = mcp_post(
        &client,
        &mcp_url(&public_base, &mount_b_app),
        Some(&tok_b_app_1),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(old_static_on_app.status(), 401);

    let oauth_on_expanded_app = mcp_post(
        &client,
        &mcp_url(&public_base, &mount_b_app),
        Some(access),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(oauth_on_expanded_app.status(), 403);

    let oauth_on_unchanged_beta = mcp_post(
        &client,
        &mcp_url(&public_base, &mount_b_beta),
        Some(access),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(oauth_on_unchanged_beta.status(), 200);

    // Unexchanged auth code for expanded mount_b_app was invalidated
    let stale_code_exchange = oauth.exchange(&unexchanged_code, VERIFIER).await;
    assert_eq!(stale_code_exchange.status(), 400);

    // OAuth TOCTOU consent page opened before expansion must reject with 409 and refresh CSRF
    let toctou_post = oauth_approve(
        &client,
        &public_base,
        &stale_csrf,
        "col-admin",
        &mount_b_app,
    )
    .await;
    assert_eq!(toctou_post.status(), 409);

    // Root fingerprint change on beta rotates beta's static token and empties & revokes multi_access (401 / 400).
    let mut root_changed_beta = reg_b_beta;
    root_changed_beta.root_fingerprint = "fp-beta-2".into();
    root_changed_beta.scope_id = "beta_replaced".into();

    let replaced = MockAgent::connect(
        &public_base,
        "dev-b",
        Registration::Reconnect(dev_b_tok),
        vec![root_changed_beta],
    )
    .await;
    assert_ne!(
        replaced.mount("beta").mcp_token.as_deref(),
        Some(tok_b_beta_1.as_str())
    );

    let grant_empty_after_beta_swap = mcp_post(
        &client,
        &mcp_url(&public_base, &mount_b_beta),
        Some(access),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(grant_empty_after_beta_swap.status(), 401);

    let refresh_after_revoke = oauth.refresh(refresh).await;
    assert_eq!(refresh_after_revoke.status(), 400);
}
