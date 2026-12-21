use std::fs;
use std::time::Duration;

use mcptun_agent::{AgentConfig, AgentExit, run_agent};
use mcptun_engine::SandboxBackend;
use mcptun_protocol::Capabilities;
use serde_json::json;

use super::support::{
    assert_tool_ok, call_tool, extract_version_from_text, list_tools, mcp_post, mcp_url,
    mounted_relay, tool_text, wait_status, ws_spec,
};

#[tokio::test]
async fn pair_token_is_single_use() {
    let rig = mounted_relay().await;
    let replay_exit = run_agent(AgentConfig {
        relay_url: rig.public_base.clone(),
        pair_token: Some(rig.pair_token.clone()),
        device_token: None,
        device_name: "attacker".into(),
        workspaces: vec![ws_spec(
            "rogue",
            rig.ro_dir.0.clone(),
            Capabilities::read_only(),
        )],
    })
    .await
    .unwrap();
    assert!(matches!(replay_exit, AgentExit::Rejected(_)));
}

#[tokio::test]
async fn revocation_disconnects_the_agent_and_frees_the_mount() {
    let mut rig = mounted_relay().await;
    let tools_list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    fs::create_dir_all(rig.rw_dir.0.join("src")).unwrap();
    fs::write(
        rig.rw_dir.0.join("src/helpers.rs"),
        "pub fn alpha() {}\npub fn beta() {}\n",
    )
    .unwrap();
    let rev_resp = rig
        .client
        .post(format!(
            "{}/api/admin/devices/{}/revoke",
            rig.admin_base, rig.device_id
        ))
        .bearer_auth("test-admin-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), 200);

    let agent_res = tokio::time::timeout(Duration::from_secs(5), &mut rig.agent_handle)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(agent_res, AgentExit::Revoked(_)));

    let post_revoke = mcp_post(
        &rig.client,
        &mcp_url(&rig.public_base, "rw"),
        Some(&rig.rw_token),
        tools_list.clone(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(post_revoke.status(), 403);

    // Re-pairing a new device with --allow-delete and --allow-exec reclaims the revoked workspace ID
    let pair2 = rig.state.mint_pair_token().await.unwrap();
    let reclaim_handle = tokio::spawn(run_agent(AgentConfig {
        relay_url: rig.public_base.clone(),
        pair_token: Some(pair2.pair_token),
        device_token: None,
        device_name: "e2e-reclaim".into(),
        workspaces: vec![ws_spec(
            "rw",
            rig.rw_dir.0.clone(),
            Capabilities {
                read: true,
                edit: true,
                delete: true,
                exec: true,
                net: false,
            },
        )],
    }));

    let snap = wait_status(&rig.client, &rig.admin_base, "test-admin-secret", |s| {
        s.workspaces
            .iter()
            .any(|w| w.id == "rw" && w.online && w.device_name == "e2e-reclaim")
    })
    .await;
    let rwd = snap
        .workspaces
        .iter()
        .find(|w| w.id == "rw" && w.device_name == "e2e-reclaim")
        .unwrap();
    let rwd_token = super::support::rotate_token(&rig.state, &rwd.id).await;
    assert!(rwd.capabilities.edit && rwd.capabilities.delete);
    assert_eq!(
        rwd.capabilities.exec,
        matches!(
            SandboxBackend::detect(),
            SandboxBackend::Bubblewrap {
                net_isolated: true,
                ..
            }
        )
    );

    let rwd_names = list_tools(&rig.client, &rig.public_base, "rw", &rwd_token).await;
    assert!(rwd_names.iter().any(|n| n == "change_files"));
    assert!(rwd_names.iter().any(|n| n == "jobs"));
    assert_eq!(
        rwd_names.iter().any(|n| n == "run_command"),
        rwd.capabilities.exec
    );
    if !rwd.capabilities.exec {
        let rec = call_tool(
            &rig.client,
            &rig.public_base,
            "rw",
            &rwd_token,
            "jobs",
            json!({ "action": "recover", "request_key": "rwd-missing" }),
        )
        .await;
        assert_tool_ok(&rec);
        assert!(tool_text(&rec).contains("status=unknown"), "{rec}");

        let denied = call_tool(
            &rig.client,
            &rig.public_base,
            "rw",
            &rwd_token,
            "jobs",
            json!({ "action": "start", "steps": [{ "kind": "tool", "tool": "list_dirs" }] }),
        )
        .await;
        assert_eq!(denied["result"]["isError"], true, "{denied}");
        assert!(tool_text(&denied).contains("requires exec"), "{denied}");
    }

    let rwd_exec_ok = call_tool(
        &rig.client,
        &rig.public_base,
        "rw",
        &rwd_token,
        "run_command",
        json!({ "action": "run", "program": "cat", "args": ["app.rs"] }),
    )
    .await;
    if rwd.capabilities.exec {
        assert_tool_ok(&rwd_exec_ok);
        assert!(rwd_exec_ok["result"].get("structuredContent").is_none());
        let exec_text = tool_text(&rwd_exec_ok);
        assert!(exec_text.contains("exit=0"));
        assert!(exec_text.contains("fn port() -> u16 { 3000 }"));
    } else {
        assert_eq!(rwd_exec_ok["error"]["code"], -32602);
    }

    let helpers_sha = {
        let r = call_tool(
            &rig.client,
            &rig.public_base,
            "rw",
            &rwd_token,
            "read_files",
            json!({ "files": [{ "path": "src/helpers.rs" }] }),
        )
        .await;
        extract_version_from_text(tool_text(&r))
    };
    let rwd_del_ok = call_tool(
        &rig.client,
        &rig.public_base,
        "rw",
        &rwd_token,
        "change_files",
        json!({
            "deletes": [{
                "path": "src/helpers.rs",
                "version": helpers_sha
            }]
        }),
    )
    .await;
    assert_tool_ok(&rwd_del_ok);
    assert!(!rig.rw_dir.0.join("src/helpers.rs").exists());

    reclaim_handle.abort();
}
