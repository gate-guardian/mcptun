use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use mcptun_agent::{AgentConfig, AgentExit, LocalWorkspaceSpec, run_agent};
use mcptun_protocol::Capabilities;
use mcptun_relay::{RelayConfig, RelayState, StatusSnapshot, serve_relay};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("mcptun-e2e-{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn full_split_plane_mcp_auth_rotation_and_revoke_flow() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let ro_dir = TempDir::new("ro");
    let rw_dir = TempDir::new("rw");
    fs::write(ro_dir.0.join("readme.md"), "# ReadOnly Repo\nhello world\n").unwrap();
    fs::write(rw_dir.0.join("app.rs"), "fn port() -> u16 { 3000 }\n").unwrap();

    let public_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public_listener.local_addr().unwrap();
    let public_base = format!("http://{public_addr}");

    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let admin_base = format!("http://{admin_addr}");

    let state = RelayState::new(RelayConfig {
        listen: public_addr,
        admin_listen: admin_addr,
        public_url: Some("https://demo.trycloudflare.com".into()),
        admin_token: "test-admin-secret".into(),
        require_mcp_auth: true,
        bootstrap_pair: false,
    });

    let pair = state.mint_pair_token().await;
    assert!(pair.join_command.contains("https://demo.trycloudflare.com"));

    let state_bg = state.clone();
    tokio::spawn(async move {
        let _ = serve_relay(public_listener, admin_listener, state_bg).await;
    });

    let client = reqwest::Client::new();

    // Verify public plane hides /api/admin/* and serves minimal /
    let pub_root = client.get(format!("{public_base}/")).send().await.unwrap();
    assert_eq!(pub_root.status(), 200);
    let pub_admin = client
        .get(format!("{public_base}/api/admin/status"))
        .bearer_auth("test-admin-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(pub_admin.status(), 404);

    // Verify admin plane rejects proxied/Cloudflare headers even with valid token
    let proxied_admin = client
        .get(format!("{admin_base}/api/admin/status"))
        .bearer_auth("test-admin-secret")
        .header("CF-Ray", "8abc123456-SJC")
        .send()
        .await
        .unwrap();
    assert_eq!(proxied_admin.status(), 403);

    // Connect real Agent over public listener with 2 workspaces: ro (read-only) and rw (read+edit)
    let agent_cfg = AgentConfig {
        relay_url: public_base.clone(),
        pair_token: Some(pair.pair_token.clone()),
        device_token: None,
        device_name: "e2e-laptop".into(),
        workspaces: vec![
            LocalWorkspaceSpec {
                id: "ro".into(),
                name: "ro".into(),
                path: ro_dir.0.clone(),
                capabilities: Capabilities::read_only(),
            },
            LocalWorkspaceSpec {
                id: "rw".into(),
                name: "rw".into(),
                path: rw_dir.0.clone(),
                capabilities: Capabilities::read_write(),
            },
        ],
    };
    let agent_handle = tokio::spawn(async move { run_agent(agent_cfg).await });

    // Poll admin plane for mounted workspaces and their issued MCP Bearer tokens
    let mut device_id = String::new();
    let mut ro_token = String::new();
    let mut rw_token = String::new();
    for _ in 0..40 {
        let snap: StatusSnapshot = client
            .get(format!("{admin_base}/api/admin/status"))
            .bearer_auth("test-admin-secret")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if snap.online_devices == 1 && snap.total_workspaces == 2 {
            device_id = snap.devices[0].id.clone();
            for ws in &snap.workspaces {
                assert!(ws.mcp_url.starts_with("https://demo.trycloudflare.com/d/"));
                if ws.id == "ro" {
                    ro_token = ws.mcp_token.clone().unwrap();
                } else if ws.id == "rw" {
                    rw_token = ws.mcp_token.clone().unwrap();
                }
            }
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!device_id.is_empty(), "agent did not come online in time");
    assert!(!ro_token.is_empty() && !rw_token.is_empty());

    // Single-use pair token replay is rejected
    let replay_exit = run_agent(AgentConfig {
        relay_url: public_base.clone(),
        pair_token: Some(pair.pair_token),
        device_token: None,
        device_name: "attacker".into(),
        workspaces: vec![LocalWorkspaceSpec {
            id: "rogue".into(),
            name: "rogue".into(),
            path: ro_dir.0.clone(),
            capabilities: Capabilities::read_only(),
        }],
    })
    .await
    .unwrap();
    assert!(matches!(replay_exit, AgentExit::Rejected(_)));

    // Missing or wrong Bearer token rejected on public MCP endpoint
    let no_auth = client
        .post(format!("{public_base}/d/ro/mcp"))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_auth.status(), 401);

    let wrong_auth = client
        .post(format!("{public_base}/d/ro/mcp"))
        .bearer_auth("mcp_wrong")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_auth.status(), 401);

    // 1. Authenticated MCP initialize on /d/ro/mcp
    let init_resp = client
        .post(format!("{public_base}/d/ro/mcp"))
        .bearer_auth(&ro_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2026-07-28" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(init_resp.status(), 200);
    assert!(init_resp.headers().contains_key("mcp-session-id"));

    // 2. tools/list on ro exposes read tools & omits write/delete tools; rw exposes edit/write/move & omits delete_file
    // Also verify HTTP gzip compression works on /d/{ws}/mcp
    let ro_tools_gzip = client
        .post(format!("{public_base}/d/ro/mcp"))
        .bearer_auth(&ro_token)
        .header("accept-encoding", "gzip")
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        ro_tools_gzip
            .headers()
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let ro_tools_gz_bytes = ro_tools_gzip.bytes().await.unwrap();
    assert!(ro_tools_gz_bytes.starts_with(&[0x1f, 0x8b]));

    let ro_tools_raw_resp = client
        .post(format!("{public_base}/d/ro/mcp"))
        .bearer_auth(&ro_token)
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    let ro_tools_raw_bytes = ro_tools_raw_resp.bytes().await.unwrap();
    assert!(ro_tools_gz_bytes.len() < ro_tools_raw_bytes.len());
    let ro_tools: Value = serde_json::from_slice(&ro_tools_raw_bytes).unwrap();
    let ro_names: Vec<&str> = ro_tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(ro_names.contains(&"find_files"));
    assert!(ro_names.contains(&"read_many_files"));
    assert!(!ro_names.contains(&"edit_file"));
    assert!(!ro_names.contains(&"write_file"));
    assert!(!ro_names.contains(&"move_file"));
    assert!(!ro_names.contains(&"delete_file"));
    assert!(!ro_names.contains(&"exec_command"));

    let rw_tools: Value = client
        .post(format!("{public_base}/d/rw/mcp"))
        .bearer_auth(&rw_token)
        .json(&json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rw_names: Vec<&str> = rw_tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(rw_names.contains(&"edit_file"));
    assert!(rw_names.contains(&"write_file"));
    assert!(rw_names.contains(&"move_file"));
    assert!(!rw_names.contains(&"delete_file"));
    assert!(!rw_names.contains(&"exec_command"));

    // 3. Traversal attempt on ro is denied and audited
    let trav_res: Value = client
        .post(format!("{public_base}/d/ro/mcp"))
        .bearer_auth(&ro_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": "../../etc/passwd" }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(trav_res["result"]["isError"], true);

    // 4. Read rw/app.rs (verify compact plain text without structuredContent) and apply atomic edit
    let rw_read: Value = client
        .post(format!("{public_base}/d/rw/mcp"))
        .bearer_auth(&rw_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "path": "app.rs" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(rw_read["result"].get("structuredContent").is_none());
    let rw_read_text = rw_read["result"]["content"][0]["text"].as_str().unwrap();
    assert!(rw_read_text.contains("# app.rs (lines 1-1/1, sha256: "));
    assert!(rw_read_text.contains("1: fn port() -> u16 { 3000 }"));
    let sha = extract_sha256_from_text(rw_read_text);

    let rw_edit_ok: Value = client
        .post(format!("{public_base}/d/rw/mcp"))
        .bearer_auth(&rw_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "edit_file",
                "arguments": {
                    "path": "app.rs",
                    "expected_sha256": sha,
                    "old_text": "3000",
                    "new_text": "4000"
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rw_edit_ok["result"]["isError"], false);
    assert!(rw_edit_ok["result"].get("structuredContent").is_none());
    assert!(
        rw_edit_ok["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("# edited app.rs")
    );
    assert_eq!(
        fs::read_to_string(rw_dir.0.join("app.rs")).unwrap(),
        "fn port() -> u16 { 4000 }\n"
    );

    // 4b. write_file (create), find_files, read_many_files, search (context + files_only), multi-hunk edit_file, move_file, and delete_file denial
    let rw_write_new: Value = client
        .post(format!("{public_base}/d/rw/mcp"))
        .bearer_auth(&rw_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 61,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {
                    "path": "src/util.rs",
                    "content": "pub fn a() {}\npub fn b() {}\n"
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rw_write_new["result"]["isError"], false);
    let util_sha = extract_sha256_from_text(rw_write_new["result"]["content"][0]["text"].as_str().unwrap());

    let rw_multi_edit: Value = client
        .post(format!("{public_base}/d/rw/mcp"))
        .bearer_auth(&rw_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 62,
            "method": "tools/call",
            "params": {
                "name": "edit_file",
                "arguments": {
                    "path": "src/util.rs",
                    "expected_sha256": util_sha,
                    "edits": [
                        { "old_text": "fn a()", "new_text": "fn alpha()" },
                        { "old_text": "fn b()", "new_text": "fn beta()" }
                    ]
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rw_multi_edit["result"]["isError"], false);
    assert_eq!(
        fs::read_to_string(rw_dir.0.join("src/util.rs")).unwrap(),
        "pub fn alpha() {}\npub fn beta() {}\n"
    );

    let rw_find: Value = client
        .post(format!("{public_base}/d/rw/mcp"))
        .bearer_auth(&rw_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 63,
            "method": "tools/call",
            "params": { "name": "find_files", "arguments": { "glob": "*.rs" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rw_find["result"]["isError"], false);
    let find_text = rw_find["result"]["content"][0]["text"].as_str().unwrap();
    assert!(find_text.contains("# . (2 entries)"));
    assert!(find_text.contains("app.rs"));
    assert!(find_text.contains("src/util.rs"));

    let rw_search_ctx: Value = client
        .post(format!("{public_base}/d/rw/mcp"))
        .bearer_auth(&rw_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 68,
            "method": "tools/call",
            "params": {
                "name": "search",
                "arguments": { "query": "fn alpha", "context_lines": 1 }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rw_search_ctx["result"]["isError"], false);
    let ctx_text = rw_search_ctx["result"]["content"][0]["text"].as_str().unwrap();
    assert!(ctx_text.contains("src/util.rs:1: pub fn alpha() {}"));
    assert!(ctx_text.contains("src/util.rs-2- pub fn beta() {}"));

    let rw_search_files: Value = client
        .post(format!("{public_base}/d/rw/mcp"))
        .bearer_auth(&rw_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 69,
            "method": "tools/call",
            "params": {
                "name": "search",
                "arguments": { "query": "pub fn", "files_only": true }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rw_search_files["result"]["isError"], false);
    let sf_text = rw_search_files["result"]["content"][0]["text"].as_str().unwrap();
    assert!(sf_text.contains("# search (1 files matched"));
    assert!(sf_text.contains("src/util.rs"));

    let rw_batch_read: Value = client
        .post(format!("{public_base}/d/rw/mcp"))
        .bearer_auth(&rw_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 64,
            "method": "tools/call",
            "params": {
                "name": "read_many_files",
                "arguments": {
                    "files": [
                        { "path": "app.rs" },
                        { "path": "src/util.rs" }
                    ],
                    "include_sha256": false
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rw_batch_read["result"]["isError"], false);
    let batch_text = rw_batch_read["result"]["content"][0]["text"].as_str().unwrap();
    assert!(batch_text.contains("# read_many_files (2 files"));
    assert!(batch_text.contains("## app.rs (lines 1-1"));
    assert!(batch_text.contains("## src/util.rs (lines 1-2"));

    let rw_move: Value = client
        .post(format!("{public_base}/d/rw/mcp"))
        .bearer_auth(&rw_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 65,
            "method": "tools/call",
            "params": {
                "name": "move_file",
                "arguments": { "from": "src/util.rs", "to": "src/helpers.rs" }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rw_move["result"]["isError"], false);
    assert!(rw_dir.0.join("src/helpers.rs").exists());

    let rw_del_denied: Value = client
        .post(format!("{public_base}/d/rw/mcp"))
        .bearer_auth(&rw_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 66,
            "method": "tools/call",
            "params": {
                "name": "delete_file",
                "arguments": { "path": "src/helpers.rs" }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rw_del_denied["result"]["isError"], true);

    let rw_exec_denied: Value = client
        .post(format!("{public_base}/d/rw/mcp"))
        .bearer_auth(&rw_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 67,
            "method": "tools/call",
            "params": {
                "name": "exec_command",
                "arguments": { "program": "cat", "args": ["app.rs"] }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rw_exec_denied["result"]["isError"], true);

    // 5. Admin live test works without needing workspace MCP bearer token
    let admin_probe = client
        .post(format!("{admin_base}/api/admin/test-mcp/ro"))
        .bearer_auth("test-admin-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(admin_probe.status(), 200);

    // 6. Rotate MCP token for ro -> old token fails (403), new token works (200)
    let rot_json: Value = client
        .post(format!("{admin_base}/api/admin/workspaces/ro/rotate-token"))
        .bearer_auth("test-admin-secret")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let new_ro_token = rot_json["mcp_token"].as_str().unwrap().to_string();
    assert_ne!(new_ro_token, ro_token);

    let old_tok_call = client
        .post(format!("{public_base}/d/ro/mcp"))
        .bearer_auth(&ro_token)
        .json(&json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    assert_eq!(old_tok_call.status(), 401);

    let new_tok_call = client
        .post(format!("{public_base}/d/ro/mcp"))
        .bearer_auth(&new_ro_token)
        .json(&json!({ "jsonrpc": "2.0", "id": 8, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    assert_eq!(new_tok_call.status(), 200);

    // 7. Revoke device -> Agent terminates and subsequent MCP calls fail
    let rev_resp = client
        .post(format!("{admin_base}/api/admin/devices/{device_id}/revoke"))
        .bearer_auth("test-admin-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), 200);

    let agent_res = tokio::time::timeout(Duration::from_secs(5), agent_handle)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(agent_res, AgentExit::Revoked(_)));

    let post_revoke = client
        .post(format!("{public_base}/d/rw/mcp"))
        .bearer_auth(&rw_token)
        .json(&json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_revoke.status(), 403);

    // 8. Re-pairing a new device with --allow-delete and --allow-exec reclaims the revoked workspace ID
    let pair2 = state.mint_pair_token().await;
    let public_base_reclaim = public_base.clone();
    let rw_path_reclaim = rw_dir.0.clone();
    let reclaim_handle = tokio::spawn(async move {
        run_agent(AgentConfig {
            relay_url: public_base_reclaim,
            pair_token: Some(pair2.pair_token),
            device_token: None,
            device_name: "e2e-reclaim".into(),
            workspaces: vec![LocalWorkspaceSpec {
                id: "rw".into(),
                name: "rw".into(),
                path: rw_path_reclaim,
                capabilities: Capabilities {
                    read: true,
                    edit: true,
                    delete: true,
                    exec: true,
                    net: false,
                },
            }],
        })
        .await
    });

    let mut reclaimed = false;
    let mut rwd_token = String::new();
    for _ in 0..40 {
        let snap: StatusSnapshot = client
            .get(format!("{admin_base}/api/admin/status"))
            .bearer_auth("test-admin-secret")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if let Some(ws) = snap
            .workspaces
            .iter()
            .find(|w| w.id == "rw" && w.online && w.device_name == "e2e-reclaim")
        {
            rwd_token = ws.mcp_token.clone().unwrap();
            reclaimed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(reclaimed, "new device should reclaim revoked workspace ID 'rw'");

    let rwd_tools: Value = client
        .post(format!("{public_base}/d/rw/mcp"))
        .bearer_auth(&rwd_token)
        .json(&json!({ "jsonrpc": "2.0", "id": 100, "method": "tools/list" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rwd_names: Vec<&str> = rwd_tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(rwd_names.contains(&"delete_file"));
    assert!(rwd_names.contains(&"exec_command"));

    let rwd_exec_ok: Value = client
        .post(format!("{public_base}/d/rw/mcp"))
        .bearer_auth(&rwd_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "exec_command",
                "arguments": { "program": "cat", "args": ["app.rs"] }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rwd_exec_ok["result"]["isError"], false);
    assert!(rwd_exec_ok["result"].get("structuredContent").is_none());
    let exec_text = rwd_exec_ok["result"]["content"][0]["text"].as_str().unwrap();
    assert!(exec_text.contains("exit=0"));
    assert!(exec_text.contains("fn port() -> u16 { 4000 }"));

    let rwd_del_ok: Value = client
        .post(format!("{public_base}/d/rw/mcp"))
        .bearer_auth(&rwd_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "delete_file",
                "arguments": { "path": "src/helpers.rs" }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rwd_del_ok["result"]["isError"], false);
    assert!(!rw_dir.0.join("src/helpers.rs").exists());

    reclaim_handle.abort();
}

#[tokio::test]
async fn oauth21_discovery_dcr_pkce_scope_refresh_and_revoke_flow() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use sha2::{Digest, Sha256};

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let ro_dir = TempDir::new("oauth-ro");
    let rw_dir = TempDir::new("oauth-rw");
    fs::write(ro_dir.0.join("notes.txt"), "oauth protected file\n").unwrap();
    fs::write(rw_dir.0.join("secret.txt"), "other workspace\n").unwrap();

    let public_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public_listener.local_addr().unwrap();
    let public_base = format!("http://{public_addr}");

    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let admin_base = format!("http://{admin_addr}");

    let state = RelayState::new(RelayConfig {
        listen: public_addr,
        admin_listen: admin_addr,
        public_url: Some(public_base.clone()),
        admin_token: "oauth-admin-pass".into(),
        require_mcp_auth: true,
        bootstrap_pair: false,
    });
    let pair = state.mint_pair_token().await;
    let state_bg = state.clone();
    tokio::spawn(async move {
        let _ = serve_relay(public_listener, admin_listener, state_bg).await;
    });

    let agent_relay_url = public_base.clone();
    let _agent_handle = tokio::spawn(async move {
        run_agent(AgentConfig {
            relay_url: agent_relay_url,
            pair_token: Some(pair.pair_token),
            device_token: None,
            device_name: "oauth-box".into(),
            workspaces: vec![
                LocalWorkspaceSpec {
                    id: "ro".into(),
                    name: "ro".into(),
                    path: ro_dir.0.clone(),
                    capabilities: Capabilities::read_only(),
                },
                LocalWorkspaceSpec {
                    id: "rw".into(),
                    name: "rw".into(),
                    path: rw_dir.0.clone(),
                    capabilities: Capabilities::read_write(),
                },
            ],
        })
        .await
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    for _ in 0..40 {
        let snap: StatusSnapshot = client
            .get(format!("{admin_base}/api/admin/status"))
            .bearer_auth("oauth-admin-pass")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if snap.online_devices == 1 && snap.total_workspaces == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 1. Unauthenticated /d/ro/mcp returns 401 with WWW-Authenticate resource_metadata
    let challenge_resp = client
        .post(format!("{public_base}/d/ro/mcp"))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
        .send()
        .await
        .unwrap();
    assert_eq!(challenge_resp.status(), 401);
    let www_auth = challenge_resp
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(www_auth.contains("resource_metadata="));
    assert!(www_auth.contains("/.well-known/oauth-protected-resource/d/ro/mcp"));

    // 2. Fetch RFC 9728 PRM and RFC 8414 AS metadata (CIMD flag supported)
    let prm: Value = client
        .get(format!("{public_base}/.well-known/oauth-protected-resource/d/ro/mcp"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prm["resource"], format!("{public_base}/d/ro/mcp"));
    assert_eq!(prm["authorization_servers"][0], public_base);

    let as_meta: Value = client
        .get(format!("{public_base}/.well-known/oauth-authorization-server"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(as_meta["client_id_metadata_document_supported"], true);
    assert_eq!(as_meta["code_challenge_methods_supported"][0], "S256");

    // 3. DCR registration
    let redirect_uri = "https://gemini.google.com/oauth/callback";
    let dcr_resp = client
        .post(format!("{public_base}/oauth/register"))
        .json(&json!({
            "client_name": "Gemini Connector",
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "none"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dcr_resp.status(), 201);
    let dcr_json: Value = dcr_resp.json().await.unwrap();
    let dcr_client_id = dcr_json["client_id"].as_str().unwrap().to_string();

    // 4. PKCE authorize GET -> wrong passcode 401 -> valid passcode 302 redirect
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-extra-entropy-12345";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    let consent_html = client
        .get(format!("{public_base}/oauth/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", dcr_client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("state", "xyz123"),
            ("resource", &format!("{public_base}/d/ro/mcp")),
        ])
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    let csrf1 = extract_csrf_from_html(&consent_html);

    let bad_pass = client
        .post(format!("{public_base}/oauth/authorize"))
        .form(&[
            ("csrf_token", csrf1.as_str()),
            ("action", "approve"),
            ("passcode", "wrong-pass"),
            ("workspace_id", "ro"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_pass.status(), 401);
    let retry_html = bad_pass.text().await.unwrap();
    let csrf2 = extract_csrf_from_html(&retry_html);

    let ok_auth = client
        .post(format!("{public_base}/oauth/authorize"))
        .form(&[
            ("csrf_token", csrf2.as_str()),
            ("action", "approve"),
            ("passcode", "oauth-admin-pass"),
            ("workspace_id", "ro"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(ok_auth.status(), 302);
    let loc = ok_auth.headers().get("location").unwrap().to_str().unwrap();
    let parsed_loc = url::Url::parse(loc).unwrap();
    let mut code = String::new();
    let mut ret_state = String::new();
    let mut ret_iss = String::new();
    for (k, v) in parsed_loc.query_pairs() {
        if k == "code" {
            code = v.into_owned();
        } else if k == "state" {
            ret_state = v.into_owned();
        } else if k == "iss" {
            ret_iss = v.into_owned();
        }
    }
    assert_eq!(ret_state, "xyz123");
    assert_eq!(ret_iss, public_base);
    assert!(!code.is_empty());

    // 5. Wrong PKCE verifier rejected (burns single-use code, so re-authorize once for valid test)
    let bad_pkce = client
        .post(format!("{public_base}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri),
            ("client_id", dcr_client_id.as_str()),
            ("code_verifier", "wrong-verifier-with-at-least-43-characters-long-0000"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_pkce.status(), 400);

    // Re-issue auth code & exchange with valid PKCE verifier
    let consent_html2 = client
        .get(format!("{public_base}/oauth/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", dcr_client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ])
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let csrf3 = extract_csrf_from_html(&consent_html2);
    let ok_auth2 = client
        .post(format!("{public_base}/oauth/authorize"))
        .form(&[
            ("csrf_token", csrf3.as_str()),
            ("action", "approve"),
            ("passcode", "oauth-admin-pass"),
            ("workspace_id", "ro"),
        ])
        .send()
        .await
        .unwrap();
    let loc2 = ok_auth2.headers().get("location").unwrap().to_str().unwrap();
    let code2 = url::Url::parse(loc2)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let tok_resp = client
        .post(format!("{public_base}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code2.as_str()),
            ("redirect_uri", redirect_uri),
            ("client_id", dcr_client_id.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), 200);
    let tok_json: Value = tok_resp.json().await.unwrap();
    let access_token = tok_json["access_token"].as_str().unwrap().to_string();
    let refresh_token = tok_json["refresh_token"].as_str().unwrap().to_string();

    // Code replay rejected
    let replay_code = client
        .post(format!("{public_base}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code2.as_str()),
            ("redirect_uri", redirect_uri),
            ("client_id", dcr_client_id.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(replay_code.status(), 400);

    // 6. Access token works on /d/ro/mcp, rejected with 403 on /d/rw/mcp
    let ro_call = client
        .post(format!("{public_base}/d/ro/mcp"))
        .bearer_auth(&access_token)
        .json(&json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ro_call.status(), 200);

    let rw_cross = client
        .post(format!("{public_base}/d/rw/mcp"))
        .bearer_auth(&access_token)
        .json(&json!({ "jsonrpc": "2.0", "id": 11, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rw_cross.status(), 403);

    // 7. Refresh token rotation invalidates old refresh token and yields new access token
    let refresh_resp = client
        .post(format!("{public_base}/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", dcr_client_id.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(refresh_resp.status(), 200);
    let refreshed: Value = refresh_resp.json().await.unwrap();
    let access2 = refreshed["access_token"].as_str().unwrap().to_string();

    let old_rt_reuse = client
        .post(format!("{public_base}/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", dcr_client_id.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(old_rt_reuse.status(), 400);

    // 8. Admin revokes grant -> immediate 401 on /d/ro/mcp
    let snap: StatusSnapshot = client
        .get(format!("{admin_base}/api/admin/status"))
        .bearer_auth("oauth-admin-pass")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let grant_id = snap.oauth_grants[0].id.clone();

    let rev_grant = client
        .post(format!("{admin_base}/api/admin/oauth/grants/{grant_id}/revoke"))
        .bearer_auth("oauth-admin-pass")
        .send()
        .await
        .unwrap();
    assert_eq!(rev_grant.status(), 200);

    let after_rev = client
        .post(format!("{public_base}/d/ro/mcp"))
        .bearer_auth(&access2)
        .json(&json!({ "jsonrpc": "2.0", "id": 12, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    assert_eq!(after_rev.status(), 401);

    // 9. Static client creation + HTTP Basic Auth token exchange
    let static_client: Value = client
        .post(format!("{admin_base}/api/admin/oauth/clients"))
        .bearer_auth("oauth-admin-pass")
        .json(&json!({
            "client_name": "Gemini Static",
            "redirect_uri": redirect_uri
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sc_id = static_client["client_id"].as_str().unwrap();
    let sc_sec = static_client["client_secret"].as_str().unwrap();

    let sc_html = client
        .get(format!("{public_base}/oauth/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", sc_id),
            ("redirect_uri", redirect_uri),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ])
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let sc_csrf = extract_csrf_from_html(&sc_html);
    let sc_auth = client
        .post(format!("{public_base}/oauth/authorize"))
        .form(&[
            ("csrf_token", sc_csrf.as_str()),
            ("action", "approve"),
            ("passcode", "oauth-admin-pass"),
            ("workspace_id", "rw"),
        ])
        .send()
        .await
        .unwrap();
    let sc_code = url::Url::parse(sc_auth.headers().get("location").unwrap().to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let sc_tok = client
        .post(format!("{public_base}/oauth/token"))
        .basic_auth(sc_id, Some(sc_sec))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", sc_code.as_str()),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(sc_tok.status(), 200);

    // 10. Confidential static client works without PKCE, while public DCR client without PKCE is rejected
    let public_no_pkce = client
        .get(format!("{public_base}/oauth/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", dcr_client_id.as_str()),
            ("redirect_uri", redirect_uri),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(public_no_pkce.status(), 400);

    let conf_no_pkce_html = client
        .get(format!("{public_base}/oauth/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", sc_id),
            ("redirect_uri", redirect_uri),
        ])
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let conf_csrf = extract_csrf_from_html(&conf_no_pkce_html);
    let conf_auth = client
        .post(format!("{public_base}/oauth/authorize"))
        .form(&[
            ("csrf_token", conf_csrf.as_str()),
            ("action", "approve"),
            ("passcode", "oauth-admin-pass"),
            ("workspace_id", "rw"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(conf_auth.status(), 302);
    let conf_code = url::Url::parse(conf_auth.headers().get("location").unwrap().to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let conf_tok = client
        .post(format!("{public_base}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", conf_code.as_str()),
            ("redirect_uri", redirect_uri),
            ("client_id", sc_id),
            ("client_secret", sc_sec),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(conf_tok.status(), 200);
}

fn extract_csrf_from_html(html: &str) -> String {
    let needle = "name=\"csrf_token\" value=\"";
    let start = html.find(needle).expect("csrf_token input missing") + needle.len();
    let end = html[start..].find('"').expect("closing quote missing");
    html[start..start + end].to_string()
}

fn extract_sha256_from_text(text: &str) -> String {
    let needle = "sha256: ";
    let start = text.find(needle).expect("sha256 missing in compact text") + needle.len();
    text[start..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect()
}
