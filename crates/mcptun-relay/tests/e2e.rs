use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use mcptun_agent::{AgentConfig, AgentExit, LocalWorkspaceSpec, run_agent};
use mcptun_engine::{SandboxBackend, WorkspaceEngine};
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

// ---------- shared test helpers ----------

fn local_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

fn ws_spec(id: &str, path: PathBuf, capabilities: Capabilities) -> LocalWorkspaceSpec {
    LocalWorkspaceSpec {
        id: id.into(),
        name: id.into(),
        path,
        capabilities,
    }
}

/// Binds public + admin listeners, spawns the relay, returns (state, public_base, admin_base).
async fn start_relay(
    admin_token: &str,
    public_url: Option<String>,
) -> (Arc<RelayState>, String, String) {
    let public_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let state = RelayState::new(RelayConfig {
        listen: public_addr,
        admin_listen: admin_addr,
        public_url,
        admin_token: admin_token.into(),
        require_mcp_auth: true,
        bootstrap_pair: false,
    });
    let bg = Arc::clone(&state);
    tokio::spawn(async move {
        let _ = serve_relay(public_listener, admin_listener, bg).await;
    });
    (
        state,
        format!("http://{public_addr}"),
        format!("http://{admin_addr}"),
    )
}

fn mcp_url(base: &str, ws: &str) -> String {
    format!("{base}/d/{ws}/mcp")
}

fn mcp_post<'a>(
    client: &'a reqwest::Client,
    url: &str,
    token: Option<&'a str>,
    body: Value,
) -> reqwest::RequestBuilder {
    let mut req = client.post(url).json(&body);
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    req
}

async fn mcp_json(client: &reqwest::Client, url: &str, token: &str, body: Value) -> Value {
    mcp_post(client, url, Some(token), body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn list_tools(client: &reqwest::Client, base: &str, ws: &str, token: &str) -> Vec<String> {
    let resp = mcp_json(
        client,
        &mcp_url(base, ws),
        token,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .await;
    resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

async fn call_tool(
    client: &reqwest::Client,
    base: &str,
    ws: &str,
    token: &str,
    name: &str,
    arguments: Value,
) -> Value {
    mcp_json(
        client,
        &mcp_url(base, ws),
        token,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }),
    )
    .await
}

fn tool_text(resp: &Value) -> &str {
    resp["result"]["content"][0]["text"].as_str().unwrap()
}

fn assert_tool_ok(resp: &Value) {
    assert_eq!(resp["result"]["isError"], false, "{}", resp);
}

async fn admin_status(client: &reqwest::Client, admin_base: &str, token: &str) -> StatusSnapshot {
    client
        .get(format!("{admin_base}/api/admin/status"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// Polls the admin status endpoint until `ready` holds (40 × 50ms).
async fn wait_status(
    client: &reqwest::Client,
    admin_base: &str,
    token: &str,
    ready: impl Fn(&StatusSnapshot) -> bool,
) -> StatusSnapshot {
    for _ in 0..40 {
        let snap = admin_status(client, admin_base, token).await;
        if ready(&snap) {
            return snap;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("admin status condition not met in time");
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

// ---------- OAuth flow helpers ----------

async fn oauth_consent_html(
    client: &reqwest::Client,
    base: &str,
    query: &[(&str, &str)],
) -> String {
    client
        .get(format!("{base}/oauth/authorize"))
        .query(query)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
}

async fn oauth_approve(
    client: &reqwest::Client,
    base: &str,
    csrf: &str,
    passcode: &str,
    workspace_id: &str,
) -> reqwest::Response {
    client
        .post(format!("{base}/oauth/authorize"))
        .form(&[
            ("csrf_token", csrf),
            ("action", "approve"),
            ("passcode", passcode),
            ("workspace_id", workspace_id),
        ])
        .send()
        .await
        .unwrap()
}

fn redirect_params(resp: &reqwest::Response) -> HashMap<String, String> {
    let loc = resp.headers().get("location").unwrap().to_str().unwrap();
    url::Url::parse(loc)
        .unwrap()
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

async fn oauth_token_request(
    client: &reqwest::Client,
    base: &str,
    fields: &[(&str, &str)],
) -> reqwest::Response {
    client
        .post(format!("{base}/oauth/token"))
        .form(fields)
        .send()
        .await
        .unwrap()
}

// ---------- tests ----------

#[tokio::test]
async fn full_split_plane_mcp_auth_rotation_and_revoke_flow() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let ro_dir = TempDir::new("ro");
    let rw_dir = TempDir::new("rw");
    fs::write(ro_dir.0.join("readme.md"), "# ReadOnly Repo\nhello world\n").unwrap();
    fs::write(rw_dir.0.join("app.rs"), "fn port() -> u16 { 3000 }\n").unwrap();

    let (state, public_base, admin_base) = start_relay(
        "test-admin-secret",
        Some("https://demo.trycloudflare.com".into()),
    )
    .await;

    let pair = state.mint_pair_token().await;
    assert!(pair.join_command.contains("https://demo.trycloudflare.com"));

    let client = local_client();

    // Public plane hides /api/admin/* and serves minimal /
    let pub_root = client.get(format!("{public_base}/")).send().await.unwrap();
    assert_eq!(pub_root.status(), 200);
    let pub_admin = client
        .get(format!("{public_base}/api/admin/status"))
        .bearer_auth("test-admin-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(pub_admin.status(), 404);

    // Admin plane rejects proxied/Cloudflare headers even with valid token
    let proxied_admin = client
        .get(format!("{admin_base}/api/admin/status"))
        .bearer_auth("test-admin-secret")
        .header("CF-Ray", "8abc123456-SJC")
        .send()
        .await
        .unwrap();
    assert_eq!(proxied_admin.status(), 403);

    // Connect real Agent over public listener with 2 workspaces: ro (read-only) and rw (read+edit)
    let agent_handle = tokio::spawn(run_agent(AgentConfig {
        relay_url: public_base.clone(),
        pair_token: Some(pair.pair_token.clone()),
        device_token: None,
        device_name: "e2e-laptop".into(),
        workspaces: vec![
            ws_spec("ro", ro_dir.0.clone(), Capabilities::read_only()),
            ws_spec("rw", rw_dir.0.clone(), Capabilities::read_write()),
        ],
    }));

    // Poll admin plane for mounted workspaces and their issued MCP Bearer tokens
    let snap = wait_status(&client, &admin_base, "test-admin-secret", |s| {
        s.online_devices == 1 && s.total_workspaces == 2
    })
    .await;
    let device_id = snap.devices[0].id.clone();
    let (mut ro_token, mut rw_token) = (String::new(), String::new());
    for ws in &snap.workspaces {
        assert!(ws.mcp_url.starts_with("https://demo.trycloudflare.com/d/"));
        if ws.id == "ro" {
            ro_token = ws.mcp_token.clone().unwrap();
        } else if ws.id == "rw" {
            rw_token = ws.mcp_token.clone().unwrap();
        }
    }
    assert!(!ro_token.is_empty() && !rw_token.is_empty());

    // Single-use pair token replay is rejected
    let replay_exit = run_agent(AgentConfig {
        relay_url: public_base.clone(),
        pair_token: Some(pair.pair_token),
        device_token: None,
        device_name: "attacker".into(),
        workspaces: vec![ws_spec(
            "rogue",
            ro_dir.0.clone(),
            Capabilities::read_only(),
        )],
    })
    .await
    .unwrap();
    assert!(matches!(replay_exit, AgentExit::Rejected(_)));

    // Missing or wrong Bearer token rejected on public MCP endpoint
    let tools_list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    let no_auth = mcp_post(
        &client,
        &mcp_url(&public_base, "ro"),
        None,
        tools_list.clone(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(no_auth.status(), 401);
    let wrong_auth = mcp_post(
        &client,
        &mcp_url(&public_base, "ro"),
        Some("mcp_wrong"),
        tools_list.clone(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(wrong_auth.status(), 401);

    // 1. Authenticated MCP initialize on /d/ro/mcp (2025-11-25) and unsupported 2026-07-28 fallback
    let init_resp = mcp_post(
        &client,
        &mcp_url(&public_base, "ro"),
        Some(&ro_token),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        }),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(init_resp.status(), 200);
    assert!(init_resp.headers().contains_key("mcp-session-id"));
    assert_eq!(
        init_resp
            .headers()
            .get("mcp-protocol-version")
            .and_then(|v| v.to_str().ok()),
        Some("2025-11-25")
    );
    let init_json: Value = init_resp.json().await.unwrap();
    assert_eq!(init_json["result"]["protocolVersion"], "2025-11-25");

    let unsupported_init = mcp_post(
        &client,
        &mcp_url(&public_base, "ro"),
        Some(&ro_token),
        json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "initialize",
            "params": { "protocolVersion": "2026-07-28" }
        }),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(unsupported_init.status(), 200);
    assert_eq!(
        unsupported_init
            .headers()
            .get("mcp-protocol-version")
            .and_then(|v| v.to_str().ok()),
        Some("2025-11-25")
    );
    let unsupported_json: Value = unsupported_init.json().await.unwrap();
    assert_eq!(unsupported_json["result"]["protocolVersion"], "2025-11-25");
    assert_ne!(unsupported_json["result"]["protocolVersion"], "2026-07-28");

    // Post-initialize requests validate MCP-Protocol-Version strictly: 2025-11-25 -> 200; 2026-07-28 / invalid -> 400.
    let valid_ver_list = mcp_post(
        &client,
        &mcp_url(&public_base, "ro"),
        Some(&ro_token),
        tools_list.clone(),
    )
    .header("mcp-protocol-version", "2025-11-25")
    .send()
    .await
    .unwrap();
    assert_eq!(valid_ver_list.status(), 200);

    for (req_id, method, params, bad_ver) in [
        (101, "tools/list", json!(null), "2026-07-28"),
        (
            102,
            "tools/call",
            json!({ "name": "list_dir", "arguments": {} }),
            "2026-07-28",
        ),
        (
            103,
            "tools/call",
            json!({ "name": "list_dir", "arguments": {} }),
            "invalid",
        ),
    ] {
        let mut body = json!({ "jsonrpc": "2.0", "id": req_id, "method": method });
        if !params.is_null() {
            body["params"] = params;
        }
        let bad_resp = mcp_post(&client, &mcp_url(&public_base, "ro"), Some(&ro_token), body)
            .header("mcp-protocol-version", bad_ver)
            .send()
            .await
            .unwrap();
        assert_eq!(
            bad_resp.status(),
            400,
            "expected HTTP 400 for {method} with MCP-Protocol-Version: {bad_ver}"
        );
        assert!(bad_resp.headers().get("mcp-protocol-version").is_none());
        let err_json: Value = bad_resp.json().await.unwrap();
        assert_eq!(err_json["error"]["code"], -32600);
    }

    // 2. tools/list on ro exposes read tools & omits write/delete tools; rw exposes edit/write/move & omits delete_file
    // Also verify HTTP gzip compression works on /d/{ws}/mcp
    let ro_tools_gzip = mcp_post(
        &client,
        &mcp_url(&public_base, "ro"),
        Some(&ro_token),
        tools_list.clone(),
    )
    .header("accept-encoding", "gzip")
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

    let ro_tools_raw_resp = mcp_post(
        &client,
        &mcp_url(&public_base, "ro"),
        Some(&ro_token),
        tools_list.clone(),
    )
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
    assert!(ro_names.contains(&"read_files"));
    assert!(ro_names.contains(&"git"));
    assert!(ro_names.contains(&"project_context"));
    assert!(!ro_names.contains(&"edit_files"));
    assert!(!ro_names.contains(&"run_command"));
    assert!(!ro_names.contains(&"jobs"));

    let rw_names = list_tools(&client, &public_base, "rw", &rw_token).await;
    assert!(rw_names.iter().any(|n| n == "edit_files"));
    assert!(rw_names.iter().any(|n| n == "worktrees"));
    assert!(!rw_names.iter().any(|n| n == "run_command"));

    // 3. Traversal attempt on ro is denied and audited
    let trav_res = call_tool(
        &client,
        &public_base,
        "ro",
        &ro_token,
        "read_files",
        json!({ "files": [{ "path": "../../etc/passwd" }] }),
    )
    .await;
    assert_eq!(trav_res["result"]["isError"], true);

    // 4. Read rw/app.rs (verify compact plain text without structuredContent) and apply atomic edit
    let rw_read = call_tool(
        &client,
        &public_base,
        "rw",
        &rw_token,
        "read_files",
        json!({ "files": [{ "path": "app.rs" }] }),
    )
    .await;
    assert!(rw_read["result"].get("structuredContent").is_none());
    let rw_read_text = tool_text(&rw_read);
    assert!(rw_read_text.contains("# app.rs (lines 1-1/1, sha256: "));
    assert!(rw_read_text.contains("1: fn port() -> u16 { 3000 }"));
    let sha = extract_sha256_from_text(rw_read_text);

    let rw_edit_ok = call_tool(
        &client,
        &public_base,
        "rw",
        &rw_token,
        "edit_files",
        json!({
            "changes": [{
                "kind": "patch",
                "path": "app.rs",
                "expected_sha256": sha,
                "edits": [{ "old_string": "3000", "new_string": "4000" }]
            }]
        }),
    )
    .await;
    assert_tool_ok(&rw_edit_ok);
    assert!(rw_edit_ok["result"].get("structuredContent").is_none());
    assert!(tool_text(&rw_edit_ok).contains("## patched app.rs"));
    assert_eq!(
        fs::read_to_string(rw_dir.0.join("app.rs")).unwrap(),
        "fn port() -> u16 { 4000 }\n"
    );

    // 4b. edit_files: write (create), multi-hunk patch, find_files, search (context + files action), read_files batch, move, and delete/exec denial
    let rw_write_new = call_tool(
        &client,
        &public_base,
        "rw",
        &rw_token,
        "edit_files",
        json!({
            "changes": [{
                "kind": "write",
                "path": "src/util.rs",
                "content": "pub fn a() {}\npub fn b() {}\n"
            }]
        }),
    )
    .await;
    assert_tool_ok(&rw_write_new);
    let util_sha = extract_sha256_from_text(tool_text(&rw_write_new));

    let rw_multi_edit = call_tool(
        &client,
        &public_base,
        "rw",
        &rw_token,
        "edit_files",
        json!({
            "changes": [{
                "kind": "patch",
                "path": "src/util.rs",
                "expected_sha256": util_sha,
                "edits": [
                    { "old_string": "fn a()", "new_string": "fn alpha()" },
                    { "old_string": "fn b()", "new_string": "fn beta()" }
                ]
            }]
        }),
    )
    .await;
    assert_tool_ok(&rw_multi_edit);
    assert_eq!(
        fs::read_to_string(rw_dir.0.join("src/util.rs")).unwrap(),
        "pub fn alpha() {}\npub fn beta() {}\n"
    );

    let rw_find = call_tool(
        &client,
        &public_base,
        "rw",
        &rw_token,
        "find_files",
        json!({ "glob": "*.rs" }),
    )
    .await;
    assert_tool_ok(&rw_find);
    let find_text = tool_text(&rw_find);
    assert!(find_text.contains("# . (2 entries)"));
    assert!(find_text.contains("app.rs"));
    assert!(find_text.contains("src/util.rs"));

    let rw_search_ctx = call_tool(
        &client,
        &public_base,
        "rw",
        &rw_token,
        "search",
        json!({ "pattern": "fn alpha", "context_lines": 1 }),
    )
    .await;
    assert_tool_ok(&rw_search_ctx);
    let ctx_text = tool_text(&rw_search_ctx);
    assert!(ctx_text.contains("src/util.rs:1: pub fn alpha() {}"));
    assert!(ctx_text.contains("src/util.rs-2- pub fn beta() {}"));

    let rw_search_files = call_tool(
        &client,
        &public_base,
        "rw",
        &rw_token,
        "search",
        json!({ "pattern": "pub fn", "action": "files" }),
    )
    .await;
    assert_tool_ok(&rw_search_files);
    let sf_text = tool_text(&rw_search_files);
    assert!(sf_text.contains("# search (1 files matched"));
    assert!(sf_text.contains("src/util.rs"));

    let rw_batch_read = call_tool(
        &client,
        &public_base,
        "rw",
        &rw_token,
        "read_files",
        json!({
            "files": [
                { "path": "app.rs" },
                { "path": "src/util.rs" }
            ],
            "include_sha256": false
        }),
    )
    .await;
    assert_tool_ok(&rw_batch_read);
    let batch_text = tool_text(&rw_batch_read);
    assert!(batch_text.contains("# read_files (2 files"));
    assert!(batch_text.contains("## app.rs (lines 1-1"));
    assert!(batch_text.contains("## src/util.rs (lines 1-2"));

    let rw_move = call_tool(
        &client,
        &public_base,
        "rw",
        &rw_token,
        "edit_files",
        json!({
            "changes": [{
                "kind": "move",
                "from": "src/util.rs",
                "to": "src/helpers.rs"
            }]
        }),
    )
    .await;
    assert_tool_ok(&rw_move);
    assert!(rw_dir.0.join("src/helpers.rs").exists());

    // delete kind requires the delete capability, which "rw" lacks
    let rwd_del_sha = {
        let r = call_tool(
            &client,
            &public_base,
            "rw",
            &rw_token,
            "read_files",
            json!({ "files": [{ "path": "src/helpers.rs" }] }),
        )
        .await;
        extract_sha256_from_text(tool_text(&r))
    };
    let rw_del_denied = call_tool(
        &client,
        &public_base,
        "rw",
        &rw_token,
        "edit_files",
        json!({
            "changes": [{
                "kind": "delete",
                "path": "src/helpers.rs",
                "expected_sha256": rwd_del_sha
            }]
        }),
    )
    .await;
    assert_eq!(rw_del_denied["result"]["isError"], true);

    // Unpublished tool ("run_command" is omitted on rw) is rejected at MCP catalog gate with -32602,
    // while fine-grained action denial inside a published hybrid tool ("checks" run) returns isError: true.
    let rw_exec_denied = call_tool(
        &client,
        &public_base,
        "rw",
        &rw_token,
        "run_command",
        json!({ "action": "run", "program": "cat", "args": ["app.rs"] }),
    )
    .await;
    assert_eq!(rw_exec_denied["error"]["code"], -32602);

    let rw_checks_run_denied = call_tool(
        &client,
        &public_base,
        "rw",
        &rw_token,
        "checks",
        json!({ "action": "run", "id": "cargo:check" }),
    )
    .await;
    assert_eq!(rw_checks_run_denied["result"]["isError"], true);

    // 5. Status payload stays lightweight (tool_count only) and Admin Workspace Probe reveals no filenames
    let status_raw: Value = client
        .get(format!("{admin_base}/api/admin/status"))
        .bearer_auth("test-admin-secret")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws0 = &status_raw["workspaces"][0];
    assert!(ws0["tool_count"].as_u64().unwrap() > 0);
    assert!(ws0.get("tools").is_none());
    assert!(ws0.get("tool_names").is_none());

    let admin_probe = client
        .post(format!("{admin_base}/api/admin/test-mcp/ro"))
        .bearer_auth("test-admin-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(admin_probe.status(), 200);
    let probe_text = admin_probe.text().await.unwrap();
    let probe_json: Value = serde_json::from_str(&probe_text).unwrap();
    assert_eq!(probe_json["probe"]["ok"], true);
    assert!(!probe_json["probe"]["sandbox"].as_str().unwrap().is_empty());
    assert!(probe_json["probe"]["rtt_ms"].is_u64());
    assert!(probe_json["tools"].is_array());
    assert!(!probe_text.contains("readme.md"));
    assert!(!probe_text.contains("app.rs"));
    assert!(!probe_text.contains(&ro_dir.0.display().to_string()));

    // 6. Rotate MCP token for ro -> old token fails (401), new token works (200)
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

    let old_tok_call = mcp_post(
        &client,
        &mcp_url(&public_base, "ro"),
        Some(&ro_token),
        tools_list.clone(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(old_tok_call.status(), 401);
    let new_tok_call = mcp_post(
        &client,
        &mcp_url(&public_base, "ro"),
        Some(&new_ro_token),
        tools_list.clone(),
    )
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

    let post_revoke = mcp_post(
        &client,
        &mcp_url(&public_base, "rw"),
        Some(&rw_token),
        tools_list.clone(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(post_revoke.status(), 403);

    // 8. Re-pairing a new device with --allow-delete and --allow-exec reclaims the revoked workspace ID
    let pair2 = state.mint_pair_token().await;
    let reclaim_handle = tokio::spawn(run_agent(AgentConfig {
        relay_url: public_base.clone(),
        pair_token: Some(pair2.pair_token),
        device_token: None,
        device_name: "e2e-reclaim".into(),
        workspaces: vec![ws_spec(
            "rw",
            rw_dir.0.clone(),
            Capabilities {
                read: true,
                edit: true,
                delete: true,
                exec: true,
                net: false,
            },
        )],
    }));

    let snap = wait_status(&client, &admin_base, "test-admin-secret", |s| {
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
    let rwd_token = rwd.mcp_token.clone().unwrap();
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

    let rwd_names = list_tools(&client, &public_base, "rw", &rwd_token).await;
    assert!(rwd_names.iter().any(|n| n == "edit_files"));
    for tool in ["run_command", "jobs"] {
        assert_eq!(rwd_names.iter().any(|n| n == tool), rwd.capabilities.exec);
    }

    let rwd_exec_ok = call_tool(
        &client,
        &public_base,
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
        assert!(exec_text.contains("fn port() -> u16 { 4000 }"));
    } else {
        assert_eq!(rwd_exec_ok["error"]["code"], -32602);
    }

    let helpers_sha = {
        let r = call_tool(
            &client,
            &public_base,
            "rw",
            &rwd_token,
            "read_files",
            json!({ "files": [{ "path": "src/helpers.rs" }] }),
        )
        .await;
        extract_sha256_from_text(tool_text(&r))
    };
    let rwd_del_ok = call_tool(
        &client,
        &public_base,
        "rw",
        &rwd_token,
        "edit_files",
        json!({
            "changes": [{
                "kind": "delete",
                "path": "src/helpers.rs",
                "expected_sha256": helpers_sha
            }]
        }),
    )
    .await;
    assert_tool_ok(&rwd_del_ok);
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

    let (state, public_base, admin_base) = start_relay("oauth-admin-pass", None).await;
    state.set_public_url(public_base.clone()).await;
    let pair = state.mint_pair_token().await;

    let _agent_handle = tokio::spawn(run_agent(AgentConfig {
        relay_url: public_base.clone(),
        pair_token: Some(pair.pair_token),
        device_token: None,
        device_name: "oauth-box".into(),
        workspaces: vec![
            ws_spec("ro", ro_dir.0.clone(), Capabilities::read_only()),
            ws_spec("rw", rw_dir.0.clone(), Capabilities::read_write()),
        ],
    }));

    let client = local_client();

    wait_status(&client, &admin_base, "oauth-admin-pass", |s| {
        s.online_devices == 1 && s.total_workspaces == 2
    })
    .await;

    // 1. Unauthenticated /d/ro/mcp returns 401 with WWW-Authenticate resource_metadata
    let challenge_resp = mcp_post(
        &client,
        &mcp_url(&public_base, "ro"),
        None,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
    )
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
        .get(format!(
            "{public_base}/.well-known/oauth-protected-resource/d/ro/mcp"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prm["resource"], format!("{public_base}/d/ro/mcp"));
    assert_eq!(prm["authorization_servers"][0], public_base);

    let as_meta: Value = client
        .get(format!(
            "{public_base}/.well-known/oauth-authorization-server"
        ))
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
    let authz_params = [
        ("response_type", "code"),
        ("client_id", dcr_client_id.as_str()),
        ("redirect_uri", redirect_uri),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];

    let consent_html = oauth_consent_html(
        &client,
        &public_base,
        &[
            authz_params[0],
            authz_params[1],
            authz_params[2],
            authz_params[3],
            authz_params[4],
            ("state", "xyz123"),
            ("resource", &format!("{public_base}/d/ro/mcp")),
        ],
    )
    .await;
    let csrf1 = extract_csrf_from_html(&consent_html);

    let bad_pass = oauth_approve(&client, &public_base, &csrf1, "wrong-pass", "ro").await;
    assert_eq!(bad_pass.status(), 401);
    let csrf2 = extract_csrf_from_html(&bad_pass.text().await.unwrap());

    let ok_auth = oauth_approve(&client, &public_base, &csrf2, "oauth-admin-pass", "ro").await;
    assert_eq!(ok_auth.status(), 302);
    let loc_params = redirect_params(&ok_auth);
    assert_eq!(loc_params["state"], "xyz123");
    assert_eq!(loc_params["iss"], public_base);
    let code = loc_params["code"].clone();
    assert!(!code.is_empty());

    // 5. Wrong PKCE verifier rejected (burns single-use code, so re-authorize once for valid test)
    let bad_pkce = oauth_token_request(
        &client,
        &public_base,
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri),
            ("client_id", dcr_client_id.as_str()),
            (
                "code_verifier",
                "wrong-verifier-with-at-least-43-characters-long-0000",
            ),
        ],
    )
    .await;
    assert_eq!(bad_pkce.status(), 400);

    // Re-issue auth code & exchange with valid PKCE verifier
    let consent_html2 = oauth_consent_html(&client, &public_base, &authz_params).await;
    let csrf3 = extract_csrf_from_html(&consent_html2);
    let ok_auth2 = oauth_approve(&client, &public_base, &csrf3, "oauth-admin-pass", "ro").await;
    let code2 = redirect_params(&ok_auth2)["code"].clone();

    let tok_resp = oauth_token_request(
        &client,
        &public_base,
        &[
            ("grant_type", "authorization_code"),
            ("code", code2.as_str()),
            ("redirect_uri", redirect_uri),
            ("client_id", dcr_client_id.as_str()),
            ("code_verifier", verifier),
        ],
    )
    .await;
    assert_eq!(tok_resp.status(), 200);
    let tok_json: Value = tok_resp.json().await.unwrap();
    let access_token = tok_json["access_token"].as_str().unwrap().to_string();
    let refresh_token = tok_json["refresh_token"].as_str().unwrap().to_string();

    // Code replay rejected
    let replay_code = oauth_token_request(
        &client,
        &public_base,
        &[
            ("grant_type", "authorization_code"),
            ("code", code2.as_str()),
            ("redirect_uri", redirect_uri),
            ("client_id", dcr_client_id.as_str()),
            ("code_verifier", verifier),
        ],
    )
    .await;
    assert_eq!(replay_code.status(), 400);

    // 6. Access token works on /d/ro/mcp, rejected with 403 on /d/rw/mcp
    let tools_list = json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/list" });
    let ro_call = mcp_post(
        &client,
        &mcp_url(&public_base, "ro"),
        Some(&access_token),
        tools_list.clone(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(ro_call.status(), 200);
    let rw_cross = mcp_post(
        &client,
        &mcp_url(&public_base, "rw"),
        Some(&access_token),
        tools_list.clone(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(rw_cross.status(), 403);

    // 7. Refresh token rotation invalidates old refresh token and yields new access token
    let refresh_fields = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token.as_str()),
        ("client_id", dcr_client_id.as_str()),
    ];
    let refresh_resp = oauth_token_request(&client, &public_base, &refresh_fields).await;
    assert_eq!(refresh_resp.status(), 200);
    let refreshed: Value = refresh_resp.json().await.unwrap();
    let access2 = refreshed["access_token"].as_str().unwrap().to_string();

    let old_rt_reuse = oauth_token_request(&client, &public_base, &refresh_fields).await;
    assert_eq!(old_rt_reuse.status(), 400);

    // 8. Admin revokes grant -> immediate 401 on /d/ro/mcp
    let snap = admin_status(&client, &admin_base, "oauth-admin-pass").await;
    let grant_id = snap.oauth_grants[0].id.clone();
    let rev_grant = client
        .post(format!(
            "{admin_base}/api/admin/oauth/grants/{grant_id}/revoke"
        ))
        .bearer_auth("oauth-admin-pass")
        .send()
        .await
        .unwrap();
    assert_eq!(rev_grant.status(), 200);

    let after_rev = mcp_post(
        &client,
        &mcp_url(&public_base, "ro"),
        Some(&access2),
        tools_list.clone(),
    )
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

    let sc_html = oauth_consent_html(
        &client,
        &public_base,
        &[
            authz_params[0],
            ("client_id", sc_id),
            authz_params[2],
            authz_params[3],
            authz_params[4],
        ],
    )
    .await;
    let sc_csrf = extract_csrf_from_html(&sc_html);
    let sc_auth = oauth_approve(&client, &public_base, &sc_csrf, "oauth-admin-pass", "rw").await;
    let sc_code = redirect_params(&sc_auth)["code"].clone();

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

    let conf_no_pkce_html = oauth_consent_html(
        &client,
        &public_base,
        &[
            ("response_type", "code"),
            ("client_id", sc_id),
            ("redirect_uri", redirect_uri),
        ],
    )
    .await;
    let conf_csrf = extract_csrf_from_html(&conf_no_pkce_html);
    let conf_auth =
        oauth_approve(&client, &public_base, &conf_csrf, "oauth-admin-pass", "rw").await;
    assert_eq!(conf_auth.status(), 302);
    let conf_code = redirect_params(&conf_auth)["code"].clone();
    let conf_tok = oauth_token_request(
        &client,
        &public_base,
        &[
            ("grant_type", "authorization_code"),
            ("code", conf_code.as_str()),
            ("redirect_uri", redirect_uri),
            ("client_id", sc_id),
            ("client_secret", sc_sec),
        ],
    )
    .await;
    assert_eq!(conf_tok.status(), 200);
}

#[tokio::test]
async fn v2_custom_diagnostics_tool_and_unknown_tool_catalog_gate() {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures_util::{SinkExt, StreamExt};
    use mcptun_protocol::{
        AgentMessage, MAX_FRAME_BYTES, PROTOCOL_VERSION, ProbeResult, RelayMessage, ToolDefinition,
        ToolOutcome, WorkspaceRegistration,
    };
    use tokio_tungstenite::tungstenite::Message;

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let (state, public_base, admin_base) = start_relay("diag-admin", None).await;
    let pair = state.mint_pair_token().await;
    let ws_url = public_base.replacen("http://", "ws://", 1) + "/agent/ws";
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();

    let mut extra = BTreeMap::new();
    extra.insert("title".into(), json!("Custom Diagnostics"));
    extra.insert(
        "icons".into(),
        json!([{ "src": "https://example.com/diag.svg" }]),
    );
    let diag_def = ToolDefinition {
        name: "diagnostics".into(),
        description: "Agent-defined diagnostics tool".into(),
        input_schema: json!({ "type": "object", "additionalProperties": false }),
        annotations: json!({ "readOnlyHint": true }),
        extra,
    };

    let hello = AgentMessage::Hello {
        protocol_version: PROTOCOL_VERSION,
        agent_version: "0.2.0-test".into(),
        device_name: "mock-diag".into(),
        pair_token: Some(pair.pair_token),
        device_token: None,
        workspaces: vec![WorkspaceRegistration {
            agent_workspace_id: "diag".into(),
            name: "diag".into(),
            root_label: "/tmp/diag".into(),
            root_fingerprint: "fp-diag".into(),
            capabilities: Capabilities::read_only(),
            tools: vec![diag_def],
        }],
    };
    ws.send(Message::Text(serde_json::to_string(&hello).unwrap().into()))
        .await
        .unwrap();

    let welcome_txt = match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => t,
        other => panic!("unexpected frame: {other:?}"),
    };
    let RelayMessage::Welcome { workspaces, .. } = serde_json::from_str(&welcome_txt).unwrap()
    else {
        panic!("expected Welcome");
    };
    let mcp_tok = workspaces[0].mcp_token.clone().unwrap();

    let invoke_count = Arc::new(AtomicUsize::new(0));
    let invoke_count_bg = Arc::clone(&invoke_count);
    let probe_count = Arc::new(AtomicUsize::new(0));
    let probe_count_bg = Arc::clone(&probe_count);
    let agent_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws.next().await {
            let Message::Text(txt) = msg else {
                continue;
            };
            match serde_json::from_str::<RelayMessage>(&txt).unwrap() {
                RelayMessage::InvokeTool {
                    request_id,
                    workspace_id,
                    tool,
                    ..
                } => {
                    invoke_count_bg.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(tool, "diagnostics");
                    let reply = AgentMessage::ToolResult {
                        request_id,
                        workspace_id,
                        outcome: ToolOutcome::Ok {
                            text: "diag: all checks green".into(),
                        },
                    };
                    ws.send(Message::Text(serde_json::to_string(&reply).unwrap().into()))
                        .await
                        .unwrap();
                }
                RelayMessage::ProbeWorkspace {
                    request_id,
                    workspace_id,
                } => {
                    let round = probe_count_bg.fetch_add(1, Ordering::SeqCst) + 1;
                    let result = if round == 1 {
                        ProbeResult::Ok {
                            sandbox: "mock-sandbox".into(),
                        }
                    } else {
                        ProbeResult::Err {
                            message: "root directory unreadable".into(),
                        }
                    };
                    let reply = AgentMessage::ProbeResult {
                        request_id,
                        workspace_id,
                        result,
                    };
                    ws.send(Message::Text(serde_json::to_string(&reply).unwrap().into()))
                        .await
                        .unwrap();
                }
                RelayMessage::Ping { ts_ms } => {
                    let pong = AgentMessage::Pong { ts_ms };
                    let _ = ws
                        .send(Message::Text(serde_json::to_string(&pong).unwrap().into()))
                        .await;
                }
                _ => {}
            }
        }
    });

    let client = local_client();
    let list = mcp_json(
        &client,
        &mcp_url(&public_base, "diag"),
        &mcp_tok,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .await;
    let listed = &list["result"]["tools"][0];
    assert_eq!(listed["name"], "diagnostics");
    assert_eq!(listed["title"], "Custom Diagnostics");
    assert!(listed["icons"].is_array());

    let ok_call = call_tool(
        &client,
        &public_base,
        "diag",
        &mcp_tok,
        "diagnostics",
        json!({}),
    )
    .await;
    assert_tool_ok(&ok_call);
    assert_eq!(tool_text(&ok_call), "diag: all checks green");
    assert_eq!(invoke_count.load(Ordering::SeqCst), 1);

    // Calling an unknown tool returns -32602, logs Relay refusal audit, and emits ZERO InvokeTool frames.
    let unknown_call = call_tool(
        &client,
        &public_base,
        "diag",
        &mcp_tok,
        "never_registered",
        json!({}),
    )
    .await;
    assert_eq!(unknown_call["error"]["code"], -32602);
    assert_eq!(invoke_count.load(Ordering::SeqCst), 1);
    assert_eq!(state.pending_call_count(), 0);

    // Oversized InvokeTool (> 1 MiB) is rejected before sending over WSS and leaves zero waiters.
    let huge_call = call_tool(
        &client,
        &public_base,
        "diag",
        &mcp_tok,
        "diagnostics",
        json!({ "blob": "z".repeat(MAX_FRAME_BYTES) }),
    )
    .await;
    assert_eq!(huge_call["error"]["code"], -32002);
    assert_eq!(invoke_count.load(Ordering::SeqCst), 1);
    assert_eq!(state.pending_call_count(), 0);

    let raw_status: Value = client
        .get(format!("{admin_base}/api/admin/status"))
        .bearer_auth("diag-admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(raw_status["workspaces"][0]["tool_count"], 1);
    assert!(raw_status["workspaces"][0].get("tools").is_none());

    let snap = admin_status(&client, &admin_base, "diag-admin").await;
    assert!(snap.audit_log.iter().any(|ev| {
        ev.workspace_id == "diag" && ev.tool == "never_registered" && ev.outcome == "denied"
    }));

    let probe_res: Value = client
        .post(format!("{admin_base}/api/admin/test-mcp/diag"))
        .bearer_auth("diag-admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(probe_res["probe"]["ok"], true);
    assert_eq!(probe_res["probe"]["sandbox"], "mock-sandbox");
    assert_eq!(probe_res["tools"][0]["name"], "diagnostics");

    let probe_err_resp = client
        .post(format!("{admin_base}/api/admin/test-mcp/diag"))
        .bearer_auth("diag-admin")
        .send()
        .await
        .unwrap();
    assert_eq!(probe_err_resp.status(), 502);
    let probe_err_json: Value = probe_err_resp.json().await.unwrap();
    assert_eq!(probe_err_json["probe"]["ok"], false);
    assert_eq!(
        probe_err_json["probe"]["error"],
        "root directory unreadable"
    );
    assert_eq!(state.pending_call_count(), 0);

    agent_task.abort();
}

#[tokio::test]
async fn v2_cross_device_collision_reconnect_expansion_and_oauth_toctou() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use futures_util::{SinkExt, StreamExt};
    use mcptun_protocol::{
        AgentMessage, PROTOCOL_VERSION, RelayMessage, ToolDefinition, ToolOutcome,
        WorkspaceRegistration,
    };
    use sha2::{Digest, Sha256};
    use tokio_tungstenite::tungstenite::Message;

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let dir_a = TempDir::new("col-a");
    let dir_b = TempDir::new("col-b");
    let dir_b_beta = TempDir::new("col-b-beta");
    fs::write(dir_a.0.join("a.txt"), "from-a\n").unwrap();
    fs::write(dir_b.0.join("b.txt"), "from-b\n").unwrap();
    fs::write(dir_b_beta.0.join("beta.txt"), "from-beta\n").unwrap();

    let (state, public_base, admin_base) = start_relay("col-admin", None).await;
    state.set_public_url(public_base.clone()).await;

    // Device A mounts "app" via real run_agent
    let pair_a = state.mint_pair_token().await;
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
    let tok_a = snap_a.workspaces[0].mcp_token.clone().unwrap();

    // Device B mounts colliding "app" + "beta" via mock WS Agent so we can reconnect with same device_token
    let pair_b = state.mint_pair_token().await;
    let ws_url = public_base.replacen("http://", "ws://", 1) + "/agent/ws";

    let reg_b_app = WorkspaceRegistration {
        agent_workspace_id: "app".into(),
        name: "app".into(),
        root_label: "/tmp/b".into(),
        root_fingerprint: "fp-b-1".into(),
        capabilities: Capabilities::read_only(),
        tools: vec![ToolDefinition {
            name: "list_dir".into(),
            description: "List".into(),
            input_schema: json!({ "type": "object" }),
            annotations: Value::Null,
            extra: Default::default(),
        }],
    };
    let reg_b_beta = WorkspaceRegistration {
        agent_workspace_id: "beta".into(),
        name: "beta".into(),
        root_label: "/tmp/beta".into(),
        root_fingerprint: "fp-beta-1".into(),
        capabilities: Capabilities::read_only(),
        tools: reg_b_app.tools.clone(),
    };

    let (mut ws_b1, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    ws_b1
        .send(Message::Text(
            serde_json::to_string(&AgentMessage::Hello {
                protocol_version: PROTOCOL_VERSION,
                agent_version: "0.2.0".into(),
                device_name: "dev-b".into(),
                pair_token: Some(pair_b.pair_token),
                device_token: None,
                workspaces: vec![reg_b_app.clone(), reg_b_beta.clone()],
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let welcome_b1 = match ws_b1.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str::<RelayMessage>(&t).unwrap(),
        other => panic!("unexpected: {other:?}"),
    };
    let RelayMessage::Welcome {
        device_token: Some(dev_b_tok),
        workspaces: mounted_b1,
        ..
    } = welcome_b1
    else {
        panic!("expected Welcome");
    };
    let mount_b_app = mounted_b1
        .iter()
        .find(|w| w.agent_workspace_id == "app")
        .unwrap()
        .mount_id
        .clone();
    let mount_b_beta = mounted_b1
        .iter()
        .find(|w| w.agent_workspace_id == "beta")
        .unwrap()
        .mount_id
        .clone();
    assert_ne!(mount_b_app, "app");
    assert!(mount_b_app.starts_with("app-"));
    let tok_b_app_1 = mounted_b1
        .iter()
        .find(|w| w.mount_id == mount_b_app)
        .unwrap()
        .mcp_token
        .clone()
        .unwrap();
    let tok_b_beta_1 = mounted_b1
        .iter()
        .find(|w| w.mount_id == mount_b_beta)
        .unwrap()
        .mcp_token
        .clone()
        .unwrap();

    // Serve one round of calls on ws_b1 -> verifies agent_workspace_id routing on suffixed mount_id
    let b1_task = tokio::spawn(async move {
        while let Some(Ok(Message::Text(t))) = ws_b1.next().await {
            if let Ok(RelayMessage::InvokeTool {
                request_id,
                workspace_id,
                ..
            }) = serde_json::from_str(&t)
            {
                let reply = AgentMessage::ToolResult {
                    request_id,
                    workspace_id: workspace_id.clone(),
                    outcome: ToolOutcome::Ok {
                        text: format!("b1:{workspace_id}"),
                    },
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
        "list_dir",
        json!({}),
    )
    .await;
    assert!(tool_text(&call_a).contains("a.txt"));
    let call_b = call_tool(
        &client,
        &public_base,
        &mount_b_app,
        &tok_b_app_1,
        "list_dir",
        json!({}),
    )
    .await;
    assert_eq!(tool_text(&call_b), "b1:app");

    // Device A disconnects -> catalog stays listable, calls fail offline;
    // Device B keeps its suffixed mount_id even after Device A leaves!
    handle_a.abort();
    wait_status(&client, &admin_base, "col-admin", |s| s.online_devices == 1).await;

    let cached_list_a = list_tools(&client, &public_base, &mount_a, &tok_a).await;
    assert!(cached_list_a.iter().any(|n| n == "list_dir"));
    let offline_call_a = call_tool(
        &client,
        &public_base,
        &mount_a,
        &tok_a,
        "list_dir",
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
    let redirect_uri = "https://gemini.google.com/oauth/callback";
    let dcr: Value = client
        .post(format!("{public_base}/oauth/register"))
        .json(&json!({
            "client_name": "TOCTOU Client",
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "none"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cid = dcr["client_id"].as_str().unwrap();
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-extra-entropy-67890";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    let consent1 = oauth_consent_html(
        &client,
        &public_base,
        &[
            ("response_type", "code"),
            ("client_id", cid),
            ("redirect_uri", redirect_uri),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ],
    )
    .await;
    let csrf1 = extract_csrf_from_html(&consent1);
    let auth1 = oauth_approve(&client, &public_base, &csrf1, "col-admin", "__all__").await;
    let code1 = redirect_params(&auth1)["code"].clone();
    let tok_pair: Value = oauth_token_request(
        &client,
        &public_base,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code1),
            ("redirect_uri", redirect_uri),
            ("client_id", cid),
            ("code_verifier", verifier),
        ],
    )
    .await
    .json()
    .await
    .unwrap();
    let multi_access = tok_pair["access_token"].as_str().unwrap().to_string();
    let multi_refresh = tok_pair["refresh_token"].as_str().unwrap().to_string();

    // Also mint an unexchanged auth code for mount_b_app AND open a consent page before expansion
    let consent2 = oauth_consent_html(
        &client,
        &public_base,
        &[
            ("response_type", "code"),
            ("client_id", cid),
            ("redirect_uri", redirect_uri),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("resource", &format!("{public_base}/d/{mount_b_app}/mcp")),
        ],
    )
    .await;
    let csrf2 = extract_csrf_from_html(&consent2);
    let auth2 = oauth_approve(&client, &public_base, &csrf2, "col-admin", &mount_b_app).await;
    let unexchanged_code = redirect_params(&auth2)["code"].clone();

    let stale_consent = oauth_consent_html(
        &client,
        &public_base,
        &[
            ("response_type", "code"),
            ("client_id", cid),
            ("redirect_uri", redirect_uri),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("resource", &format!("{public_base}/d/{mount_b_app}/mcp")),
        ],
    )
    .await;
    let stale_csrf = extract_csrf_from_html(&stale_consent);

    // Reconnect Device B with unchanged caps first -> keeps mount_b_app, mount_b_beta, and tokens!
    b1_task.abort();
    let (mut ws_b2, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    ws_b2
        .send(Message::Text(
            serde_json::to_string(&AgentMessage::Hello {
                protocol_version: PROTOCOL_VERSION,
                agent_version: "0.2.0".into(),
                device_name: "dev-b".into(),
                pair_token: None,
                device_token: Some(dev_b_tok.clone()),
                workspaces: vec![reg_b_app.clone(), reg_b_beta.clone()],
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let RelayMessage::Welcome {
        workspaces: mounted_b2,
        ..
    } = (match ws_b2.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("unexpected: {other:?}"),
    })
    else {
        panic!("expected Welcome");
    };
    assert_eq!(
        mounted_b2
            .iter()
            .find(|w| w.agent_workspace_id == "app")
            .unwrap()
            .mount_id,
        mount_b_app
    );
    assert_eq!(
        mounted_b2
            .iter()
            .find(|w| w.agent_workspace_id == "app")
            .unwrap()
            .mcp_token
            .as_deref(),
        Some(tok_b_app_1.as_str())
    );

    // Now expand capability on "app" (read_only -> read_write) and keep "beta" unchanged!
    let mut expanded_b_app = reg_b_app.clone();
    expanded_b_app.capabilities = Capabilities::read_write();
    let (mut ws_b3, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    ws_b3
        .send(Message::Text(
            serde_json::to_string(&AgentMessage::Hello {
                protocol_version: PROTOCOL_VERSION,
                agent_version: "0.2.0".into(),
                device_name: "dev-b".into(),
                pair_token: None,
                device_token: Some(dev_b_tok.clone()),
                workspaces: vec![expanded_b_app, reg_b_beta.clone()],
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let RelayMessage::Welcome {
        workspaces: mounted_b3,
        ..
    } = (match ws_b3.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("unexpected: {other:?}"),
    })
    else {
        panic!("expected Welcome");
    };
    let tok_b_app_3 = mounted_b3
        .iter()
        .find(|w| w.mount_id == mount_b_app)
        .unwrap()
        .mcp_token
        .clone()
        .unwrap();
    let tok_b_beta_3 = mounted_b3
        .iter()
        .find(|w| w.mount_id == mount_b_beta)
        .unwrap()
        .mcp_token
        .clone()
        .unwrap();
    assert_ne!(tok_b_app_3, tok_b_app_1);
    assert_eq!(tok_b_beta_3, tok_b_beta_1);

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
        Some(&multi_access),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(oauth_on_expanded_app.status(), 403);

    let oauth_on_unchanged_beta = mcp_post(
        &client,
        &mcp_url(&public_base, &mount_b_beta),
        Some(&multi_access),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(oauth_on_unchanged_beta.status(), 200);

    // Unexchanged auth code for expanded mount_b_app was invalidated
    let stale_code_exchange = oauth_token_request(
        &client,
        &public_base,
        &[
            ("grant_type", "authorization_code"),
            ("code", &unexchanged_code),
            ("redirect_uri", redirect_uri),
            ("client_id", cid),
            ("code_verifier", verifier),
        ],
    )
    .await;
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
    let (mut ws_b4, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    ws_b4
        .send(Message::Text(
            serde_json::to_string(&AgentMessage::Hello {
                protocol_version: PROTOCOL_VERSION,
                agent_version: "0.2.0".into(),
                device_name: "dev-b".into(),
                pair_token: None,
                device_token: Some(dev_b_tok),
                workspaces: vec![root_changed_beta],
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let RelayMessage::Welcome {
        workspaces: mounted_b4,
        ..
    } = (match ws_b4.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("unexpected: {other:?}"),
    })
    else {
        panic!("expected Welcome");
    };
    assert_ne!(
        mounted_b4[0].mcp_token.as_deref(),
        Some(tok_b_beta_1.as_str())
    );

    let grant_empty_after_beta_swap = mcp_post(
        &client,
        &mcp_url(&public_base, &mount_b_beta),
        Some(&multi_access),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(grant_empty_after_beta_swap.status(), 401);

    let refresh_after_revoke = oauth_token_request(
        &client,
        &public_base,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &multi_refresh),
            ("client_id", cid),
        ],
    )
    .await;
    assert_eq!(refresh_after_revoke.status(), 400);
}

#[tokio::test]
async fn v2_protocol_mismatches_and_corrupt_frames_fail_fast() {
    use futures_util::{SinkExt, StreamExt};
    use mcptun_protocol::{
        AgentMessage, PROTOCOL_VERSION, ProbeResult, RelayMessage, ToolDefinition, ToolErrorCode,
        ToolOutcome, WorkspaceRegistration,
    };
    use tokio_tungstenite::tungstenite::Message;

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let (state, public_base, admin_base) = start_relay("err-admin", None).await;
    let pair = state.mint_pair_token().await;
    let ws_url = public_base.replacen("http://", "ws://", 1) + "/agent/ws";
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();

    ws.send(Message::Text(
        serde_json::to_string(&AgentMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
            agent_version: "0.2.0".into(),
            device_name: "bad-agent".into(),
            pair_token: Some(pair.pair_token),
            device_token: None,
            workspaces: vec![WorkspaceRegistration {
                agent_workspace_id: "ws".into(),
                name: "ws".into(),
                root_label: "/tmp/ws".into(),
                root_fingerprint: "fp".into(),
                capabilities: Capabilities::read_only(),
                tools: vec![ToolDefinition {
                    name: "ping_tool".into(),
                    description: "Ping".into(),
                    input_schema: json!({ "type": "object" }),
                    annotations: Value::Null,
                    extra: Default::default(),
                }],
            }],
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let RelayMessage::Welcome { workspaces, .. } = (match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("unexpected: {other:?}"),
    }) else {
        panic!("expected Welcome");
    };
    let tok = workspaces[0].mcp_token.clone().unwrap();

    let agent_task = tokio::spawn(async move {
        let mut step = 0usize;
        while let Some(Ok(Message::Text(t))) = ws.next().await {
            if let Ok(RelayMessage::InvokeTool {
                request_id,
                workspace_id,
                ..
            }) = serde_json::from_str(&t)
            {
                step += 1;
                match step {
                    // 1: Wrong response type (ProbeResult instead of ToolResult)
                    1 => {
                        let bad = AgentMessage::ProbeResult {
                            request_id,
                            workspace_id,
                            result: ProbeResult::Ok {
                                sandbox: "wrong-type".into(),
                            },
                        };
                        ws.send(Message::Text(serde_json::to_string(&bad).unwrap().into()))
                            .await
                            .unwrap();
                    }
                    // 2: Wrong workspace_id
                    2 => {
                        let bad = AgentMessage::ToolResult {
                            request_id,
                            workspace_id: "other-ws".into(),
                            outcome: ToolOutcome::Ok { text: "no".into() },
                        };
                        ws.send(Message::Text(serde_json::to_string(&bad).unwrap().into()))
                            .await
                            .unwrap();
                    }
                    // 3: Corrupt JSON with recoverable request_id -> fails single call, keeps WS alive
                    3 => {
                        let bad = format!(
                            r#"{{"type":"tool_result","request_id":"{request_id}","workspace_id":"ws","outcome":{{"kind":"bogus"}}}}"#
                        );
                        ws.send(Message::Text(bad.into())).await.unwrap();
                    }
                    // 4: OutputTooLarge ToolOutcome -> MCP isError: true, audit error, WS stays alive
                    4 => {
                        let too_big = AgentMessage::ToolResult {
                            request_id,
                            workspace_id,
                            outcome: ToolOutcome::Err {
                                status: ToolErrorCode::OutputTooLarge,
                                message: "tool output exceeded 1048576-byte frame limit".into(),
                            },
                        };
                        ws.send(Message::Text(
                            serde_json::to_string(&too_big).unwrap().into(),
                        ))
                        .await
                        .unwrap();
                    }
                    // 5: Healthy call succeeds on same connection
                    5 => {
                        let ok = AgentMessage::ToolResult {
                            request_id,
                            workspace_id,
                            outcome: ToolOutcome::Ok {
                                text: "still alive".into(),
                            },
                        };
                        ws.send(Message::Text(serde_json::to_string(&ok).unwrap().into()))
                            .await
                            .unwrap();
                    }
                    // 6: Unrecoverable corrupt JSON without request_id -> closes connection & drains waiter
                    _ => {
                        ws.send(Message::Text("{not-json".into())).await.unwrap();
                    }
                }
            }
        }
    });

    let client = local_client();
    for expected_fail_round in 1..=3 {
        let resp = tokio::time::timeout(
            Duration::from_secs(3),
            call_tool(&client, &public_base, "ws", &tok, "ping_tool", json!({})),
        )
        .await
        .expect("must fail fast without waiting for 75s timeout");
        assert_eq!(
            resp["error"]["code"], -32002,
            "round {expected_fail_round}: {resp}"
        );
    }

    let oversized_res = tokio::time::timeout(
        Duration::from_secs(3),
        call_tool(&client, &public_base, "ws", &tok, "ping_tool", json!({})),
    )
    .await
    .unwrap();
    assert_eq!(oversized_res["result"]["isError"], true);
    assert!(tool_text(&oversized_res).contains("frame limit"));
    let err_snap = admin_status(&client, &admin_base, "err-admin").await;
    assert!(
        err_snap
            .audit_log
            .iter()
            .any(|ev| ev.workspace_id == "ws" && ev.tool == "ping_tool" && ev.outcome == "error")
    );

    let ok_resp = tokio::time::timeout(
        Duration::from_secs(3),
        call_tool(&client, &public_base, "ws", &tok, "ping_tool", json!({})),
    )
    .await
    .unwrap();
    assert_tool_ok(&ok_resp);
    assert_eq!(tool_text(&ok_resp), "still alive");

    // Step 6 sends unparseable frame -> closes connection and fails the call immediately
    let fatal_resp = tokio::time::timeout(
        Duration::from_secs(3),
        call_tool(&client, &public_base, "ws", &tok, "ping_tool", json!({})),
    )
    .await
    .unwrap();
    assert_eq!(fatal_resp["error"]["code"], -32002);

    let snap = wait_status(&client, &admin_base, "err-admin", |s| s.online_devices == 0).await;
    assert_eq!(snap.online_devices, 0);
    assert_eq!(state.pending_call_count(), 0);
    agent_task.abort();
}

#[tokio::test]
async fn v2_degraded_exec_recovery_on_same_device_reconnect_triggers_reauth() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use futures_util::{SinkExt, StreamExt};
    use mcptun_protocol::{AgentMessage, PROTOCOL_VERSION, RelayMessage, WorkspaceRegistration};
    use sha2::{Digest, Sha256};
    use tokio_tungstenite::tungstenite::Message;

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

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
    fs::write(ws_deg.0.join("Makefile"), "test:\n\t@echo e2e-make-ok\n").unwrap();
    // Directory named `.env` fails sensitive-file masking/avoidance under both Bubblewrap and Landlock.
    fs::create_dir_all(ws_deg.0.join(".env")).unwrap();
    let degraded = WorkspaceEngine::open(&ws_deg.0, requested_exec).unwrap();
    assert_eq!(degraded.capabilities(), Capabilities::read_only());

    let (state, public_base, admin_base) = start_relay("deg-admin", None).await;
    let client = local_client();

    // Part 1: Real run_agent on degraded workspace disables exec, hides run_command/jobs,
    // and never auto-recovers when `.env` dir is deleted without re-registering.
    let pair1 = state.mint_pair_token().await;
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
    let deg_tok = snap1.workspaces[0].mcp_token.clone().unwrap();

    let deg_tools = list_tools(&client, &public_base, "degws", &deg_tok).await;
    assert!(!deg_tools.iter().any(|t| t == "run_command" || t == "jobs"));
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
    let disc1 = call_tool(
        &client,
        &public_base,
        "degws",
        &deg_tok,
        "checks",
        json!({ "action": "discover" }),
    )
    .await;
    assert_tool_ok(&disc1);
    let checks_run1 = call_tool(
        &client,
        &public_base,
        "degws",
        &deg_tok,
        "checks",
        json!({ "action": "run", "id": "make:test" }),
    )
    .await;
    assert_eq!(checks_run1["result"]["isError"], true);

    // Removing the blocker on disk must NOT auto-restore exec on the running agent instance.
    fs::remove_dir_all(ws_deg.0.join(".env")).unwrap();
    let checks_still_denied = call_tool(
        &client,
        &public_base,
        "degws",
        &deg_tok,
        "checks",
        json!({ "action": "run", "id": "make:test" }),
    )
    .await;
    assert_eq!(checks_still_denied["result"]["isError"], true);
    agent1.abort();

    // Part 2: Same device_token reconnect after exec capability recovery must invalidate
    // static token, OAuth Grant, unexchanged auth code, and stale consent page.
    let pair2 = state.mint_pair_token().await;
    let ws_url = public_base.replacen("http://", "ws://", 1) + "/agent/ws";
    let (mut ws_pair, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    ws_pair
        .send(Message::Text(
            serde_json::to_string(&AgentMessage::Hello {
                protocol_version: PROTOCOL_VERSION,
                agent_version: "0.2.0".into(),
                device_name: "rec-agent".into(),
                pair_token: Some(pair2.pair_token),
                device_token: None,
                workspaces: vec![WorkspaceRegistration {
                    agent_workspace_id: "recws".into(),
                    name: "recws".into(),
                    root_label: degraded.root_label().display().to_string(),
                    root_fingerprint: degraded.root_fingerprint().into(),
                    capabilities: degraded.capabilities(),
                    tools: degraded.tools(),
                }],
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let RelayMessage::Welcome {
        device_id: rec_dev_id,
        device_token: Some(device_token),
        workspaces: mounted_initial,
        ..
    } = (match ws_pair.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected Welcome, got {other:?}"),
    })
    else {
        panic!("expected Welcome with device_token");
    };
    let mount_id = mounted_initial[0].mount_id.clone();
    let mcp_tok_1 = mounted_initial[0].mcp_token.clone().unwrap();

    // Approve an OAuth Grant, mint an unexchanged auth code, and open a consent page before recovery.
    let redirect_uri = "https://gemini.google.com/oauth/callback";
    let dcr: Value = client
        .post(format!("{public_base}/oauth/register"))
        .json(&json!({
            "client_name": "Degraded Recovery Client",
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "none"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cid = dcr["client_id"].as_str().unwrap();
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-extra-entropy-98765";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    let c1 = oauth_consent_html(
        &client,
        &public_base,
        &[
            ("response_type", "code"),
            ("client_id", cid),
            ("redirect_uri", redirect_uri),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ],
    )
    .await;
    let csrf1 = extract_csrf_from_html(&c1);
    let a1 = oauth_approve(&client, &public_base, &csrf1, "deg-admin", &mount_id).await;
    let code1 = redirect_params(&a1)["code"].clone();
    let tok1: Value = oauth_token_request(
        &client,
        &public_base,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code1),
            ("redirect_uri", redirect_uri),
            ("client_id", cid),
            ("code_verifier", verifier),
        ],
    )
    .await
    .json()
    .await
    .unwrap();
    let oauth_access = tok1["access_token"].as_str().unwrap().to_string();
    let oauth_refresh = tok1["refresh_token"].as_str().unwrap().to_string();

    let c2 = oauth_consent_html(
        &client,
        &public_base,
        &[
            ("response_type", "code"),
            ("client_id", cid),
            ("redirect_uri", redirect_uri),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ],
    )
    .await;
    let csrf2 = extract_csrf_from_html(&c2);
    let a2 = oauth_approve(&client, &public_base, &csrf2, "deg-admin", &mount_id).await;
    let unexchanged_code = redirect_params(&a2)["code"].clone();

    let stale_consent = oauth_consent_html(
        &client,
        &public_base,
        &[
            ("response_type", "code"),
            ("client_id", cid),
            ("redirect_uri", redirect_uri),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ],
    )
    .await;
    let stale_csrf = extract_csrf_from_html(&stale_consent);

    drop(ws_pair);
    wait_status(&client, &admin_base, "deg-admin", |s| {
        s.devices
            .iter()
            .find(|d| d.id == rec_dev_id)
            .is_some_and(|d| !d.online)
    })
    .await;

    // Reconnect with the SAME device_token using real run_agent on the now-clean workspace.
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
        assert_eq!(rec_ws.mcp_token.as_deref(), Some(mcp_tok_1.as_str()));
        eprintln!("skipping recovered exec on unsupported host: {backend:?}");
        agent2.abort();
        return;
    }
    assert_eq!(rec_ws.capabilities, requested_exec);
    let mcp_tok_2 = rec_ws.mcp_token.clone().unwrap();
    assert_ne!(mcp_tok_2, mcp_tok_1);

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
        Some(&oauth_access),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(old_oauth_resp.status(), 401);

    let stale_code_resp = oauth_token_request(
        &client,
        &public_base,
        &[
            ("grant_type", "authorization_code"),
            ("code", &unexchanged_code),
            ("redirect_uri", redirect_uri),
            ("client_id", cid),
            ("code_verifier", verifier),
        ],
    )
    .await;
    assert_eq!(stale_code_resp.status(), 400);

    let refresh_resp = oauth_token_request(
        &client,
        &public_base,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &oauth_refresh),
            ("client_id", cid),
        ],
    )
    .await;
    assert_eq!(refresh_resp.status(), 400);

    let toctou_post =
        oauth_approve(&client, &public_base, &stale_csrf, "deg-admin", &mount_id).await;
    assert_eq!(toctou_post.status(), 409);

    // New static token exposes and executes run_command.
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
