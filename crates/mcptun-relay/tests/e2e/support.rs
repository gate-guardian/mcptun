pub(super) mod agent;
pub(super) mod oauth;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use mcptun_agent::{AgentConfig, AgentExit, LocalWorkspaceSpec, run_agent};
use mcptun_protocol::Capabilities;
use mcptun_relay::{RelayConfig, RelayState, StatusSnapshot, serve_relay};
use serde_json::{Value, json};
use tokio::net::TcpListener;
pub(super) struct TempDir(pub(super) PathBuf);

impl TempDir {
    pub(super) fn new(prefix: &str) -> Self {
        Self(
            tempfile::Builder::new()
                .prefix(prefix)
                .tempdir()
                .unwrap()
                .keep(),
        )
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn local_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

pub(super) fn ws_spec(id: &str, path: PathBuf, capabilities: Capabilities) -> LocalWorkspaceSpec {
    LocalWorkspaceSpec::new(id.into(), id.into(), path, capabilities)
}

/// Binds public + admin listeners, spawns the relay, returns (state, public_base, admin_base).
pub(super) async fn start_relay(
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

pub(super) fn mcp_url(base: &str, ws: &str) -> String {
    format!("{base}/d/{ws}/mcp")
}

pub(super) async fn rotate_token(state: &RelayState, mount: &str) -> String {
    state
        .rotate_workspace_mcp_token(mount)
        .await
        .unwrap()
        .unwrap()
}

pub(super) fn mcp_post<'a>(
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

pub(super) async fn mcp_json(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    body: Value,
) -> Value {
    mcp_post(client, url, Some(token), body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

pub(super) async fn list_tools(
    client: &reqwest::Client,
    base: &str,
    ws: &str,
    token: &str,
) -> Vec<String> {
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

pub(super) async fn call_tool(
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

pub(super) fn tool_text(resp: &Value) -> &str {
    resp["result"]["content"][0]["text"].as_str().unwrap()
}

pub(super) fn assert_tool_ok(resp: &Value) {
    assert_eq!(resp["result"]["isError"], false, "{}", resp);
}

pub(super) async fn admin_status(
    client: &reqwest::Client,
    admin_base: &str,
    token: &str,
) -> StatusSnapshot {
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
pub(super) async fn wait_status(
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

pub(super) fn extract_version_from_text(text: &str) -> String {
    let needle = "version: ";
    let start = text.find(needle).expect("version missing in compact text") + needle.len();
    text[start..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect()
}

pub(super) struct MountedRelay {
    pub(super) state: Arc<RelayState>,
    pub(super) public_base: String,
    pub(super) admin_base: String,
    pub(super) client: reqwest::Client,
    pub(super) ro_dir: TempDir,
    pub(super) rw_dir: TempDir,
    pub(super) device_id: String,
    pub(super) ro_token: String,
    pub(super) rw_token: String,
    pub(super) pair_token: String,
    pub(super) agent_handle: tokio::task::JoinHandle<anyhow::Result<AgentExit>>,
}

impl Drop for MountedRelay {
    fn drop(&mut self) {
        self.agent_handle.abort();
    }
}

pub(super) async fn mounted_relay() -> MountedRelay {
    mounted_relay_at(Some("https://mcp.example.com")).await
}
pub(super) async fn mounted_relay_at(external: Option<&str>) -> MountedRelay {
    let ro_dir = TempDir::new("ro");
    let rw_dir = TempDir::new("rw");
    fs::write(ro_dir.0.join("readme.md"), "# ReadOnly Repo\nhello world\n").unwrap();
    fs::write(rw_dir.0.join("app.rs"), "fn port() -> u16 { 3000 }\n").unwrap();

    let (state, public_base, admin_base) =
        start_relay("test-admin-secret", external.map(str::to_owned)).await;

    let pair = state.mint_pair_token().await.unwrap();
    let advertised = external.unwrap_or(&public_base);
    assert!(pair.join_command.contains(advertised));

    let client = local_client();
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

    // Only issuance and rotation disclose a token. Status never returns it.
    let snap = wait_status(&client, &admin_base, "test-admin-secret", |s| {
        s.online_devices == 1 && s.total_workspaces == 2
    })
    .await;
    let device_id = snap.devices[0].id.clone();
    let ro_token = rotate_token(&state, "ro").await;
    let rw_token = rotate_token(&state, "rw").await;
    for ws in &snap.workspaces {
        assert!(ws.mcp_url.starts_with(&format!("{advertised}/d/")));
    }
    assert!(!ro_token.is_empty() && !rw_token.is_empty());

    MountedRelay {
        state,
        public_base,
        admin_base,
        client,
        ro_dir,
        rw_dir,
        device_id,
        ro_token,
        rw_token,
        pair_token: pair.pair_token,
        agent_handle,
    }
}
