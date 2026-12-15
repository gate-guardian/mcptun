use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use futures_util::{SinkExt, StreamExt};
use mcptun_protocol::{
    AgentMessage, Capabilities, MAX_FRAME_BYTES, PROTOCOL_VERSION, RelayMessage, ToolStatus,
    WorkspaceRegistration,
};
use mcptun_tools::WorkspaceEngine;
use rand::Rng;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tracing::{error, info, warn};
use url::Url;

const MAX_CONCURRENT_TOOLS: usize = 16;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub struct LocalWorkspaceSpec {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    pub capabilities: Capabilities,
}

#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub relay_url: String,
    pub pair_token: Option<String>,
    pub device_token: Option<String>,
    pub device_name: String,
    pub workspaces: Vec<LocalWorkspaceSpec>,
}

#[derive(Debug)]
pub enum AgentExit {
    Rejected(String),
    Revoked(String),
}

pub async fn run_agent(config: AgentConfig) -> anyhow::Result<AgentExit> {
    if config.workspaces.is_empty() {
        bail!("at least one workspace must be configured");
    }

    let mut engines: HashMap<String, Arc<WorkspaceEngine>> = HashMap::new();
    let mut registrations = Vec::with_capacity(config.workspaces.len());

    for spec in &config.workspaces {
        let engine = WorkspaceEngine::open(&spec.path, spec.capabilities)
            .with_context(|| format!("failed to open workspace '{}'", spec.path.display()))?;
        let root_label = engine.root_label().display().to_string();
        engines.insert(spec.id.clone(), Arc::new(engine));
        registrations.push(WorkspaceRegistration {
            id: spec.id.clone(),
            name: spec.name.clone(),
            root_label,
            capabilities: spec.capabilities,
        });
    }

    let engines = Arc::new(engines);
    let mut cached_device_token = config.device_token.clone();
    let mut pair_token = config.pair_token.clone();
    let mut backoff_secs = 1u64;

    loop {
        let outcome = connect_once(
            &config.relay_url,
            &config.device_name,
            pair_token.clone(),
            cached_device_token.clone(),
            registrations.clone(),
            Arc::clone(&engines),
        )
        .await;

        match outcome {
            Ok(SessionOutcome::Rejected(reason)) => {
                return Ok(AgentExit::Rejected(reason));
            }
            Ok(SessionOutcome::Revoked(reason)) => {
                return Ok(AgentExit::Revoked(reason));
            }
            Ok(SessionOutcome::Disconnected { new_device_token }) => {
                if let Some(tok) = new_device_token {
                    cached_device_token = Some(tok);
                    pair_token = None;
                    backoff_secs = 1;
                }
                warn!(backoff_secs, "relay connection closed; reconnecting");
            }
            Err(err) => {
                warn!(%err, backoff_secs, "relay connection failed; retrying");
            }
        }

        let jitter_ms: u64 = rand::rng().random_range(0..500);
        tokio::time::sleep(Duration::from_secs(backoff_secs) + Duration::from_millis(jitter_ms))
            .await;
        backoff_secs = (backoff_secs * 2).min(30);
    }
}

enum SessionOutcome {
    Rejected(String),
    Revoked(String),
    Disconnected { new_device_token: Option<String> },
}

async fn connect_once(
    relay_url: &str,
    device_name: &str,
    pair_token: Option<String>,
    device_token: Option<String>,
    registrations: Vec<WorkspaceRegistration>,
    engines: Arc<HashMap<String, Arc<WorkspaceEngine>>>,
) -> anyhow::Result<SessionOutcome> {
    let ws_url = build_ws_url(relay_url)?;
    let scheme = ws_url.scheme();
    let host = ws_url
        .host_str()
        .context("relay URL missing host")?
        .to_string();
    let port = ws_url
        .port_or_known_default()
        .context("relay URL missing port")?;

    let tcp = connect_tcp_or_proxy(scheme, &host, port).await?;

    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_frame_size = Some(MAX_FRAME_BYTES);
    ws_cfg.max_message_size = Some(MAX_FRAME_BYTES);

    if scheme == "wss" {
        let root_store = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("invalid TLS protocol versions")?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_config));
        let clean_host = host.trim_matches(['[', ']']).to_string();
        let server_name = ServerName::try_from(clean_host)
            .with_context(|| format!("invalid TLS server name '{host}'"))?;
        let tls_stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .context("TLS handshake timed out")??;
        let (ws, _) = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            tokio_tungstenite::client_async_with_config(ws_url.as_str(), tls_stream, Some(ws_cfg)),
        )
        .await
        .context("WebSocket upgrade timed out")??;
        run_ws_session(
            ws,
            relay_url,
            device_name,
            pair_token,
            device_token,
            registrations,
            engines,
        )
        .await
    } else {
        let (ws, _) = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            tokio_tungstenite::client_async_with_config(ws_url.as_str(), tcp, Some(ws_cfg)),
        )
        .await
        .context("WebSocket upgrade timed out")??;
        run_ws_session(
            ws,
            relay_url,
            device_name,
            pair_token,
            device_token,
            registrations,
            engines,
        )
        .await
    }
}

async fn run_ws_session<S>(
    ws: WebSocketStream<S>,
    relay_url: &str,
    device_name: &str,
    pair_token: Option<String>,
    device_token: Option<String>,
    registrations: Vec<WorkspaceRegistration>,
    engines: Arc<HashMap<String, Arc<WorkspaceEngine>>>,
) -> anyhow::Result<SessionOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut ws_tx, mut ws_rx) = ws.split();

    let hello = AgentMessage::Hello {
        protocol_version: PROTOCOL_VERSION,
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        device_name: device_name.to_string(),
        pair_token,
        device_token,
        workspaces: registrations,
    };
    let hello_text = serde_json::to_string(&hello)?;
    ws_tx.send(Message::Text(hello_text.into())).await?;

    let first = tokio::time::timeout(Duration::from_secs(10), ws_rx.next())
        .await
        .context("timed out waiting for Relay Welcome")?;

    let welcome_msg = match first {
        Some(Ok(Message::Text(text))) => serde_json::from_str::<RelayMessage>(&text)?,
        Some(Ok(Message::Close(_))) | None => {
            return Ok(SessionOutcome::Disconnected {
                new_device_token: None,
            });
        }
        Some(Err(err)) => return Err(err.into()),
        Some(Ok(_)) => bail!("unexpected non-text frame during handshake"),
    };

    let issued_token = match welcome_msg {
        RelayMessage::Welcome {
            device_id,
            device_token,
            workspaces,
            ..
        } => {
            let http_base = relay_url
                .trim_end_matches('/')
                .replacen("wss://", "https://", 1)
                .replacen("ws://", "http://", 1);
            info!(%device_id, mounted = workspaces.len(), "connected to relay");
            for ws_info in &workspaces {
                let mode = ws_info.capabilities.mode_label();
                println!(
                    "  workspace '{}' [{}] -> {}{}",
                    ws_info.name, mode, http_base, ws_info.mcp_path
                );
                if let Some(tok) = &ws_info.mcp_token {
                    println!("    MCP Bearer token: {tok}");
                }
            }
            device_token
        }
        RelayMessage::Rejected { reason } => {
            error!(%reason, "relay rejected agent handshake");
            return Ok(SessionOutcome::Rejected(reason));
        }
        RelayMessage::Revoked { reason } => {
            return Ok(SessionOutcome::Revoked(reason));
        }
        _ => bail!("expected Welcome from relay"),
    };

    let (out_tx, mut out_rx) = mpsc::channel::<AgentMessage>(64);
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_TOOLS));

    let write_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            let Ok(txt) = serde_json::to_string(&msg) else {
                continue;
            };
            if ws_tx.send(Message::Text(txt.into())).await.is_err() {
                break;
            }
        }
        let _ = ws_tx.close().await;
    });

    let mut revoked_reason = None;
    while let Some(frame_res) = ws_rx.next().await {
        match frame_res {
            Ok(Message::Text(text)) => match serde_json::from_str::<RelayMessage>(&text) {
                Ok(RelayMessage::Ping { ts_ms }) => {
                    let _ = out_tx.send(AgentMessage::Pong { ts_ms }).await;
                }
                Ok(RelayMessage::InvokeTool {
                    request_id,
                    workspace_id,
                    tool,
                    arguments,
                }) => {
                    let engines = Arc::clone(&engines);
                    let out_tx = out_tx.clone();
                    let sem = Arc::clone(&semaphore);
                    tokio::spawn(async move {
                        let Ok(_permit) = sem.acquire_owned().await else {
                            return;
                        };
                        let result_msg = if let Some(engine) = engines.get(&workspace_id).cloned()
                        {
                            let outcome = engine.invoke_async(&tool, arguments).await;
                            AgentMessage::ToolResult {
                                request_id,
                                workspace_id,
                                status: outcome.status,
                                result: outcome.result,
                                error: outcome.error,
                            }
                        } else {
                            AgentMessage::ToolResult {
                                request_id,
                                workspace_id: workspace_id.clone(),
                                status: ToolStatus::InvalidInput,
                                result: None,
                                error: Some(format!("unknown workspace '{workspace_id}' on agent")),
                            }
                        };
                        let _ = out_tx.send(result_msg).await;
                    });
                }
                Ok(RelayMessage::Revoked { reason }) => {
                    warn!(%reason, "device revoked by relay; shutting down");
                    revoked_reason = Some(reason);
                    break;
                }
                Ok(RelayMessage::Rejected { reason }) => {
                    revoked_reason = Some(reason);
                    break;
                }
                Ok(RelayMessage::Welcome { .. }) => {}
                Err(err) => {
                    warn!(%err, "failed to parse relay frame");
                }
            },
            Ok(Message::Close(_)) => break,
            Ok(_) => {}
            Err(err) => {
                warn!(%err, "websocket read error");
                break;
            }
        }
    }

    drop(out_tx);
    let _ = write_task.await;

    if let Some(reason) = revoked_reason {
        Ok(SessionOutcome::Revoked(reason))
    } else {
        Ok(SessionOutcome::Disconnected {
            new_device_token: issued_token,
        })
    }
}

pub fn build_ws_url(relay_url: &str) -> anyhow::Result<Url> {
    let trimmed = relay_url.trim().trim_end_matches('/');
    let mut url = Url::parse(trimmed).with_context(|| format!("invalid relay URL '{relay_url}'"))?;
    match url.scheme() {
        "http" => {
            url.set_scheme("ws")
                .map_err(|()| anyhow::anyhow!("failed to switch scheme to ws"))?;
        }
        "https" => {
            url.set_scheme("wss")
                .map_err(|()| anyhow::anyhow!("failed to switch scheme to wss"))?;
        }
        "ws" | "wss" => {}
        other => bail!("unsupported relay URL scheme '{other}'"),
    }
    url.set_path("/agent/ws");
    Ok(url)
}

async fn connect_tcp_or_proxy(
    scheme: &str,
    target_host: &str,
    target_port: u16,
) -> anyhow::Result<TcpStream> {
    if let Some(proxy_url) = resolve_proxy_for(scheme, target_host) {
        let proxy_host = proxy_url
            .host_str()
            .context("proxy URL missing host")?
            .to_string();
        let proxy_port = proxy_url
            .port_or_known_default()
            .context("proxy URL missing port")?;
        let proxy_addr = format!("{proxy_host}:{proxy_port}");
        info!(proxy = %proxy_addr, target = %format!("{target_host}:{target_port}"), "connecting via HTTP CONNECT proxy");

        let mut stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(&proxy_addr))
            .await
            .with_context(|| format!("timed out connecting to proxy {proxy_addr}"))?
            .with_context(|| format!("failed to connect to proxy {proxy_addr}"))?;
        let _ = stream.set_nodelay(true);

        let authority = format!("{target_host}:{target_port}");
        let req = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
        );
        tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.write_all(req.as_bytes()))
            .await
            .context("timed out writing HTTP CONNECT to proxy")??;

        let mut buf = Vec::with_capacity(512);
        let mut byte = [0u8; 1];
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            loop {
                let n = stream.read(&mut byte).await?;
                if n == 0 {
                    bail!("proxy closed connection during CONNECT handshake");
                }
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    break;
                }
                if buf.len() > 8192 {
                    bail!("proxy CONNECT response headers exceeded 8 KiB");
                }
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .context("timed out waiting for proxy CONNECT response")??;

        validate_connect_response(&buf)?;
        Ok(stream)
    } else {
        let addr = format!("{target_host}:{target_port}");
        let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(&addr))
            .await
            .with_context(|| format!("timed out connecting TCP to {addr}"))?
            .with_context(|| format!("failed to connect TCP to {addr}"))?;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }
}

fn validate_connect_response(raw: &[u8]) -> anyhow::Result<()> {
    let header_str = std::str::from_utf8(raw).context("non-UTF-8 proxy CONNECT response")?;
    let status_line = header_str
        .lines()
        .next()
        .context("empty proxy CONNECT response")?;
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .with_context(|| format!("malformed proxy status line: '{status_line}'"))?;
    if code != 200 {
        bail!("proxy CONNECT failed: '{status_line}'");
    }
    Ok(())
}

fn resolve_proxy_for(scheme: &str, host: &str) -> Option<Url> {
    let no_proxy = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .unwrap_or_default();
    if should_bypass_proxy(host, &no_proxy) {
        return None;
    }

    let candidates: &[&str] = if scheme == "wss" {
        &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
    } else {
        &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
    };

    for var in candidates {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = if trimmed.contains("://") {
                trimmed.to_string()
            } else {
                format!("http://{trimmed}")
            };
            if let Ok(parsed) = Url::parse(&normalized) {
                if parsed.scheme() == "http" {
                    return Some(parsed);
                }
                warn!(env_var = %var, scheme = %parsed.scheme(), "ignoring unsupported proxy scheme; only http:// CONNECT proxies are supported");
            }
        }
    }
    None
}

#[must_use]
pub fn should_bypass_proxy(host: &str, no_proxy: &str) -> bool {
    let clean_host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if clean_host == "localhost" || clean_host == "127.0.0.1" || clean_host == "::1" {
        return true;
    }
    for raw_rule in no_proxy.split(',') {
        let rule = raw_rule.trim().to_ascii_lowercase();
        if rule.is_empty() {
            continue;
        }
        if rule == "*" {
            return true;
        }
        if let Some(prefix) = rule.strip_suffix(".*") {
            if clean_host.starts_with(prefix)
                && clean_host
                    .as_bytes()
                    .get(prefix.len())
                    .is_some_and(|b| *b == b'.')
            {
                return true;
            }
            continue;
        }
        if let Some(prefix) = rule.strip_suffix('*') {
            if clean_host.starts_with(prefix) {
                return true;
            }
            continue;
        }
        if let Some(suffix) = rule.strip_prefix("*.") {
            if clean_host == suffix || clean_host.ends_with(&format!(".{suffix}")) {
                return true;
            }
            continue;
        }
        if let Some(suffix) = rule.strip_prefix('.') {
            if clean_host == suffix || clean_host.ends_with(&format!(".{suffix}")) {
                return true;
            }
            continue;
        }
        if clean_host == rule || clean_host.ends_with(&format!(".{rule}")) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{should_bypass_proxy, validate_connect_response};

    #[test]
    fn no_proxy_matching_handles_loopback_wildcards_and_public_hosts() {
        let no_proxy = "*.local,172.16.*,192.168.*,127.*,localhost,<local>";
        assert!(should_bypass_proxy("localhost", no_proxy));
        assert!(should_bypass_proxy("127.0.0.1", no_proxy));
        assert!(should_bypass_proxy("192.168.1.5", no_proxy));
        assert!(should_bypass_proxy("printer.local", no_proxy));
        assert!(!should_bypass_proxy("mcp.example.com", no_proxy));
    }

    #[test]
    fn connect_response_validation() {
        assert!(validate_connect_response(b"HTTP/1.1 200 Connection established\r\n\r\n").is_ok());
        assert!(validate_connect_response(b"HTTP/1.1 403 Forbidden\r\n\r\n").is_err());
    }
}
