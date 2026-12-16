use std::net::SocketAddr;

use anyhow::{Context, bail};
use clap::Args;
use mcptun_relay::{RelayConfig, RelayState, random_hex_token, serve_relay};
use tokio::net::TcpListener;

use crate::cf_tunnel;
use crate::commands::{state_admin_token_path, write_secret_file};

#[derive(Debug, Args)]
pub struct RelayArgs {
    /// Public/tunnel listener for /agent/ws and /d/{workspace_id}/mcp
    #[arg(long, default_value = "127.0.0.1:8787")]
    pub listen: SocketAddr,
    /// Loopback-only listener for the Web Dashboard and /api/admin/*
    #[arg(long, default_value = "127.0.0.1:8788")]
    pub admin_listen: SocketAddr,
    /// Allow binding --admin-listen to a non-loopback address (not recommended)
    #[arg(long)]
    pub allow_remote_admin: bool,
    #[arg(long)]
    pub public_url: Option<String>,
    /// Launch a managed Cloudflare Quick Tunnel pointing at --listen
    #[arg(long)]
    pub cf_tunnel: bool,
    /// Launch a managed Cloudflare Named Tunnel using TUNNEL_TOKEN
    #[arg(long, env = "CLOUDFLARED_TOKEN")]
    pub cf_tunnel_token: Option<String>,
    #[arg(long, env = "MCPTUN_ADMIN_TOKEN")]
    pub admin_token: Option<String>,
    #[arg(long)]
    pub require_mcp_auth: bool,
    /// Disable automatic Bearer auth when exposing via --public-url or Cloudflare Tunnel
    #[arg(long)]
    pub no_mcp_auth: bool,
    #[arg(long)]
    pub no_bootstrap_pair: bool,
}

pub async fn run(args: RelayArgs) -> anyhow::Result<()> {
    let RelayArgs {
        listen,
        admin_listen,
        allow_remote_admin,
        public_url,
        cf_tunnel: cf_tunnel_flag,
        cf_tunnel_token,
        admin_token,
        require_mcp_auth,
        no_mcp_auth,
        no_bootstrap_pair,
    } = args;

    if !admin_listen.ip().is_loopback() && !allow_remote_admin {
        bail!(
            "refusing to bind --admin-listen to non-loopback address {admin_listen} without --allow-remote-admin"
        );
    }
    if listen == admin_listen {
        bail!("--listen and --admin-listen must use distinct addresses");
    }
    if cf_tunnel_flag && cf_tunnel_token.is_some() {
        bail!(
            "use either --cf-tunnel (Quick Tunnel) or --cf-tunnel-token (Named Tunnel), not both"
        );
    }

    let is_public_exposure = public_url.is_some() || cf_tunnel_flag || cf_tunnel_token.is_some();
    let effective_mcp_auth = if no_mcp_auth {
        false
    } else {
        require_mcp_auth || is_public_exposure
    };

    let token = admin_token.unwrap_or_else(|| format!("adm_{}", random_hex_token(16)));
    if admin_listen.ip().is_loopback()
        && let Some(path) = state_admin_token_path()
    {
        let _ = write_secret_file(&path, &token);
    }

    let cfg = RelayConfig {
        listen,
        admin_listen,
        public_url,
        admin_token: token.clone(),
        require_mcp_auth: effective_mcp_auth,
        bootstrap_pair: !no_bootstrap_pair,
    };

    let public_listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("failed to bind public listener {listen}"))?;
    let admin_listener = TcpListener::bind(admin_listen)
        .await
        .with_context(|| format!("failed to bind admin listener {admin_listen}"))?;
    let state = RelayState::new(cfg);

    let mut _tunnel_guard: Option<cf_tunnel::CfTunnelChild> = None;
    let tunnel_status = if cf_tunnel_flag {
        let local_target = format!("http://{listen}");
        println!("\x1b[1;33mStarting Cloudflare Quick Tunnel\x1b[0m -> {local_target} ...");
        let child = cf_tunnel::start_quick_tunnel(&local_target).await?;
        if let Some(url) = child.public_url.clone() {
            state.set_public_url(url.clone()).await;
            _tunnel_guard = Some(child);
            format!("Quick Tunnel ({url})")
        } else {
            _tunnel_guard = Some(child);
            "Quick Tunnel (active)".to_string()
        }
    } else if let Some(ref tun_tok) = cf_tunnel_token {
        let child = cf_tunnel::start_named_tunnel(tun_tok)?;
        _tunnel_guard = Some(child);
        "Named Tunnel (cloudflared run)".to_string()
    } else {
        "off".to_string()
    };

    let base = state.public_base_url().await;
    let admin_base = format!("http://{admin_listen}");
    println!("\x1b[1;36mmcptun relay\x1b[0m");
    println!("  Public URL  : \x1b[1m{base}\x1b[0m (bound to {listen})");
    println!("  Agent WSS   : {base}/agent/ws");
    println!("  CF Tunnel   : {tunnel_status}");
    println!("  Dashboard   : \x1b[1m{admin_base}/\x1b[0m (local-only admin plane)");
    println!(
        "  MCP Auth    : {}",
        if effective_mcp_auth {
            "\x1b[32mBearer token required\x1b[0m (printed on agent join & in Dashboard)"
        } else {
            "\x1b[33moff (unauthenticated MCP endpoints)\x1b[0m"
        }
    );
    if is_public_exposure && !effective_mcp_auth {
        println!(
            "\x1b[1;31mWARNING:\x1b[0m MCP endpoints are publicly reachable WITHOUT Bearer authentication (--no-mcp-auth)!"
        );
    }
    if admin_listen.ip().is_loopback()
        && let Some(p) = state_admin_token_path()
    {
        println!("  Admin tok   : saved to {} (0600)", p.display());
    } else {
        println!("  Admin tok   : {token}");
    }
    if !no_bootstrap_pair {
        let pair = state.mint_pair_token().await;
        println!("\x1b[1;32mReady-to-run Agent pair command (10m TTL):\x1b[0m");
        println!("  {}\n", pair.join_command);
    }
    serve_relay(public_listener, admin_listener, state).await
}
