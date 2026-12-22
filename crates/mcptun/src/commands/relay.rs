use std::net::SocketAddr;

use anyhow::{Context, bail};
use clap::Args;
use mcptun_relay::{RelayConfig, RelayState, random_hex_token, serve_relay};
use tokio::net::TcpListener;

use crate::commands::{state_admin_token_path, write_secret_file};

#[derive(Debug, Args)]
pub struct RelayArgs {
    /// Public HTTP listener for /agent/ws and /d/{workspace_id}/mcp
    #[arg(long, default_value = "127.0.0.1:8787")]
    pub listen: SocketAddr,
    /// Loopback-only listener for the Web Dashboard and /api/admin/*
    #[arg(long, default_value = "127.0.0.1:8788")]
    pub admin_listen: SocketAddr,
    /// External HTTP(S) base URL for pairing, MCP and OAuth behind a reverse proxy
    #[arg(long)]
    pub public_url: Option<String>,
    #[arg(long, env = "MCPTUN_ADMIN_TOKEN")]
    pub admin_token: Option<String>,
    #[arg(long)]
    pub no_bootstrap_pair: bool,
}

pub async fn run(args: RelayArgs) -> anyhow::Result<()> {
    let RelayArgs {
        listen,
        admin_listen,
        public_url,
        admin_token,
        no_bootstrap_pair,
    } = args;

    if !admin_listen.ip().is_loopback() {
        bail!("refusing to bind --admin-listen to non-loopback address {admin_listen}");
    }
    if listen == admin_listen {
        bail!("--listen and --admin-listen must use distinct addresses");
    }

    let token = match admin_token {
        Some(t) if t.trim().is_empty() => bail!("admin token must not be empty"),
        Some(t) => t.trim().to_string(),
        None => format!("adm_{}", random_hex_token(16)),
    };

    let public_listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("failed to bind public listener {listen}"))?;
    let admin_listener = TcpListener::bind(admin_listen)
        .await
        .with_context(|| format!("failed to bind admin listener {admin_listen}"))?;
    let listen = public_listener.local_addr()?;
    let admin_listen = admin_listener.local_addr()?;

    let cfg = RelayConfig {
        listen,
        admin_listen,
        public_url,
        admin_token: token.clone(),
    };

    let db_path = mcptun_agent::state_home()?.join("relay.sqlite3");
    let state = RelayState::open(cfg, &db_path)
        .with_context(|| format!("cannot open Relay state at {}", db_path.display()))?;

    let base = state.config.base_url();
    let admin_base = format!("http://{admin_listen}");
    println!("\x1b[1;36mmcptun relay\x1b[0m");
    println!("  Public URL  : \x1b[1m{base}\x1b[0m (bound to {listen})");
    println!("  Agent WSS   : {base}/agent/ws");
    println!("  Dashboard   : \x1b[1m{admin_base}/\x1b[0m");
    println!("  State       : {}", db_path.display());
    if let Some(p) = state_admin_token_path() {
        write_secret_file(&p, &token)
            .with_context(|| format!("cannot save admin token to {}", p.display()))?;
        println!("  Admin tok   : saved to {} (0600)", p.display());
    } else {
        println!("  Admin tok   : {token}");
    }
    if !no_bootstrap_pair {
        let pair = state.mint_pair_token().await?;
        println!("\x1b[1;32mReady-to-run Agent pair command (10m TTL):\x1b[0m");
        println!("  {}\n", pair.join_command);
    }
    serve_relay(public_listener, admin_listener, state).await
}
