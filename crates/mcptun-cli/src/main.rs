mod cf_tunnel;

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use mcptun_agent::{AgentConfig, AgentExit, LocalWorkspaceSpec, run_agent};
use mcptun_protocol::Capabilities;
use mcptun_relay::{
    MintedPairToken, RelayConfig, RelayState, StatusSnapshot, random_hex_token, serve_local_up,
    serve_relay,
};
use mcptun_tools::{SandboxBackend, WorkspaceEngine, run_doctor};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "mcptun",
    version,
    about = "Self-hosted remote MCP development gateway"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the Relay server, local-only admin dashboard, and Streamable HTTP MCP endpoints
    Relay {
        /// Public/tunnel listener for /agent/ws and /d/{workspace_id}/mcp
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: SocketAddr,
        /// Loopback-only listener for the Web Dashboard and /api/admin/*
        #[arg(long, default_value = "127.0.0.1:8788")]
        admin_listen: SocketAddr,
        /// Allow binding --admin-listen to a non-loopback address (not recommended)
        #[arg(long)]
        allow_remote_admin: bool,
        #[arg(long)]
        public_url: Option<String>,
        /// Launch a managed Cloudflare Quick Tunnel pointing at --listen
        #[arg(long)]
        cf_tunnel: bool,
        /// Launch a managed Cloudflare Named Tunnel using TUNNEL_TOKEN
        #[arg(long, env = "CLOUDFLARED_TOKEN")]
        cf_tunnel_token: Option<String>,
        #[arg(long, env = "MCPTUN_ADMIN_TOKEN")]
        admin_token: Option<String>,
        #[arg(long)]
        require_mcp_auth: bool,
        /// Disable automatic Bearer auth when exposing via --public-url or Cloudflare Tunnel
        #[arg(long)]
        no_mcp_auth: bool,
        #[arg(long)]
        no_bootstrap_pair: bool,
    },
    /// Connect an outbound-only Agent to a Relay and mount one or more workspaces
    Join {
        relay_url: String,
        #[arg(default_value = ".")]
        dir: PathBuf,
        #[arg(long)]
        name: Option<String>,
        /// Mount extra workspaces as NAME=PATH (can be repeated)
        #[arg(long = "workspace", value_name = "NAME=PATH")]
        workspaces: Vec<String>,
        #[arg(long)]
        allow_edit: bool,
        #[arg(long)]
        allow_delete: bool,
        #[arg(long)]
        allow_exec: bool,
        #[arg(long)]
        allow_net: bool,
        #[arg(long, env = "MCPTUN_PAIR_TOKEN")]
        pair_token: Option<String>,
        #[arg(long)]
        device_name: Option<String>,
    },
    /// Start a standalone local Streamable HTTP MCP server on loopback
    Up {
        #[arg(default_value = ".")]
        dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8789")]
        listen: SocketAddr,
        #[arg(long)]
        allow_edit: bool,
        #[arg(long)]
        allow_delete: bool,
        #[arg(long)]
        allow_exec: bool,
        #[arg(long)]
        allow_net: bool,
    },
    /// Mint a single-use pairing token from a running Relay
    Pair {
        #[arg(long, default_value = "http://127.0.0.1:8788")]
        relay: String,
        #[arg(long, env = "MCPTUN_ADMIN_TOKEN")]
        admin_token: Option<String>,
    },
    /// Show connected devices, mounted workspaces, and recent audit events
    Status {
        #[arg(long, default_value = "http://127.0.0.1:8788")]
        relay: String,
        #[arg(long, env = "MCPTUN_ADMIN_TOKEN")]
        admin_token: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Immediately revoke an Agent device on the Relay
    Revoke {
        device_id: String,
        #[arg(long, default_value = "http://127.0.0.1:8788")]
        relay: String,
        #[arg(long, env = "MCPTUN_ADMIN_TOKEN")]
        admin_token: Option<String>,
    },
    /// Inspect Linux kernel, Landlock ABI, userns, and workspace readiness
    Doctor {
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Relay {
            listen,
            admin_listen,
            allow_remote_admin,
            public_url,
            cf_tunnel,
            cf_tunnel_token,
            admin_token,
            require_mcp_auth,
            no_mcp_auth,
            no_bootstrap_pair,
        } => {
            if !admin_listen.ip().is_loopback() && !allow_remote_admin {
                bail!(
                    "refusing to bind --admin-listen to non-loopback address {admin_listen} without --allow-remote-admin"
                );
            }
            if listen == admin_listen {
                bail!("--listen and --admin-listen must use distinct addresses");
            }
            if cf_tunnel && cf_tunnel_token.is_some() {
                bail!("use either --cf-tunnel (Quick Tunnel) or --cf-tunnel-token (Named Tunnel), not both");
            }

            let is_public_exposure =
                public_url.is_some() || cf_tunnel || cf_tunnel_token.is_some();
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
            let tunnel_status = if cf_tunnel {
                let local_target = format!("http://{listen}");
                println!(
                    "\x1b[1;33mStarting Cloudflare Quick Tunnel\x1b[0m -> {local_target} ..."
                );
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
                println!("\n\x1b[1;32mReady-to-run Agent pair command (10m TTL):\x1b[0m");
                println!("  {}\n", pair.join_command);
            }
            serve_relay(public_listener, admin_listener, state).await?;
        }
        Commands::Join {
            relay_url,
            dir,
            name,
            workspaces,
            allow_edit,
            allow_delete,
            allow_exec,
            allow_net,
            pair_token,
            device_name,
        } => {
            let pair_tok = match pair_token {
                Some(t) if !t.trim().is_empty() => t,
                _ => prompt_pair_token()?,
            };
            if allow_net && !allow_exec {
                eprintln!("\x1b[1;33mwarning:\x1b[0m --allow-net has no effect without --allow-exec; ignoring");
            }
            let caps = Capabilities {
                read: true,
                edit: allow_edit,
                delete: allow_delete,
                exec: allow_exec,
                net: allow_exec && allow_net,
            };
            if allow_exec {
                println!(
                    "  Sandbox     : {}",
                    SandboxBackend::detect().summary()
                );
            }
            let specs = build_workspace_specs(&dir, name.as_deref(), &workspaces, caps)?;
            let dev_name = device_name.unwrap_or_else(default_device_name);

            println!(
                "\x1b[1;36mmcptun agent\x1b[0m '{}' connecting outbound to {}",
                dev_name, relay_url
            );
            let exit = run_agent(AgentConfig {
                relay_url,
                pair_token: Some(pair_tok),
                device_token: None,
                device_name: dev_name,
                workspaces: specs,
            })
            .await?;

            match exit {
                AgentExit::Rejected(reason) => bail!("relay rejected handshake: {reason}"),
                AgentExit::Revoked(reason) => {
                    println!("\x1b[1;31mAgent stopped:\x1b[0m {reason}");
                }
            }
        }
        Commands::Up {
            dir,
            listen,
            allow_edit,
            allow_delete,
            allow_exec,
            allow_net,
        } => {
            if !listen.ip().is_loopback() {
                bail!("`mcptun up` only binds loopback addresses; use `mcptun relay` for remote access");
            }
            if allow_net && !allow_exec {
                eprintln!("\x1b[1;33mwarning:\x1b[0m --allow-net has no effect without --allow-exec; ignoring");
            }
            let caps = Capabilities {
                read: true,
                edit: allow_edit,
                delete: allow_delete,
                exec: allow_exec,
                net: allow_exec && allow_net,
            };
            let engine = Arc::new(WorkspaceEngine::open(&dir, caps)?);
            let mode = caps.mode_label();
            println!(
                "\x1b[1;36mmcptun up\x1b[0m [{}] serving {} at http://{}/mcp",
                mode,
                engine.root_path().display(),
                listen
            );
            if allow_exec {
                println!("  Sandbox: {}", engine.sandbox_backend().summary());
            }
            serve_local_up(listen, engine).await?;
        }
        Commands::Pair { relay, admin_token } => {
            let token = resolve_admin_token(admin_token)?;
            let client = reqwest::Client::new();
            let url = format!("{}/api/admin/pair", relay.trim_end_matches('/'));
            let resp = client
                .post(url)
                .bearer_auth(token)
                .send()
                .await?
                .error_for_status()?
                .json::<MintedPairToken>()
                .await?;
            println!("Pair token : {}", resp.pair_token);
            println!("Expires at : {}", resp.expires_at);
            println!("Run        : {}", resp.join_command);
        }
        Commands::Status {
            relay,
            admin_token,
            json,
        } => {
            let token = resolve_admin_token(admin_token)?;
            let client = reqwest::Client::new();
            let url = format!("{}/api/admin/status", relay.trim_end_matches('/'));
            let snap = client
                .get(url)
                .bearer_auth(token)
                .send()
                .await?
                .error_for_status()?
                .json::<serde_json::Value>()
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                let parsed: StatusSnapshot = serde_json::from_value(snap)?;
                print_status(&parsed);
            }
        }
        Commands::Revoke {
            device_id,
            relay,
            admin_token,
        } => {
            let token = resolve_admin_token(admin_token)?;
            let client = reqwest::Client::new();
            let url = format!(
                "{}/api/admin/devices/{}/revoke",
                relay.trim_end_matches('/'),
                device_id
            );
            let resp = client
                .post(url)
                .bearer_auth(token)
                .send()
                .await?
                .error_for_status()?
                .json::<serde_json::Value>()
                .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Doctor { dir, json } => {
            let report = run_doctor(Some(&dir));
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("\x1b[1;36mmcptun doctor\x1b[0m");
                println!(
                    "  Platform      : {}/{} {}",
                    report.os,
                    report.arch,
                    if report.is_wsl2 { "(WSL2)" } else { "" }
                );
                println!(
                    "  Kernel        : {}",
                    report.kernel_release.as_deref().unwrap_or("unknown")
                );
                let ll_color = if report.landlock_abi.is_some() {
                    "\x1b[32m"
                } else {
                    "\x1b[33m"
                };
                println!("  Landlock LSM  : {ll_color}{}\x1b[0m", report.landlock_status);
                for cap in &report.landlock_capabilities {
                    println!("    - {cap}");
                }
                println!("  Sandbox       : {}", report.sandbox.summary());
                if let Some(u) = &report.unprivileged_userns_clone {
                    println!("  userns_clone  : {u}");
                }
                if let Some(aa) = &report.apparmor_restrict_userns {
                    println!("  apparmor_userns: {aa}");
                }
                if let Some(ws) = &report.workspace_check {
                    if ws.readable {
                        println!(
                            "  Workspace     : \x1b[32mOK\x1b[0m ({})",
                            ws.canonical_path.as_deref().unwrap_or(&ws.input_path)
                        );
                    } else {
                        println!(
                            "  Workspace     : \x1b[31mFAIL\x1b[0m ({})",
                            ws.error.as_deref().unwrap_or("unreadable")
                        );
                    }
                }
            }
        }
    }

    Ok(())
}

fn build_workspace_specs(
    primary_dir: &Path,
    primary_name: Option<&str>,
    extra: &[String],
    caps: Capabilities,
) -> anyhow::Result<Vec<LocalWorkspaceSpec>> {
    if extra.is_empty() {
        let canon = fs::canonicalize(primary_dir)
            .with_context(|| format!("cannot resolve workspace '{}'", primary_dir.display()))?;
        let inferred_name = primary_name
            .map(str::to_string)
            .or_else(|| {
                canon
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "workspace".to_string());
        let id = sanitize_id(&inferred_name);
        return Ok(vec![LocalWorkspaceSpec {
            id,
            name: inferred_name,
            path: canon,
            capabilities: caps,
        }]);
    }

    let mut out = Vec::with_capacity(extra.len());
    for item in extra {
        let Some((name, path_str)) = item.split_once('=') else {
            bail!("invalid --workspace '{item}'; expected NAME=PATH");
        };
        let canon = fs::canonicalize(path_str)
            .with_context(|| format!("cannot resolve workspace '{path_str}'"))?;
        out.push(LocalWorkspaceSpec {
            id: sanitize_id(name),
            name: name.to_string(),
            path: canon,
            capabilities: caps,
        });
    }
    Ok(out)
}

fn sanitize_id(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = s.trim_matches('-');
    if trimmed.is_empty() {
        "ws".to_string()
    } else {
        trimmed.to_string()
    }
}

fn default_device_name() -> String {
    hostname::get()
        .ok()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "devbox".to_string())
}

fn prompt_pair_token() -> anyhow::Result<String> {
    print!("Enter single-use pair token: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    let trimmed = line.trim().to_string();
    if trimmed.is_empty() {
        bail!("pair token is required");
    }
    Ok(trimmed)
}

fn state_admin_token_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
    Some(base.join("mcptun").join("relay-admin.token"))
}

fn write_secret_file(path: &Path, secret: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(secret.as_bytes())?;
    Ok(())
}

fn resolve_admin_token(explicit: Option<String>) -> anyhow::Result<String> {
    if let Some(tok) = explicit
        && !tok.trim().is_empty()
    {
        return Ok(tok.trim().to_string());
    }
    if let Some(path) = state_admin_token_path()
        && let Ok(content) = fs::read_to_string(&path)
    {
        let trimmed = content.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    bail!("admin token missing; pass --admin-token or set MCPTUN_ADMIN_TOKEN");
}

fn print_status(snap: &StatusSnapshot) {
    println!(
        "\x1b[1;36mmcptun status\x1b[0m ({})  online={}/{}  workspaces={}",
        snap.base_url, snap.online_devices, snap.total_devices, snap.total_workspaces
    );
    for d in &snap.devices {
        let state = if d.revoked {
            "\x1b[31mREVOKED\x1b[0m"
        } else if d.online {
            "\x1b[32mONLINE\x1b[0m"
        } else {
            "\x1b[33mOFFLINE\x1b[0m"
        };
        println!("  device {} [{}] {}", d.id, d.name, state);
    }
    for w in &snap.workspaces {
        let mode = w.capabilities.mode_label();
        println!("  workspace {} [{}] -> {}", w.id, mode, w.mcp_url);
    }
}
