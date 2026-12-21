use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::bail;
use clap::Args;
use mcptun_agent::{LocalWorkspaceSpec, MountBuilder, load_mounts};
use mcptun_protocol::Capabilities;
use mcptun_relay::random_hex_token;
use tokio::net::TcpListener;

use crate::local::serve_local_up;

#[derive(Debug, Args)]
pub struct UpArgs {
    pub dir: Option<PathBuf>,
    /// Load a single mount from an explicit local TOML configuration.
    #[arg(long, requires = "mount", conflicts_with_all = ["dir", "allow_edit", "allow_delete", "allow_exec", "allow_net"])]
    pub config: Option<PathBuf>,
    #[arg(long, requires = "config")]
    pub mount: Option<String>,
    #[arg(long, default_value = "127.0.0.1:8789")]
    pub listen: SocketAddr,
    #[arg(long)]
    pub allow_edit: bool,
    #[arg(long)]
    pub allow_delete: bool,
    #[arg(long)]
    pub allow_exec: bool,
    #[arg(long)]
    pub allow_net: bool,
}

pub async fn run(args: UpArgs) -> anyhow::Result<()> {
    let UpArgs {
        dir,
        config,
        mount,
        listen,
        allow_edit,
        allow_delete,
        allow_exec,
        allow_net,
    } = args;

    if !listen.ip().is_loopback() {
        bail!("`mcptun up` only binds loopback addresses; use `mcptun relay` for remote access");
    }
    if allow_net && !allow_exec {
        eprintln!(
            "\x1b[1;33mwarning:\x1b[0m --allow-net has no effect without --allow-exec; ignoring"
        );
    }
    let caps = Capabilities {
        read: true,
        edit: allow_edit,
        delete: allow_delete,
        exec: allow_exec,
        net: allow_exec && allow_net,
    };
    let local_config = config.as_ref().map(std::fs::canonicalize).transpose()?;
    let spec = match (config, mount) {
        (Some(path), Some(id)) => load_mounts(&path, &[id])?
            .pop()
            .expect("one selected mount"),
        (None, None) => LocalWorkspaceSpec::new(
            "local".into(),
            "local".into(),
            dir.unwrap_or_else(|| ".".into()),
            caps,
        ),
        _ => bail!("--config and --mount must be supplied together"),
    };
    if let Ok(home) = mcptun_agent::state_home() {
        mcptun_agent::check_state_location(&home, std::slice::from_ref(&spec))?;
    }
    let engine = Arc::new(MountBuilder::default().open(&spec)?);
    if let Some(path) = local_config {
        engine.bind_worktree_owner(&format!(
            "up:{path:?}:{}:{:?}",
            spec.id,
            engine.capabilities()
        ))?;
    }
    let listener = TcpListener::bind(listen).await?;
    let listen = listener.local_addr()?;
    let token = random_hex_token(32);
    let resolution = engine.capability_resolution();
    let mode = resolution.effective.mode_label();
    println!(
        "\x1b[1;36mmcptun up\x1b[0m [{}] serving {} at http://{}/mcp",
        mode,
        engine.root_path().display(),
        listen
    );
    println!(
        "  Capabilities  : requested={}, effective={}",
        resolution.requested.mode_label(),
        resolution.effective.mode_label()
    );
    println!("  MCP Bearer token: {token}");
    if let Some(notice) = engine.subagent_notice() {
        eprintln!("  warning: {notice}");
    }
    if spec.capabilities.exec {
        println!("  Sandbox       : {}", engine.sandbox_backend().summary());
    }
    if resolution.is_degraded() {
        for r in &resolution.restrictions {
            eprintln!("  \x1b[1;33mwarning:\x1b[0m {r}");
        }
        eprintln!(
            "  note: run `mcptun doctor --dir {}` for diagnostics; remaining granted capabilities remain active.",
            engine.root_path().display()
        );
    }
    serve_local_up(listener, engine, token).await
}
