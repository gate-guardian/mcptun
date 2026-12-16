use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::bail;
use clap::Args;
use mcptun_engine::WorkspaceEngine;
use mcptun_protocol::Capabilities;

use crate::local::serve_local_up;

#[derive(Debug, Args)]
pub struct UpArgs {
    #[arg(default_value = ".")]
    pub dir: PathBuf,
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
    let engine = Arc::new(WorkspaceEngine::open(&dir, caps)?);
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
    if allow_exec {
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
    serve_local_up(listen, engine).await
}
