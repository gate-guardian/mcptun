use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use super::mount::DirectMount;
use anyhow::{Context, bail};
use clap::Args;
use mcptun_agent::{AgentConfig, AgentExit, join_until, load_mounts, state_home};
use mcptun_engine::SandboxBackend;

#[derive(Debug, Args)]
pub struct JoinArgs {
    pub relay_url: String,
    /// Delegate HOME directory writes and extra registry HTTPS approvals to this Relay's authenticated admin dashboard.
    #[arg(long)]
    pub review_access: bool,
    #[command(flatten)]
    direct: DirectMount,
    /// Local TOML profiles. By default join publishes all configured mounts.
    #[arg(long, conflicts_with_all = ["dir", "name", "allow_edit", "allow_delete", "allow_exec", "allow_net"])]
    pub config: Option<PathBuf>,
    /// Select a configured mount by ID (repeatable).
    #[arg(long = "mount", requires = "config")]
    pub mounts: Vec<String>,
    #[arg(long)]
    pub name: Option<String>,
    /// Pair a new device, replacing a saved identity for this Relay on success.
    #[arg(long, env = "MCPTUN_PAIR_TOKEN")]
    pub pair_token: Option<String>,
    #[arg(long)]
    pub device_name: Option<String>,
}

pub async fn run(args: JoinArgs) -> anyhow::Result<()> {
    let JoinArgs {
        relay_url,
        review_access,
        direct,
        config,
        mounts,
        name,
        pair_token,
        device_name,
    } = args;

    let review_dirs = direct.review_dir.clone();
    let mut specs = match config {
        Some(path) => load_mounts(&path, &mounts)?,
        None => {
            let dir = direct.dir.as_deref().unwrap_or(Path::new("."));
            let root = fs::canonicalize(dir)
                .with_context(|| format!("cannot resolve workspace '{}'", dir.display()))?;
            let name = name
                .or_else(|| root.file_name().map(|s| s.to_string_lossy().into_owned()))
                .unwrap_or_else(|| "workspace".to_string());
            vec![direct.build(sanitize_id(&name), name, root)?]
        }
    };
    for spec in &mut specs {
        spec.review_dirs.clone_from(&review_dirs);
    }
    if review_access {
        let mut enabled = false;
        for spec in &mut specs {
            if spec.capabilities.exec && !spec.capabilities.is_full_access() {
                spec.review_access = true;
                enabled = true;
            }
        }
        if !enabled {
            bail!("--review-access requires a sandbox exec mount");
        }
    }
    if specs
        .iter()
        .any(|s| s.capabilities.exec && !s.capabilities.is_full_access())
    {
        println!("  Sandbox     : {}", SandboxBackend::detect().summary());
    }
    let dev_name = device_name.unwrap_or_else(default_device_name);

    println!(
        "\x1b[1;36mmcptun agent\x1b[0m '{}' connecting outbound to {}",
        dev_name, relay_url
    );
    let exit = join_until(
        AgentConfig {
            relay_url,
            pair_token,
            device_token: None,
            device_name: dev_name,
            workspaces: specs,
        },
        &state_home()?,
        prompt_pair_token,
        crate::shutdown_signal(),
    )
    .await?;

    match exit {
        AgentExit::Stopped => {}
        AgentExit::Superseded => println!("Agent connection replaced by a newer connection."),
        AgentExit::Rejected(reason) => bail!("relay rejected handshake: {reason}"),
        AgentExit::Revoked(reason) => {
            println!("\x1b[1;31mAgent stopped:\x1b[0m {reason}");
        }
    }
    Ok(())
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
