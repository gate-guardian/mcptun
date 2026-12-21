use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use clap::Args;
use mcptun_agent::{
    AgentConfig, AgentExit, LocalWorkspaceSpec, join_until, load_mounts, state_home,
};
use mcptun_engine::SandboxBackend;
use mcptun_protocol::Capabilities;

#[derive(Debug, Args)]
pub struct JoinArgs {
    pub relay_url: String,
    pub dir: Option<PathBuf>,
    /// Local TOML profiles. By default join publishes all configured mounts.
    #[arg(long, conflicts_with_all = ["dir", "name", "workspaces", "allow_edit", "allow_delete", "allow_exec", "allow_net"])]
    pub config: Option<PathBuf>,
    /// Select a configured mount by ID (repeatable).
    #[arg(long = "mount", requires = "config")]
    pub mounts: Vec<String>,
    #[arg(long)]
    pub name: Option<String>,
    /// Mount extra workspaces as NAME=PATH (can be repeated)
    #[arg(long = "workspace", value_name = "NAME=PATH")]
    pub workspaces: Vec<String>,
    #[arg(long)]
    pub allow_edit: bool,
    #[arg(long)]
    pub allow_delete: bool,
    #[arg(long)]
    pub allow_exec: bool,
    #[arg(long)]
    pub allow_net: bool,
    /// Pair a new device, replacing a saved identity for this Relay on success.
    #[arg(long, env = "MCPTUN_PAIR_TOKEN")]
    pub pair_token: Option<String>,
    #[arg(long)]
    pub device_name: Option<String>,
}

pub async fn run(args: JoinArgs) -> anyhow::Result<()> {
    let JoinArgs {
        relay_url,
        dir,
        config,
        mounts,
        name,
        workspaces,
        allow_edit,
        allow_delete,
        allow_exec,
        allow_net,
        pair_token,
        device_name,
    } = args;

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
    let specs = match config {
        Some(path) => load_mounts(&path, &mounts)?,
        None => build_workspace_specs(
            dir.as_deref().unwrap_or(Path::new(".")),
            name.as_deref(),
            &workspaces,
            caps,
        )?,
    };
    if specs.iter().any(|s| s.capabilities.exec) {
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
            .or_else(|| canon.file_name().map(|s| s.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "workspace".to_string());
        let id = sanitize_id(&inferred_name);
        return Ok(vec![LocalWorkspaceSpec::new(
            id,
            inferred_name,
            canon,
            caps,
        )]);
    }

    let mut out = Vec::with_capacity(extra.len());
    for item in extra {
        let Some((name, path_str)) = item.split_once('=') else {
            bail!("invalid --workspace '{item}'; expected NAME=PATH");
        };
        let canon = fs::canonicalize(path_str)
            .with_context(|| format!("cannot resolve workspace '{path_str}'"))?;
        out.push(LocalWorkspaceSpec::new(
            sanitize_id(name),
            name.to_string(),
            canon,
            caps,
        ));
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
