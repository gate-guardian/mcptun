use clap::Args;
use mcptun_relay::{MintedPairToken, StatusSnapshot};

use crate::commands::resolve_admin_token;

#[derive(Debug, Args)]
pub struct PairArgs {
    #[arg(long, default_value = "http://127.0.0.1:8788")]
    pub relay: String,
    #[arg(long, env = "MCPTUN_ADMIN_TOKEN")]
    pub admin_token: Option<String>,
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    #[arg(long, default_value = "http://127.0.0.1:8788")]
    pub relay: String,
    #[arg(long, env = "MCPTUN_ADMIN_TOKEN")]
    pub admin_token: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RevokeArgs {
    pub device_id: String,
    #[arg(long, default_value = "http://127.0.0.1:8788")]
    pub relay: String,
    #[arg(long, env = "MCPTUN_ADMIN_TOKEN")]
    pub admin_token: Option<String>,
}

pub async fn pair(args: PairArgs) -> anyhow::Result<()> {
    let token = resolve_admin_token(args.admin_token)?;
    let client = reqwest::Client::new();
    let url = format!("{}/api/admin/pair", args.relay.trim_end_matches('/'));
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
    Ok(())
}

pub async fn status(args: StatusArgs) -> anyhow::Result<()> {
    let token = resolve_admin_token(args.admin_token)?;
    let client = reqwest::Client::new();
    let url = format!("{}/api/admin/status", args.relay.trim_end_matches('/'));
    let snap = client
        .get(url)
        .bearer_auth(token)
        .send()
        .await?
        .error_for_status()?
        .json::<StatusSnapshot>()
        .await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&snap)?);
    } else {
        print_status(&snap);
    }
    Ok(())
}

pub async fn revoke(args: RevokeArgs) -> anyhow::Result<()> {
    let token = resolve_admin_token(args.admin_token)?;
    let client = reqwest::Client::new();
    let url = format!(
        "{}/api/admin/devices/{}/revoke",
        args.relay.trim_end_matches('/'),
        args.device_id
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
    Ok(())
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
        println!("  workspace {} [built-ins={}] -> {}", w.id, mode, w.mcp_url);
        for (name, tools) in &w.extensions.mcp {
            println!(
                "    MCP {name} [{}]",
                tools.iter().cloned().collect::<Vec<_>>().join(", ")
            );
        }
        for (name, modes) in &w.extensions.agents {
            println!(
                "    Agent {name} [{}]",
                modes
                    .iter()
                    .map(|m| m.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
}
