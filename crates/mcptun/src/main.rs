mod commands;
mod local;

use clap::{Parser, Subcommand};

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
    /// Review additional HTTPS connections interactively for one working copy.
    Network { path: std::path::PathBuf },
    /// Review, prepare or revoke locked project devShells on this host.
    Env(commands::env::Args),
    /// Review or approve a fixed collection membership on this host.
    Collection(commands::collection::Args),
    /// Run the Relay server, local-only admin dashboard, and Streamable HTTP MCP endpoints
    Relay(commands::relay::RelayArgs),
    /// Connect an outbound-only Agent to a Relay and mount one or more workspaces
    Join(commands::join::JoinArgs),
    /// Start a standalone local Streamable HTTP MCP server on loopback
    Up(commands::up::UpArgs),
    /// Mint a single-use pairing token from a running Relay
    Pair(commands::admin::PairArgs),
    /// Show connected devices, mounted workspaces, and recent audit events
    Status(commands::admin::StatusArgs),
    /// Immediately revoke an Agent device on the Relay
    Revoke(commands::admin::RevokeArgs),
    /// Inspect Linux kernel, Bubblewrap, userns, and workspace readiness
    Doctor(commands::doctor::DoctorArgs),
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate()).expect("register SIGTERM");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
}

fn main() -> anyhow::Result<()> {
    mcptun_engine::launch_if_helper()?;
    run()
}

#[tokio::main]
async fn run() -> anyhow::Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Network { path } => Ok(mcptun_engine::review_network(&path).await?),
        Commands::Env(args) => commands::env::run(args),
        Commands::Collection(args) => commands::collection::run(args),
        Commands::Relay(args) => commands::relay::run(args).await,
        Commands::Join(args) => commands::join::run(args).await,
        Commands::Up(args) => commands::up::run(args).await,
        Commands::Pair(args) => commands::admin::pair(args).await,
        Commands::Status(args) => commands::admin::status(args).await,
        Commands::Revoke(args) => commands::admin::revoke(args).await,
        Commands::Doctor(args) => commands::doctor::run(args).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_require_explicit_selection_for_up_and_exclude_ambient_flags() {
        for args in [
            vec!["up", "--config", "local.toml", "--mount", "dev"],
            vec!["join", "https://relay.test", "--config", "local.toml"],
            vec![
                "join",
                "https://relay.test",
                "--config",
                "local.toml",
                "--mount",
                "a",
                "--mount",
                "b",
            ],
            vec!["up", "."],
            vec!["join", "https://relay.test", "--allow-edit"],
        ] {
            Cli::try_parse_from(std::iter::once("mcptun").chain(args)).unwrap();
        }
        for args in [
            vec!["relay", "--no-mcp-auth"],
            vec!["relay", "--allow-remote-admin"],
            vec!["up", "--config", "local.toml"],
            vec!["up", "--mount", "a"],
            vec![
                "up",
                "--config",
                "local.toml",
                "--mount",
                "a",
                "--allow-edit",
            ],
            vec!["join", "https://relay.test", ".", "--config", "local.toml"],
            vec!["join", "https://relay.test", "--workspace", "a=."],
            vec![
                "join",
                "https://relay.test",
                "--collection",
                "--config",
                "local.toml",
            ],
        ] {
            assert!(Cli::try_parse_from(std::iter::once("mcptun").chain(args)).is_err());
        }
    }
}
