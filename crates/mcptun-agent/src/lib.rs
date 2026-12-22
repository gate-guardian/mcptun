mod device;
mod harness;
mod mcp;
mod profile;
mod proxy;
mod session;
mod transport;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use mcptun_engine::Mount;
use mcptun_protocol::WorkspaceRegistration;
use rand::Rng;
use tracing::warn;

pub use device::check_state_location;
pub use mcptun_runtime::state_home;
pub use profile::{LocalWorkspaceSpec, MountBuilder, load_mounts};
use session::build_ws_url;

use session::{SessionOutcome, connect_once};

pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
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
    Superseded,
    Stopped,
}

pub async fn run_agent(config: AgentConfig) -> anyhow::Result<AgentExit> {
    run_agent_until(config, std::future::pending()).await
}

pub async fn run_agent_until(
    config: AgentConfig,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<AgentExit> {
    run(config, None, shutdown).await
}

/// The CLI keeps one local identity per Relay. An explicit pair token replaces
/// that identity only when the Relay confirms the new registration.
pub async fn join_until(
    mut config: AgentConfig,
    home: &std::path::Path,
    prompt_pair: impl FnOnce() -> anyhow::Result<String>,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<AgentExit> {
    anyhow::ensure!(
        config.device_token.is_none(),
        "join manages its own device credential"
    );
    config.pair_token = config.pair_token.filter(|token| !token.trim().is_empty());
    let mut device = device::Device::open(home, &config)?;
    config.device_token = device.token();
    if config.device_token.is_none() && config.pair_token.is_none() {
        config.pair_token = Some(prompt_pair()?);
    }
    let exit = run(config, Some(&mut device), shutdown).await?;
    if matches!(exit, AgentExit::Revoked(_)) {
        device.forget_revoked()?;
    }
    Ok(exit)
}

async fn run(
    config: AgentConfig,
    device: Option<&mut device::Device>,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<AgentExit> {
    if config.workspaces.is_empty() {
        bail!("at least one workspace must be configured");
    }

    let mut engines: HashMap<String, Arc<Mount>> = HashMap::new();
    let mut registrations = Vec::with_capacity(config.workspaces.len());
    let builder = device
        .as_deref()
        .map(device::Device::builder)
        .unwrap_or_default();

    for spec in &config.workspaces {
        if engines.contains_key(&spec.id) {
            bail!("duplicate workspace id '{}'", spec.id);
        }
        let engine = builder.open(spec)?;
        let engine = match &device {
            Some(device) => device
                .attach_history(&spec.id, engine)
                .with_context(|| format!("failed to init state dir for '{}'", spec.id))?,
            None => engine,
        };
        let resolution = engine.capability_resolution();
        println!(
            "  workspace '{}' ({}) capabilities: requested={}, effective={}",
            spec.name,
            engine.root_path().display(),
            resolution.requested.mode_label(),
            resolution.effective.mode_label(),
        );
        if let Some(notice) = engine.subagent_notice() {
            eprintln!("  warning: {notice}");
        }
        if resolution.is_degraded() {
            for restriction in &resolution.restrictions {
                eprintln!(
                    "  \x1b[1;33mwarning:\x1b[0m workspace '{}' {restriction}",
                    spec.name
                );
            }
            eprintln!(
                "  note: run `mcptun doctor --dir {}` for diagnostics; remaining granted capabilities remain active.",
                engine.root_path().display()
            );
        }
        registrations.push(WorkspaceRegistration {
            agent_workspace_id: spec.id.clone(),
            scope_id: engine.scope_id().to_owned(),
            admission: engine.admission_rules(),
            name: match engine.project_names() {
                Some(names) => format!("{} {}", spec.name, serde_json::to_string(&names)?),
                None => spec.name.clone(),
            },
            root_label: engine.root_path().display().to_string(),
            root_fingerprint: engine.root_fingerprint().to_owned(),
            capabilities: engine.capabilities(),
            extensions: engine.extensions().clone(),
            tools: engine.tools(),
        });
        engines.insert(spec.id.clone(), Arc::new(engine));
    }

    let engines = Arc::new(engines);
    let exit = tokio::select! {
        exit = serve(&config, registrations, Arc::clone(&engines), device) => exit,
        _ = shutdown => AgentExit::Stopped,
    };
    if matches!(exit, AgentExit::Revoked(_) | AgentExit::Stopped) {
        for engine in engines.values() {
            engine.stop();
        }
    }
    futures_util::future::join_all(engines.values().map(|engine| engine.drain())).await;
    Ok(exit)
}

async fn serve(
    config: &AgentConfig,
    registrations: Vec<WorkspaceRegistration>,
    engines: Arc<HashMap<String, Arc<Mount>>>,
    mut device: Option<&mut device::Device>,
) -> AgentExit {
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
            device.as_deref_mut(),
        )
        .await;

        match outcome {
            Ok(SessionOutcome::Exit(exit)) => return exit,
            Ok(SessionOutcome::Disconnected {
                new_device_token,
                connected_for,
            }) => {
                if new_device_token.is_some() || connected_for >= Duration::from_secs(30) {
                    backoff_secs = 1;
                }
                if let Some(tok) = new_device_token {
                    cached_device_token = Some(tok);
                    pair_token = None;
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
