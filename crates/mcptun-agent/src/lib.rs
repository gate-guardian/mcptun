mod proxy;
mod session;
mod transport;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use mcptun_engine::WorkspaceEngine;
use mcptun_protocol::{Capabilities, WorkspaceRegistration};
use rand::Rng;
use tracing::warn;

pub use proxy::should_bypass_proxy;
pub use session::build_ws_url;

use session::{SessionOutcome, connect_once};

pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub struct LocalWorkspaceSpec {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    pub capabilities: Capabilities,
}

#[derive(Debug, Clone)]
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
}

pub async fn run_agent(config: AgentConfig) -> anyhow::Result<AgentExit> {
    if config.workspaces.is_empty() {
        bail!("at least one workspace must be configured");
    }

    let mut engines: HashMap<String, Arc<WorkspaceEngine>> = HashMap::new();
    let mut registrations = Vec::with_capacity(config.workspaces.len());

    // The engine partitions job history by local workspace ID and canonical path.
    let state_dir = std::env::var_os("MCPTUN_HOME").map(std::path::PathBuf::from);

    for spec in &config.workspaces {
        let engine = WorkspaceEngine::open(&spec.path, spec.capabilities)
            .with_context(|| format!("failed to open workspace '{}'", spec.path.display()))?;
        let engine = match &state_dir {
            Some(dir) => engine
                .with_state_dir(dir, &spec.id)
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
        let root_label = engine.root_label().display().to_string();
        let root_fingerprint = engine.root_fingerprint().to_string();
        let tools = engine.tools();
        let effective_caps = engine.capabilities();
        engines.insert(spec.id.clone(), Arc::new(engine));
        registrations.push(WorkspaceRegistration {
            agent_workspace_id: spec.id.clone(),
            name: spec.name.clone(),
            root_label,
            root_fingerprint,
            capabilities: effective_caps,
            tools,
        });
    }

    let engines = Arc::new(engines);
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
        )
        .await;

        match outcome {
            Ok(SessionOutcome::Rejected(reason)) => {
                return Ok(AgentExit::Rejected(reason));
            }
            Ok(SessionOutcome::Revoked(reason)) => {
                return Ok(AgentExit::Revoked(reason));
            }
            Ok(SessionOutcome::Disconnected { new_device_token }) => {
                if let Some(tok) = new_device_token {
                    cached_device_token = Some(tok);
                    pair_token = None;
                    backoff_secs = 1;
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
