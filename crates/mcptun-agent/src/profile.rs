//! Local mount configuration. Only grants derived from the bound snapshot go on the wire.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, bail, ensure};
use mcptun_engine::Mount;
use mcptun_protocol::{
    Capabilities, ExtensionGrants, PresetGrant, ServiceGrant, WorkspaceMode, valid_identifier,
};
use mcptun_runtime::admission::DeviceRuntime;
use mcptun_runtime::process::{
    HomePolicy, ProcessSpec, SecretSource, StdioMode, resolve_secret, validate_env_name,
};
use ring::hmac;
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Clone)]
pub struct LocalWorkspaceSpec {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    pub capabilities: Capabilities,
    pub registry_hosts: Option<Vec<String>>,
    pub review_access: bool,
    pub review_dirs: Vec<String>,
    home_exclusions: Vec<PathBuf>,
    pub collection: Option<mcptun_engine::Collection>,
    services: BTreeMap<String, Arc<Service>>,
    presets: BTreeMap<String, Arc<Preset>>,
}

impl LocalWorkspaceSpec {
    pub fn new(id: String, name: String, path: PathBuf, capabilities: Capabilities) -> Self {
        Self {
            id,
            name,
            path,
            capabilities,
            registry_hosts: None,
            review_access: false,
            review_dirs: Vec::new(),
            home_exclusions: Vec::new(),
            collection: None,
            services: BTreeMap::new(),
            presets: BTreeMap::new(),
        }
    }
}

/// One instance for all mounts and reconnects of the same local device.
pub struct MountBuilder {
    runtime: Arc<DeviceRuntime>,
    identity_key: hmac::Key,
}

impl Default for MountBuilder {
    fn default() -> Self {
        Self::with_key(&rand::random())
    }
}

impl MountBuilder {
    pub(crate) fn with_key(key: &[u8; 32]) -> Self {
        Self {
            runtime: Arc::new(DeviceRuntime::new()),
            identity_key: hmac::Key::new(hmac::HMAC_SHA256, key),
        }
    }

    pub fn open(&self, spec: &LocalWorkspaceSpec) -> anyhow::Result<Mount> {
        ensure!(valid_identifier(&spec.id), "invalid mount identifier");
        if spec.capabilities.is_full_access() {
            ensure!(
                !spec.review_access && spec.registry_hosts.is_none() && spec.review_dirs.is_empty(),
                "full-access cannot enforce sandbox directory or network rules"
            );
        }
        let grants = self.grants(spec)?;
        let providers = spec
            .presets
            .iter()
            .map(|(name, preset)| {
                let adapter: Arc<dyn mcptun_engine::harness::Harness> = match preset.adapter {
                    Adapter::Acp => {
                        Arc::new(crate::harness::Acp(preset.command.process(&spec.path)))
                    }
                };
                (name.clone(), adapter)
            })
            .collect();
        let services = spec
            .services
            .iter()
            .map(|(name, service)| {
                let transport = match &service.target {
                    Target::Stdio(command) => {
                        crate::mcp::Target::Stdio(command.process(&spec.path))
                    }
                    Target::Http { url, bearer } => crate::mcp::Target::Http {
                        url: url.clone(),
                        bearer: bearer.clone(),
                    },
                };
                let connector = crate::mcp::Connector {
                    transport,
                    session: matches!(service.lifecycle, Lifecycle::Session),
                };
                (
                    name.clone(),
                    Arc::new(connector) as Arc<dyn mcptun_engine::upstream::Service>,
                )
            })
            .collect();
        let mut mount = match &spec.collection {
            Some(snapshot) => {
                Mount::open_collection(&spec.path, spec.capabilities, snapshot.clone())
            }
            None => Mount::open(&spec.path, spec.capabilities),
        }
        .with_context(|| format!("failed to open mount '{}'", spec.id))?
        .with_runtime(Arc::clone(&self.runtime));
        mount.configure_home(spec.home_exclusions.clone(), &spec.review_dirs)?;
        if spec.review_access {
            anyhow::ensure!(spec.capabilities.exec, "access review requires exec");
            mount.enable_access_review();
        }
        if let Some(hosts) = &spec.registry_hosts {
            mount = mount.with_registry_hosts(hosts)?;
        }
        Ok(mount.with_extensions(grants, providers, services)?)
    }

    fn grants(&self, spec: &LocalWorkspaceSpec) -> anyhow::Result<ExtensionGrants> {
        let mut grants = ExtensionGrants::default();
        for (id, service) in &spec.services {
            let identity = ("mcp", service.lifecycle, &service.target);
            grants.mcp.insert(
                id.clone(),
                ServiceGrant {
                    fingerprint: self.fingerprint(&identity)?,
                    tools: service.tools.clone(),
                },
            );
        }
        for (id, preset) in &spec.presets {
            let identity = ("agent", preset.adapter, &preset.command);
            grants.agents.insert(
                id.clone(),
                PresetGrant {
                    fingerprint: self.fingerprint(&identity)?,
                    workspaces: preset.workspaces.clone(),
                },
            );
        }
        grants.validate().map_err(anyhow::Error::msg)?;
        Ok(grants)
    }

    fn fingerprint(&self, identity: &impl Serialize) -> anyhow::Result<String> {
        // Typed tuples, ordered arguments and sorted effective environment. No display or grant fields.
        let bytes = serde_json::to_vec(identity)?;
        Ok(hex::encode(hmac::sign(&self.identity_key, &bytes).as_ref()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    profiles: BTreeMap<String, Profile>,
    mounts: BTreeMap<String, MountConfig>,
    #[serde(default)]
    mcp: BTreeMap<String, ServiceConfig>,
    #[serde(default)]
    agents: BTreeMap<String, PresetConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MountConfig {
    path: PathBuf,
    profile: String,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    #[serde(default)]
    mode: mcptun_protocol::ExecutionMode,
    registry_hosts: Option<Vec<String>>,
    capabilities: Option<BTreeSet<String>>,
    #[serde(default)]
    mcp: BTreeSet<String>,
    #[serde(default)]
    agents: BTreeSet<String>,
}

impl Profile {
    fn capabilities(&self) -> anyhow::Result<Capabilities> {
        if self.mode == mcptun_protocol::ExecutionMode::FullAccess {
            ensure!(
                self.capabilities.is_none() && self.registry_hosts.is_none(),
                "full-access already grants all capabilities and host networking"
            );
            return Ok(Capabilities::full_access());
        }
        let Some(names) = &self.capabilities else {
            return Ok(Capabilities::read_only());
        };
        let mut caps = Capabilities {
            read: false,
            ..Default::default()
        };
        for name in names {
            match name.as_str() {
                "read" => caps.read = true,
                "edit" => caps.edit = true,
                "delete" => caps.delete = true,
                "exec" => caps.exec = true,
                "net" => caps.net = true,
                _ => bail!("unknown capability, expected read, edit, delete, exec or net"),
            }
        }
        ensure!(!caps.net || caps.exec, "net requires exec");
        Ok(caps)
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Lifecycle {
    Shared,
    Session,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Adapter {
    Acp,
}

#[derive(Deserialize)]
struct ServiceConfig {
    lifecycle: Lifecycle,
    tools: BTreeSet<String>,
    #[serde(flatten)]
    target: TargetConfig,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum TargetConfig {
    Stdio(CommandConfig),
    Http {
        url: String,
        bearer: Option<SecretSource>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PresetConfig {
    adapter: Adapter,
    workspaces: BTreeSet<WorkspaceMode>,
    #[serde(flatten)]
    command: CommandConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandConfig {
    command: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    secrets: BTreeMap<String, SecretSource>,
    #[serde(default)]
    real_home: bool,
}

// These private types are serialized only as input to HMAC. They have no Debug implementation.
#[derive(Serialize)]
struct Command {
    program: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    real_home: bool,
}

impl Command {
    fn process(&self, cwd: &Path) -> ProcessSpec {
        ProcessSpec {
            program: self.program.clone().into(),
            args: self.args.iter().map(Into::into).collect(),
            cwd: cwd.to_owned(),
            home: if self.real_home {
                HomePolicy::RealUserHome
            } else {
                HomePolicy::Isolated
            },
            extra_env: self
                .env
                .iter()
                .map(|(key, val)| (key.clone(), val.into()))
                .collect(),
            stdin: StdioMode::Piped,
            stdout: StdioMode::Piped,
            stderr: StdioMode::Null,
            process_group: true,
        }
    }
}

#[derive(Serialize)]
enum Target {
    Stdio(Command),
    Http { url: String, bearer: Option<String> },
}

struct Service {
    lifecycle: Lifecycle,
    tools: BTreeSet<String>,
    target: Target,
}

struct Preset {
    adapter: Adapter,
    workspaces: BTreeSet<WorkspaceMode>,
    command: Command,
}

struct Roots(Vec<PathBuf>);

impl Roots {
    fn check_local_file(&self, path: &Path) -> anyhow::Result<()> {
        let canonical = path
            .canonicalize()
            .context("cannot resolve local configuration or credential file")?;
        ensure!(
            canonical.is_file(),
            "configuration and credentials must be regular files"
        );
        ensure!(
            !self
                .0
                .iter()
                .any(|root| canonical.starts_with(root) || path.starts_with(root)),
            "configuration and credentials must be outside mounted workspaces"
        );
        Ok(())
    }

    fn secret(&self, source: &SecretSource) -> anyhow::Result<String> {
        if let SecretSource::File(path) = source {
            ensure!(
                path.is_absolute(),
                "credential files require an absolute path"
            );
            self.check_local_file(path)?;
        }
        Ok(resolve_secret(source)?)
    }

    fn command(&self, raw: &CommandConfig) -> anyhow::Result<Command> {
        ensure!(
            !raw.command.trim().is_empty()
                && !raw.command.contains('\0')
                && (!raw.command.contains('/') || Path::new(&raw.command).is_absolute()),
            "command must be an executable name or absolute path"
        );
        ensure!(
            !raw.args.iter().any(|v| v.contains('\0'))
                && !raw.env.values().any(|v| v.contains('\0')),
            "NUL in process arguments or environment"
        );
        let mut env = raw.env.clone();
        for name in env.keys().chain(raw.secrets.keys()) {
            validate_env_name(name)?;
        }
        for (name, source) in &raw.secrets {
            ensure!(
                !env.contains_key(name),
                "duplicate env and secrets binding for '{name}'"
            );
            env.insert(
                name.clone(),
                self.secret(source)
                    .with_context(|| format!("cannot bind '{name}'"))?,
            );
        }
        Ok(Command {
            program: raw.command.clone(),
            args: raw.args.clone(),
            env,
            real_home: raw.real_home,
        })
    }

    fn service(&self, raw: &ServiceConfig) -> anyhow::Result<Service> {
        let target = match &raw.target {
            TargetConfig::Stdio(command) => Target::Stdio(self.command(command)?),
            TargetConfig::Http { url, bearer } => {
                let url = Url::parse(url).context("invalid service URL")?;
                ensure!(
                    matches!(url.scheme(), "http" | "https")
                        && url.has_host()
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.fragment().is_none(),
                    "expected HTTP(S) URL without embedded credentials or fragment"
                );
                let bearer = bearer.as_ref().map(|s| self.secret(s)).transpose()?;
                ensure!(
                    !bearer
                        .as_ref()
                        .is_some_and(|s| s.chars().any(char::is_control)),
                    "invalid bearer credential"
                );
                Target::Http {
                    url: url.into(),
                    bearer,
                }
            }
        };
        Ok(Service {
            target,
            tools: raw.tools.clone(),
            lifecycle: raw.lifecycle,
        })
    }
}

/// Parse an explicit file and resolve only the selected mounts' credential references.
pub fn load_mounts(path: &Path, selected: &[String]) -> anyhow::Result<Vec<LocalWorkspaceSpec>> {
    let path = std::path::absolute(path)?;
    ensure!(path.is_file(), "expected a local TOML configuration file");
    let text = fs::read_to_string(&path).context("cannot read local TOML configuration")?;
    let cfg: Config = toml::from_str(&text).map_err(|err: toml::de::Error| {
        // A TOML diagnostic can contain the entire source line, including arguments or URLs.
        let line = err.span().map(|s| {
            text.as_bytes()[..s.start]
                .iter()
                .filter(|&&c| c == b'\n')
                .count()
                + 1
        });
        anyhow::anyhow!(
            "invalid profile configuration near line {} (check field names, types and transports)",
            line.unwrap_or(1)
        )
    })?;
    ensure!(!cfg.mounts.is_empty(), "configuration has no mounts");
    for id in cfg
        .mounts
        .keys()
        .chain(cfg.profiles.keys())
        .chain(cfg.mcp.keys())
        .chain(cfg.agents.keys())
    {
        ensure!(
            valid_identifier(id),
            "invalid mount, profile, service or preset identifier"
        );
    }
    let selected_ids: BTreeSet<_> = selected.iter().collect();
    ensure!(
        selected_ids.len() == selected.len(),
        "duplicate mount selection"
    );
    for id in &selected_ids {
        ensure!(cfg.mounts.contains_key(*id), "unknown mount '{id}'");
    }
    let mut roots = Roots(Vec::new());
    let mut specs = Vec::new();
    for (id, mount) in &cfg.mounts {
        ensure!(
            mount.path.is_absolute(),
            "mount '{id}' requires an absolute path"
        );
        let root = mount
            .path
            .canonicalize()
            .with_context(|| format!("cannot resolve mount '{id}'"))?;
        ensure!(root.is_dir(), "mount '{id}' must be a directory");
        roots.0.push(root.clone());
        if !selected.is_empty() && !selected_ids.contains(id) {
            continue;
        }
        let profile = cfg
            .profiles
            .get(&mount.profile)
            .with_context(|| format!("unknown profile for mount '{id}'"))?;
        let name = mount.name.clone().unwrap_or_else(|| id.clone());
        ensure!(!name.trim().is_empty(), "empty name for mount '{id}'");
        let caps = profile
            .capabilities()
            .with_context(|| format!("mount '{id}'"))?;
        specs.push((
            LocalWorkspaceSpec::new(id.clone(), name, root, caps),
            profile,
        ));
    }
    roots.check_local_file(&path)?;
    // Even an unselected profile can store credentials under an ordinary HOME name.
    let mut excluded = roots.0.clone();
    excluded.push(path.canonicalize()?);
    let mut protect = |source: &SecretSource| {
        if let SecretSource::File(file) = source {
            excluded.push(file.canonicalize().unwrap_or_else(|_| file.clone()));
        }
    };
    for service in cfg.mcp.values() {
        match &service.target {
            TargetConfig::Http { bearer, .. } => bearer.iter().for_each(&mut protect),
            TargetConfig::Stdio(cmd) => cmd.secrets.values().for_each(&mut protect),
        }
    }
    for preset in cfg.agents.values() {
        preset.command.secrets.values().for_each(&mut protect);
    }
    let mut services = BTreeMap::new();
    let mut presets = BTreeMap::new();
    for (spec, profile) in &mut specs {
        spec.home_exclusions.clone_from(&excluded);
        spec.registry_hosts.clone_from(&profile.registry_hosts);
        for id in &profile.mcp {
            if !services.contains_key(id) {
                let raw = cfg
                    .mcp
                    .get(id)
                    .with_context(|| format!("unknown MCP service '{id}'"))?;
                let service = roots
                    .service(raw)
                    .with_context(|| format!("MCP service '{id}'"))?;
                services.insert(id.clone(), Arc::new(service));
            }
            spec.services.insert(id.clone(), Arc::clone(&services[id]));
        }
        for id in &profile.agents {
            if !presets.contains_key(id) {
                let raw = cfg
                    .agents
                    .get(id)
                    .with_context(|| format!("unknown agent preset '{id}'"))?;
                let command = roots
                    .command(&raw.command)
                    .with_context(|| format!("agent preset '{id}'"))?;
                presets.insert(
                    id.clone(),
                    Arc::new(Preset {
                        adapter: raw.adapter,
                        command,
                        workspaces: raw.workspaces.clone(),
                    }),
                );
            }
            spec.presets.insert(id.clone(), Arc::clone(&presets[id]));
        }
    }
    Ok(specs.into_iter().map(|(spec, _)| spec).collect())
}

#[cfg(test)]
mod tests;
