use std::path::Path;
use std::sync::Arc;

use crate::{
    execution::ExecutionService,
    jobs::MountJobs,
    workspace::{StatePaths, WorkspaceStore},
};
use mcptun_protocol::{
    AdmissionClass, AdmissionRules, Capabilities, ExtensionGrants, ProbeResult, ToolDefinition,
    ToolOutcome,
};
use serde_json::Value;
use tokio::sync::{OnceCell, RwLock};

use crate::{CapabilityResolution, SandboxBackend, ToolError, isolation, registry, tools};
use mcptun_runtime::admission::{DeviceRuntime, MountQuotas};
use mcptun_runtime::cancel;
use mcptun_runtime::context::ExecutionContext;
use mcptun_workspace::WorkspaceRoot;

pub struct AdmittedCall {
    engine: Arc<Mount>,
    future: registry::ToolFuture,
}

impl AdmittedCall {
    pub async fn run(self) -> ToolOutcome {
        self.run_with_budget(mcptun_protocol::MAX_FRAME_BYTES).await
    }

    pub async fn run_with_budget(self, budget: usize) -> ToolOutcome {
        let result = match self.engine.check_root_live() {
            Ok(()) => self.future.await,
            Err(err) => Err(err),
        };
        if self.engine.is_root_replaced()
            && let Err(err) = self.engine.perform_root_replacement().await
        {
            return ToolError::Conflict(format!(
                "workspace root replaced; job history archive failed: {err}"
            ))
            .into_outcome();
        }
        let outcome = match result {
            Ok(report) => report.into_wire(),
            Err(err) => err.into_outcome(),
        };
        self.engine.tasks.outputs.fit(outcome, budget).await
    }
}

#[derive(Debug)]
pub(crate) struct MountLifecycle {
    pub(crate) root_cancel: cancel::CancelFlag,
    stopped: cancel::CancelFlag,
    pub(crate) writers: Arc<RwLock<()>>,
    root_replacement_done: OnceCell<()>,
}

#[derive(Debug)]
pub(crate) struct Extensions {
    pub(crate) agents: crate::harness::Agents,
    pub(crate) upstream: crate::upstream::Upstreams,
    extensions: ExtensionGrants,
}

#[derive(Debug)]
pub struct Mount {
    pub(crate) execution: ExecutionService,
    pub(crate) tasks: MountJobs,
    pub(crate) lifecycle: MountLifecycle,
    pub(crate) adapters: Extensions,
    pub(crate) workspaces: WorkspaceStore,
    capability_resolution: CapabilityResolution,
    #[cfg(test)]
    pub(crate) execution_checks: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    pub(crate) verification_delay: std::sync::Mutex<Option<std::time::Duration>>,
    registry: registry::ToolRegistry,
}

impl MountLifecycle {
    fn check_live(&self) -> Result<(), ToolError> {
        if self.stopped.is_cancelled() {
            return Err(ToolError::PermissionDenied(
                "workspace stopped; re-register workspace".into(),
            ));
        }
        if self.root_cancel.is_cancelled() {
            return Err(ToolError::Conflict(
                "workspace root was replaced; re-register workspace".into(),
            ));
        }
        Ok(())
    }
}
impl Extensions {
    async fn shutdown(&self) {
        self.agents.shutdown().await;
        self.upstream.shutdown().await;
    }
}
impl Mount {
    /// Deterministic policy for scheduler tests that only dispatch in-process tools.
    #[cfg(test)]
    pub(crate) fn for_tool_jobs(path: impl AsRef<Path>) -> Self {
        Self::open_with_sandbox(
            path,
            Capabilities::read_exec(),
            SandboxBackend::Bubblewrap {
                bwrap_bin: Default::default(),
            },
        )
        .unwrap()
    }

    pub fn open(
        path: impl AsRef<Path>,
        requested_capabilities: Capabilities,
    ) -> Result<Self, ToolError> {
        Self::open_with_sandbox(path, requested_capabilities, SandboxBackend::detect())
    }

    pub(crate) fn open_with_sandbox(
        path: impl AsRef<Path>,
        requested_capabilities: Capabilities,
        sandbox: SandboxBackend,
    ) -> Result<Self, ToolError> {
        Self::build(
            WorkspaceRoot::open(path).map_err(crate::workspace::tool_error)?,
            requested_capabilities,
            sandbox,
            None,
        )
    }

    pub fn open_collection(
        path: impl AsRef<Path>,
        capabilities: Capabilities,
        collection: crate::Collection,
    ) -> Result<Self, ToolError> {
        Self::build(
            WorkspaceRoot::open(path).map_err(crate::workspace::tool_error)?,
            capabilities,
            SandboxBackend::detect(),
            Some(collection),
        )
    }

    fn build(
        root: WorkspaceRoot,
        requested_capabilities: Capabilities,
        sandbox: SandboxBackend,
        collection: Option<crate::Collection>,
    ) -> Result<Self, ToolError> {
        let projects = mcptun_workspace::Projects::new(&root, collection)
            .map_err(crate::workspace::tool_error)?;
        let capability_resolution = if requested_capabilities.is_full_access() {
            if requested_capabilities != Capabilities::full_access() {
                return Err(ToolError::InvalidInput(
                    "full-access requires all capabilities".into(),
                ));
            }
            CapabilityResolution {
                requested: requested_capabilities,
                effective: requested_capabilities,
                restrictions: vec![],
            }
        } else if projects.is_collection() {
            isolation::resolve_capabilities_pure(
                requested_capabilities,
                &sandbox,
                &mcptun_sandbox::IsolationProbe::default(),
            )
        } else {
            isolation::resolve_startup_capabilities(requested_capabilities, &sandbox, root.root())
        };
        let mut registry = registry::ToolRegistry::new(capability_resolution.effective);
        tools::register_builtin_tools(&mut registry);
        let network =
            if capability_resolution.effective.net && !requested_capabilities.is_full_access() {
                mcptun_sandbox::NetworkPolicy::RegistryProxy(Default::default())
            } else {
                mcptun_sandbox::NetworkPolicy::Deny
            };
        Ok(Self {
            capability_resolution,
            #[cfg(test)]
            execution_checks: Default::default(),
            #[cfg(test)]
            verification_delay: Default::default(),
            registry,
            execution: ExecutionService::new(network, sandbox),
            tasks: MountJobs::new(),
            lifecycle: MountLifecycle {
                root_cancel: cancel::CancelFlag::new(),
                stopped: cancel::CancelFlag::new(),
                writers: Arc::new(RwLock::new(())),
                root_replacement_done: OnceCell::new(),
            },
            adapters: Extensions {
                agents: Default::default(),
                upstream: Default::default(),
                extensions: ExtensionGrants::default(),
            },
            workspaces: WorkspaceStore {
                projects,
                worktrees: Default::default(),
                state_paths: Default::default(),
            },
        })
    }

    /// Replace the default registry list for this mount with host-authorized destinations.
    pub fn with_registry_hosts(mut self, hosts: &[String]) -> Result<Self, ToolError> {
        if self.capabilities().is_full_access() || !self.capability_resolution.requested.net {
            return Err(ToolError::InvalidInput(
                "registry_hosts requires sandbox exec and net".into(),
            ));
        }
        let policy =
            mcptun_sandbox::network::RegistryPolicy::new(hosts).map_err(ToolError::InvalidInput)?;
        if self.capabilities().net {
            self.execution.network = mcptun_sandbox::NetworkPolicy::RegistryProxy(policy);
        }
        Ok(self)
    }

    /// Share device-wide admission quotas across mounts hosted by one Agent.
    #[must_use]
    pub fn with_runtime(mut self, runtime: Arc<DeviceRuntime>) -> Self {
        self.tasks.quotas = MountQuotas::new(runtime);
        self
    }

    /// Bind only after local authorization or a verified device handshake.
    pub fn bind_state_owner(&self, owner: &str) -> Result<(), ToolError> {
        self.bind_state_owner_at(&mcptun_runtime::state_home()?, owner)
    }

    pub fn bind_state_owner_at(&self, home: &Path, owner: &str) -> Result<(), ToolError> {
        use sha2::{Digest, Sha256};
        let home = std::path::absolute(home)?;
        let key = hex::encode(Sha256::digest(format!(
            "{owner}\0{}",
            self.root_fingerprint()
        )));
        if let Some(reviews) = &self.execution.reviews {
            reviews.bind(&home.join("network").join(format!("{key}.json")))?;
        }
        let paths = StatePaths {
            state: home.clone(),
            worktrees: home.join("worktrees").join(key),
        };
        if let Err(other) = self.workspaces.state_paths.set(paths)
            && self.workspaces.state_paths.get() != Some(&other)
        {
            return Err(ToolError::Conflict(
                "mount already bound to another state owner".into(),
            ));
        }
        Ok(())
    }

    pub fn with_extensions(
        mut self,
        grants: ExtensionGrants,
        providers: crate::harness::Providers,
        services: crate::upstream::Services,
    ) -> Result<Self, ToolError> {
        grants
            .validate()
            .map_err(|e| ToolError::InvalidInput(e.into()))?;
        if self.workspaces.projects.is_collection() && !grants.is_empty() {
            return Err(ToolError::InvalidInput(
                "extensions require a single project mount".into(),
            ));
        }
        if !self.adapters.extensions.is_empty() {
            return Err(ToolError::Conflict("mount extensions already bound".into()));
        }
        self.adapters.agents =
            crate::harness::Agents::bind(&grants, providers, self.capabilities().edit)?;
        self.adapters.upstream = crate::upstream::Upstreams::bind(&grants, services)?;
        if !grants.is_empty() {
            self.registry = registry::ToolRegistry::new(self.capabilities());
            self.registry.external = true;
            tools::register_builtin_tools(&mut self.registry);
        }
        if !grants.mcp.is_empty() {
            tools::mcp::register(&mut self.registry);
        }
        if !self.adapters.agents.providers.is_empty() {
            tools::subagent::register(&mut self.registry);
        }
        self.adapters.extensions = grants;
        Ok(self)
    }

    pub fn extensions(&self) -> &ExtensionGrants {
        &self.adapters.extensions
    }

    pub fn subagent_notice(&self) -> Option<String> {
        let providers: Vec<_> = self
            .adapters
            .agents
            .providers
            .keys()
            .map(String::as_str)
            .collect();
        (!providers.is_empty()).then(|| format!(
            "Subagent presets [{}] run outside the built-in sandbox and can modify the shared workspace.",
            providers.join(", ")
        ))
    }

    #[must_use]
    pub fn admission_rules(&self) -> AdmissionRules {
        self.registry.admission_rules()
    }

    #[must_use]
    pub fn sandbox_backend(&self) -> &SandboxBackend {
        &self.execution.sandbox
    }

    #[must_use]
    pub fn root_path(&self) -> &Path {
        self.workspaces.projects.mount_root().root()
    }

    #[must_use]
    pub fn root_fingerprint(&self) -> &str {
        self.workspaces.projects.fingerprint()
    }

    #[must_use]
    pub fn scope_id(&self) -> &str {
        self.tasks.receipts.scope_id()
    }

    #[must_use]
    pub fn capabilities(&self) -> Capabilities {
        self.capability_resolution.effective
    }

    #[must_use]
    pub fn capability_resolution(&self) -> &CapabilityResolution {
        &self.capability_resolution
    }

    #[must_use]
    pub fn tools(&self) -> Vec<ToolDefinition> {
        self.registry.definitions()
    }

    #[must_use]
    pub(crate) fn is_root_replaced(&self) -> bool {
        self.lifecycle.root_cancel.is_cancelled()
    }

    pub(crate) fn check_root_live(&self) -> Result<(), ToolError> {
        self.lifecycle.check_live()?;
        let result = self
            .workspaces
            .projects
            .mount_root()
            .verify_root()
            .map_err(crate::workspace::tool_error);
        if matches!(result, Err(ToolError::Conflict(_))) {
            self.tasks
                .jobs
                .stop_admissions_and_cancel("workspace root replaced");
            self.lifecycle.root_cancel.cancel();
        }
        result
    }

    pub(crate) async fn perform_root_replacement(&self) -> Result<(), ToolError> {
        self.lifecycle
            .root_replacement_done
            .get_or_try_init(|| async {
                self.execution.close_sessions().await;
                let _drained = self.lifecycle.writers.write().await;
                self.tasks.jobs.wait_for_active_runners().await;
                self.adapters.shutdown().await;
                self.tasks.jobs.archive_after_runners_exit().await
            })
            .await?;
        Ok(())
    }

    /// Close admission first on every mount, then drain them concurrently.
    pub fn stop(&self) {
        self.lifecycle.stopped.cancel();
        self.tasks
            .jobs
            .stop_admissions_and_cancel("workspace stopped");
    }

    pub async fn drain(&self) {
        self.tasks.jobs.wait_for_active_runners().await;
        let _drained = self.lifecycle.writers.write().await;
        self.execution.close_sessions().await;
        self.adapters.shutdown().await;
    }

    pub async fn call(self: &Arc<Self>, tool: &str, args: Value) -> ToolOutcome {
        match self.admit(tool, args, |_| {}) {
            Ok(call) => call.run().await,
            Err(err) => err.into_outcome(),
        }
    }

    /// Parsing, class selection and permit ownership are inseparable.
    pub fn admit(
        self: &Arc<Self>,
        tool: &str,
        args: Value,
        on_class: impl FnOnce(AdmissionClass),
    ) -> Result<AdmittedCall, ToolError> {
        if self.lifecycle.stopped.is_cancelled() {
            return Err(ToolError::PermissionDenied(
                "workspace stopped; re-register workspace".into(),
            ));
        }
        let parsed = self.registry.parse(self, tool, args)?;
        on_class(parsed.class);
        let mut ctx = ExecutionContext::top_level(self.lifecycle.root_cancel.clone());
        ctx.admission = Some(self.tasks.quotas.try_admit(parsed.class)?);
        Ok(AdmittedCall {
            engine: Arc::clone(self),
            future: (parsed.start)(ctx),
        })
    }

    /// Performs a safe read-only workspace check without invoking any tool or
    /// revealing filenames or host paths.
    pub async fn probe(&self) -> ProbeResult {
        match self.check_root_live() {
            Ok(()) => ProbeResult::Ok {
                sandbox: if self.capabilities().is_full_access() {
                    "full-access (host)".into()
                } else {
                    self.execution.sandbox.summary()
                },
            },
            Err(err) => {
                let message = match err {
                    ToolError::Conflict(_) => match self.perform_root_replacement().await {
                        Ok(()) => {
                            "workspace root directory was replaced; re-register workspace".into()
                        }
                        Err(_) => {
                            "workspace root directory was replaced; job history archive failed"
                                .into()
                        }
                    },
                    ToolError::InvalidInput(_) => {
                        "workspace root path is not a valid directory".into()
                    }
                    ToolError::PermissionDenied(_) => {
                        "workspace root directory permission denied".into()
                    }
                    ToolError::Io(io_err) => {
                        format!("workspace root check failed ({})", io_err.kind())
                    }
                    ToolError::Internal(_) => {
                        "workspace root check encountered an internal error".into()
                    }
                    ToolError::Busy(msg) => format!("workspace root check is busy: {msg}"),
                };
                ProbeResult::Err { message }
            }
        }
    }
}

#[cfg(test)]
mod tests;
