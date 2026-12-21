use std::path::Path;
use std::sync::Arc;

use mcptun_protocol::{
    AdmissionClass, AdmissionRules, Capabilities, ExtensionGrants, ProbeResult, ToolDefinition,
    ToolOutcome,
};
use mcptun_runtime::artifact::ArtifactStore;
use serde_json::Value;
use tokio::sync::{OnceCell, RwLock, Semaphore};

use crate::runtime::admission::{DeviceRuntime, MountQuotas};
use crate::runtime::context::ExecutionContext;
use crate::runtime::{cancel, jobs, receipts, session};
use crate::workspace::WorkspaceRoot;
use crate::{CapabilityResolution, SandboxBackend, ToolError, registry, sandbox, tools};

const MAX_CONCURRENT_EXEC: usize = 4;

pub struct AdmittedCall {
    engine: Arc<WorkspaceEngine>,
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
        self.engine.artifacts.fit(outcome, budget).await
    }
}

#[derive(Debug)]
pub struct WorkspaceEngine {
    pub(crate) root: WorkspaceRoot,
    capability_resolution: CapabilityResolution,
    extensions: ExtensionGrants,
    pub(crate) agents: crate::harness::Agents,
    pub(crate) upstream: crate::upstream::Upstreams,
    pub(crate) worktrees: tools::worktrees::managed::Store,
    pub(crate) sandbox: SandboxBackend,
    pub(crate) scan_budget: sandbox::scan::SensitiveScanBudget,
    pub(crate) scan_cache: Arc<sandbox::watch::SensitiveScanCache>,
    #[cfg(test)]
    pub(crate) execution_checks: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    pub(crate) scan_hook: std::sync::Mutex<Option<sandbox::TestScanHook>>,
    pub(crate) registry: registry::ToolRegistry,
    pub(crate) quotas: MountQuotas,
    pub(crate) exec_semaphore: Arc<Semaphore>,
    /// Serializes change_files transactions so a batch cannot interleave its
    /// validate+commit phases with another transaction on the same workspace.
    pub(crate) edit_lock: Arc<std::sync::Mutex<()>>,
    /// Live run_command sessions.
    pub(crate) sessions: session::SessionMap,
    /// Started on first session; sweeps idle shells.
    pub(crate) session_reaper: std::sync::OnceLock<tokio::task::JoinHandle<()>>,
    /// Background job table + runner state.
    pub(crate) jobs: Arc<jobs::Jobs>,
    /// Independent in-memory idempotency and receipt store for `request_key`.
    pub(crate) receipts: Arc<receipts::ReceiptStore>,
    pub(crate) artifacts: Arc<ArtifactStore>,
    /// Cooperative cancel signal fired immediately when root replacement is detected.
    pub(crate) root_cancel: cancel::CancelFlag,
    stopped: cancel::CancelFlag,
    pub(crate) writers: Arc<RwLock<()>>,
    /// Serializes one-shot session/job teardown and atomic job history archiving.
    root_replacement_done: OnceCell<()>,
}

impl WorkspaceEngine {
    /// Deterministic policy for scheduler tests that only dispatch in-process tools.
    #[cfg(test)]
    pub(crate) fn for_tool_jobs(path: impl AsRef<Path>) -> Self {
        Self::open_with_sandbox_and_budget(
            path,
            Capabilities::read_exec(),
            SandboxBackend::Bubblewrap {
                bwrap_bin: Default::default(),
                net_isolated: true,
            },
            Default::default(),
        )
        .unwrap()
    }

    pub fn open(
        path: impl AsRef<Path>,
        requested_capabilities: Capabilities,
    ) -> Result<Self, ToolError> {
        Self::open_with_sandbox_and_budget(
            path,
            requested_capabilities,
            SandboxBackend::detect(),
            sandbox::scan::SensitiveScanBudget::default(),
        )
    }

    pub(crate) fn open_with_sandbox_and_budget(
        path: impl AsRef<Path>,
        requested_capabilities: Capabilities,
        sandbox: SandboxBackend,
        scan_budget: sandbox::scan::SensitiveScanBudget,
    ) -> Result<Self, ToolError> {
        let root = WorkspaceRoot::open(path)?;
        let capability_resolution = sandbox::resolve_startup_capabilities(
            requested_capabilities,
            &sandbox,
            root.root(),
            &scan_budget,
        );
        let mut registry = registry::ToolRegistry::new(capability_resolution.effective);
        tools::register_builtin_tools(&mut registry);
        let scope_id = format!("scope_{}", uuid::Uuid::new_v4().simple());
        Ok(Self {
            root,
            capability_resolution,
            extensions: ExtensionGrants::default(),
            agents: Default::default(),
            upstream: Default::default(),
            worktrees: Default::default(),
            sandbox,
            scan_budget,
            scan_cache: Arc::new(sandbox::watch::SensitiveScanCache::new()),
            #[cfg(test)]
            execution_checks: Default::default(),
            #[cfg(test)]
            scan_hook: Default::default(),
            registry,
            quotas: MountQuotas::new(Arc::new(DeviceRuntime::new())),
            exec_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_EXEC)),
            edit_lock: Arc::new(std::sync::Mutex::new(())),
            sessions: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            session_reaper: std::sync::OnceLock::new(),
            jobs: Arc::new(jobs::Jobs::new()),
            receipts: Arc::new(receipts::ReceiptStore::new(scope_id)),
            artifacts: Arc::new(ArtifactStore::default()),
            root_cancel: cancel::CancelFlag::new(),
            stopped: cancel::CancelFlag::new(),
            writers: Arc::new(RwLock::new(())),
            root_replacement_done: OnceCell::new(),
        })
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_receipt_limits(
        mut self,
        max_terminal: usize,
        ttl: std::time::Duration,
    ) -> Self {
        self.receipts = Arc::new(receipts::ReceiptStore::with_limits(
            self.receipts.scope_id().to_string(),
            max_terminal,
            ttl,
        ));
        self
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_job_retention(mut self, max_retained: usize) -> Self {
        self.jobs = Arc::new(jobs::Jobs::with_max_retained(max_retained));
        self
    }

    /// Enable job persistence under `<state_dir>/jobs/<sanitized_workspace_id>-<canonical_path_hash>/`:
    /// Snapshots are written at admission and completion. Unfinished jobs
    /// are marked unknown on the next boot.
    pub fn with_state_dir(
        mut self,
        state_dir: impl AsRef<Path>,
        workspace_id: &str,
    ) -> Result<Self, ToolError> {
        self.worktrees
            .bind(state_dir.as_ref(), workspace_id, self.root_fingerprint())?;
        let jobs = jobs::Jobs::open_dir(
            state_dir
                .as_ref()
                .join("jobs")
                .join(self.root.job_namespace(workspace_id)),
        )?;
        self.jobs = Arc::new(jobs);
        Ok(self)
    }

    /// A persisted scope may only be supplied after verifying its local authorization binding.
    pub fn with_scoped_state_dir(
        mut self,
        home: &Path,
        workspace_id: &str,
        restored_scope: Option<&str>,
    ) -> Result<Self, ToolError> {
        if let Some(id) = restored_scope {
            self.receipts = Arc::new(receipts::ReceiptStore::new(id.to_owned()));
        }
        self.jobs = Arc::new(jobs::Jobs::open_scoped(
            &home.join("scopes"),
            self.scope_id(),
            &self.root.job_namespace(workspace_id),
            restored_scope.is_some(),
        )?);
        Ok(self)
    }

    /// Run only after every mount in a successful registration holds its lease.
    pub fn reclaim_inactive_histories(home: &Path) -> Result<(), ToolError> {
        jobs::scopes::sweep(&home.join("scopes"))?;
        Ok(())
    }

    /// Share device-wide admission quotas across mounts hosted by one Agent.
    #[must_use]
    pub fn with_runtime(mut self, runtime: Arc<DeviceRuntime>) -> Self {
        self.quotas = MountQuotas::new(runtime);
        self
    }

    /// Bind only after local authorization or a verified device handshake.
    pub fn bind_worktree_owner(&self, owner: &str) -> Result<(), ToolError> {
        self.bind_worktree_owner_at(&mcptun_runtime::state_home()?, owner)
    }

    pub fn bind_worktree_owner_at(&self, home: &Path, owner: &str) -> Result<(), ToolError> {
        if self.capabilities().edit
            && self.extensions.agents.values().any(|preset| {
                preset
                    .workspaces
                    .contains(&mcptun_protocol::WorkspaceMode::Worktree)
            })
        {
            self.worktrees.bind(home, owner, self.root_fingerprint())?;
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
        if !self.extensions.is_empty() {
            return Err(ToolError::Conflict("mount extensions already bound".into()));
        }
        self.agents = crate::harness::Agents::bind(&grants, providers, self.capabilities().edit)?;
        self.upstream = crate::upstream::Upstreams::bind(&grants, services)?;
        if !grants.mcp.is_empty() {
            tools::mcp::register(&mut self.registry);
        }
        if !self.agents.providers.is_empty() {
            tools::subagent::register(&mut self.registry);
        }
        self.extensions = grants;
        Ok(self)
    }

    pub fn extensions(&self) -> &ExtensionGrants {
        &self.extensions
    }

    pub fn subagent_notice(&self) -> Option<String> {
        let providers: Vec<_> = self.agents.providers.keys().map(String::as_str).collect();
        (!providers.is_empty()).then(|| format!(
            "Subagent presets [{}] run outside the built-in sandbox and can modify the shared workspace.",
            providers.join(", ")
        ))
    }

    pub(crate) fn jobs_access(&self) -> tools::jobs::JobsAccess {
        tools::jobs::JobsAccess::new(&self.capabilities(), !self.extensions.is_empty())
    }

    #[must_use]
    pub fn admission_rules(&self) -> AdmissionRules {
        let mut rules = self.registry.admission_rules();
        if let Some(actions) = rules.0.get_mut("jobs") {
            actions.retain(|name, _| self.jobs_access().check(name).is_ok());
        }
        rules
    }

    #[must_use]
    pub fn sandbox_backend(&self) -> &SandboxBackend {
        &self.sandbox
    }

    #[must_use]
    pub fn root_path(&self) -> &Path {
        self.root.root()
    }

    #[must_use]
    pub fn root_fingerprint(&self) -> &str {
        self.root.root_fingerprint()
    }

    #[must_use]
    pub fn scope_id(&self) -> &str {
        self.receipts.scope_id()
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
        let mut tools = self.registry.definitions();
        if let Some(jobs) = tools.iter_mut().find(|tool| tool.name == "jobs") {
            self.jobs_access().configure(jobs);
        }
        tools
    }

    #[must_use]
    pub(crate) fn is_root_replaced(&self) -> bool {
        self.root_cancel.is_cancelled()
    }

    pub(crate) fn check_root_live(&self) -> Result<(), ToolError> {
        if self.stopped.is_cancelled() {
            return Err(ToolError::PermissionDenied(
                "workspace stopped; re-register workspace".into(),
            ));
        }
        if self.is_root_replaced() {
            return Err(ToolError::Conflict(
                "workspace root was replaced; re-register workspace".into(),
            ));
        }
        let result = self.root.verify_root();
        if matches!(result, Err(ToolError::Conflict(_))) {
            self.jobs
                .stop_admissions_and_cancel("workspace root replaced");
            self.root_cancel.cancel();
        }
        result
    }

    pub(crate) async fn perform_root_replacement(&self) -> Result<(), ToolError> {
        self.root_replacement_done
            .get_or_try_init(|| async {
                session::terminate_all(&self.sessions).await;
                let _drained = self.writers.write().await;
                self.jobs.wait_for_active_runners().await;
                self.agents.shutdown().await;
                self.upstream.shutdown().await;
                self.jobs.archive_after_runners_exit().await
            })
            .await?;
        Ok(())
    }

    /// Close admission first on every mount, then drain them concurrently.
    pub fn stop(&self) {
        self.stopped.cancel();
        self.jobs.stop_admissions_and_cancel("workspace stopped");
    }

    pub async fn drain(&self) {
        self.jobs.wait_for_active_runners().await;
        let _drained = self.writers.write().await;
        session::terminate_all(&self.sessions).await;
        self.agents.shutdown().await;
        self.upstream.shutdown().await;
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
        if self.stopped.is_cancelled() {
            return Err(ToolError::PermissionDenied(
                "workspace stopped; re-register workspace".into(),
            ));
        }
        let (parsed, _) = self.registry.parse(self, tool, args, false)?;
        on_class(parsed.class);
        let mut ctx = ExecutionContext::top_level(self.root_cancel.clone());
        ctx.admission = Some(self.quotas.try_admit(parsed.class)?);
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
                sandbox: self.sandbox.summary(),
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
