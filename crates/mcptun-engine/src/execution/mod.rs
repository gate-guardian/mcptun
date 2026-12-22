pub(crate) mod command_output;
pub(crate) mod environment;
pub(crate) mod exec;
pub(crate) mod resources;
mod review;
pub(crate) mod session;

use crate::{
    Mount, ToolError, execution::environment::Environment, execution::resources::Workspace,
};
use std::path::PathBuf;
use std::sync::Arc;

pub(crate) struct ExecutionBinding {
    pub workspace: Arc<Workspace>,
    pub environment: Environment,
    pub cwd: PathBuf,
}
impl ExecutionBinding {
    pub fn resolve(mount: &Mount, cwd: Option<&str>) -> Result<Self, ToolError> {
        let (workspace, relative) = mount.target(cwd.unwrap_or("."))?;
        let cwd = workspace
            .root
            .resolve_existing(&relative)
            .map_err(crate::workspace::tool_error)?;
        workspace
            .root
            .open_dir(&cwd)
            .map_err(crate::workspace::tool_error)?;
        let environment = workspace.environment()?;
        Ok(Self {
            workspace,
            environment,
            cwd,
        })
    }

    pub async fn prepare(
        &self,
        mount: &Mount,
        program: &str,
        argv: &[String],
        execution: Option<&str>,
    ) -> Result<mcptun_sandbox::PreparedCommand, ToolError> {
        let verified = mount.verify_execution(&self.workspace, None).await?;
        self.environment.verify()?;
        let home = mount.execution.private_home(
            &self.workspace,
            mount.workspaces.state_paths.get(),
            mount.root_path(),
        )?;
        let launch = self.environment.launch_environment(home);
        let mut network = mount.execution.network.clone();
        if let (Some(reviews), mcptun_sandbox::NetworkPolicy::RegistryProxy(policy)) =
            (&mount.execution.reviews, &mut network)
        {
            let project = self.workspace.approval_root();
            let reviewer = review::ExecutionReview {
                reviews: reviews.clone(),
                project: project
                    .root()
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                fingerprint: project.root_fingerprint().into(),
                execution: execution
                    .map(str::to_owned)
                    .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
                program: program.chars().take(128).collect(),
            };
            *policy = policy.clone().with_reviewer(Arc::new(reviewer));
        }
        mcptun_sandbox::SandboxPlan {
            filesystem: verified,
            network,
            environment: launch,
        }
        .prepare(&self.cwd, program, argv)
        .map_err(crate::isolation::sandbox_error)
    }
}
use crate::SandboxBackend;
use tokio::sync::Semaphore;
const MAX_CONCURRENT_EXEC: usize = 4;

#[derive(Debug)]
pub(crate) struct ExecutionService {
    pub(crate) sandbox: SandboxBackend,
    pub(crate) reviews: Option<Arc<review::Reviews>>,
    pub(crate) network: mcptun_sandbox::NetworkPolicy,
    pub(crate) scan_budget: mcptun_sandbox::scan::SensitiveScanBudget,
    pub(crate) resources: crate::execution::resources::WorkspacePool,
    temporary_homes: std::sync::OnceLock<tempfile::TempDir>,
    exec_semaphore: Semaphore,
    pub(crate) sessions: session::SessionMap,
    session_reaper: std::sync::OnceLock<tokio::task::JoinHandle<()>>,
}

impl ExecutionService {
    pub(crate) fn start_reaper(&self) {
        self.session_reaper
            .get_or_init(|| session::spawn_idle_reaper(self.sessions.clone()));
    }

    pub(crate) async fn close_sessions(&self) {
        session::terminate_all(&self.sessions).await;
        if let Some(reaper) = self.session_reaper.get() {
            reaper.abort();
        }
    }

    pub(crate) fn new(
        network: mcptun_sandbox::NetworkPolicy,
        sandbox: SandboxBackend,
        scan_budget: mcptun_sandbox::scan::SensitiveScanBudget,
    ) -> Self {
        Self {
            network,
            reviews: None,
            sandbox,
            scan_budget,
            resources: Default::default(),
            temporary_homes: Default::default(),
            exec_semaphore: Semaphore::new(MAX_CONCURRENT_EXEC),
            sessions: Default::default(),
            session_reaper: std::sync::OnceLock::new(),
        }
    }

    fn private_home(
        &self,
        workspace: &Workspace,
        paths: Option<&crate::workspace::StatePaths>,
        root: &std::path::Path,
    ) -> Result<std::path::PathBuf, ToolError> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        let dir = if let Some(tree) = &workspace.checkout {
            tree.state()
                .verify_root()
                .map_err(crate::workspace::tool_error)?;
            tree.state().root().join("home")
        } else {
            let base = if let Some(paths) = paths {
                paths.homes.as_path()
            } else {
                // Embedded mounts without a durable owner live only for this instance.
                if self.temporary_homes.get().is_none() {
                    let _ = self.temporary_homes.set(tempfile::tempdir()?);
                }
                self.temporary_homes.get().unwrap().path()
            };
            base.join(workspace.root.root_fingerprint())
        };
        let denied = || {
            ToolError::PermissionDenied(
                "use a private state directory outside the workspace for sandbox HOME".into(),
            )
        };
        let ancestor = dir.ancestors().find(|p| p.exists()).ok_or_else(denied)?;
        if ancestor.canonicalize()? != ancestor || dir.starts_with(root) {
            return Err(denied());
        }
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        let meta = dir.symlink_metadata()?;
        if !meta.is_dir() || meta.mode() & 0o077 != 0 || dir.canonicalize()? != dir {
            return Err(denied());
        }
        Ok(dir)
    }
}
