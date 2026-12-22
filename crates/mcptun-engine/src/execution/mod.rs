pub(crate) mod command_output;
pub(crate) mod environment;
pub(crate) mod exec;
pub(crate) mod resources;
mod review;
pub(crate) mod session;

use crate::{Mount, ToolError, execution::environment::Environment};
use std::path::PathBuf;
use std::sync::Arc;

pub(crate) struct ExecutionBinding {
    pub workspace: Arc<mcptun_workspace::WorkspaceHandle>,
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
        let environment = Environment::resolve(&workspace)?;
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
        write_dirs: &[String],
    ) -> Result<mcptun_sandbox::PreparedCommand, ToolError> {
        if !write_dirs.is_empty()
            && (!mount.capabilities().edit || mount.execution.reviews.is_none())
        {
            return Err(ToolError::PermissionDenied(
                "write_dirs requires edit and an Agent started with --review-access".into(),
            ));
        }
        let project = self.workspace.approval_root();
        let reviewer = mount.execution.reviews.as_ref().map(|reviews| {
            Arc::new(review::ExecutionReview {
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
            })
        });
        let mut excluded = mount.execution.home_exclusions.clone();
        if let Some(paths) = mount.workspaces.state_paths.get() {
            excluded.push(paths.state.clone());
        }
        let root = mount.root_path().to_owned();
        let requested = write_dirs.to_vec();
        let saved = reviewer
            .as_ref()
            .filter(|_| mount.capabilities().edit)
            .map(|r| r.directories())
            .unwrap_or_default();
        let home = tokio::task::spawn_blocking(move || {
            mcptun_sandbox::HomeView::resolve(&root, excluded, &requested, &saved)
        })
        .await
        .map_err(|e| ToolError::Internal(e.to_string()))?
        .map_err(crate::isolation::sandbox_error)?;
        if let Some(review) = &reviewer {
            let directories = home
                .requests()
                .map(
                    |(directory, device, inode)| mcptun_protocol::AccessTarget::Directory {
                        directory,
                        device,
                        inode,
                    },
                )
                .collect::<Vec<_>>();
            for target in directories.iter().take(write_dirs.len()) {
                if !review.request(target.clone()).await {
                    return Err(ToolError::PermissionDenied("directory access denied or expired before launch; review the request in Dashboard".into()));
                }
            }
            // Another grant can be revoked while this launch waits for a decision.
            if !directories.iter().all(|target| review.approved(target)) {
                return Err(ToolError::PermissionDenied(
                    "directory authorization changed; retry the launch".into(),
                ));
            }
        }
        let verified = mount.verify_execution(&self.workspace).await?;
        self.environment.verify()?;
        let launch = self.environment.launch_environment(home);
        let mut network = mount.execution.network.clone();
        if let (Some(reviewer), mcptun_sandbox::NetworkPolicy::RegistryProxy(policy)) =
            (reviewer, &mut network)
        {
            *policy = policy.clone().with_reviewer(reviewer);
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
    home_exclusions: Vec<PathBuf>,
    pub(crate) sandbox: SandboxBackend,
    pub(crate) reviews: Option<Arc<review::Reviews>>,
    pub(crate) network: mcptun_sandbox::NetworkPolicy,
    pub(crate) resources: crate::execution::resources::WorkspacePool,
    exec_semaphore: Semaphore,
    pub(crate) sessions: session::SessionMap,
    session_reaper: std::sync::OnceLock<tokio::task::JoinHandle<()>>,
}

impl Mount {
    pub fn exclude_from_home(&mut self, paths: Vec<PathBuf>) {
        self.execution.home_exclusions = paths;
    }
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

    pub(crate) fn new(network: mcptun_sandbox::NetworkPolicy, sandbox: SandboxBackend) -> Self {
        Self {
            network,
            reviews: None,
            home_exclusions: Vec::new(),
            sandbox,
            resources: Default::default(),
            exec_semaphore: Semaphore::new(MAX_CONCURRENT_EXEC),
            sessions: Default::default(),
            session_reaper: std::sync::OnceLock::new(),
        }
    }
}
