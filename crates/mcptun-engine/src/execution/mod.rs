pub(crate) mod command_output;
pub(crate) mod environment;
pub(crate) mod exec;
pub(crate) mod resources;
mod review;
pub(crate) mod session;

use crate::{Mount, ToolError, execution::environment::Environment};
use std::path::PathBuf;
use std::sync::Arc;

pub(crate) enum Launch<'a> {
    Command(Option<&'a str>),
    Session(&'a str),
}

pub(crate) struct ExecutionBinding {
    pub workspace: Arc<mcptun_workspace::WorkspaceHandle>,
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
        Ok(Self { workspace, cwd })
    }

    pub async fn prepare(
        &self,
        mount: &Mount,
        program: &str,
        argv: &[String],
        launch: Launch<'_>,
        read_dirs: &[String],
        write_dirs: &[String],
    ) -> Result<mcptun_sandbox::PreparedCommand, ToolError> {
        let caps = mount.capabilities();
        let environment = Environment::resolve(&self.workspace)?;
        let execution = match launch {
            Launch::Command(job_id) => job_id,
            Launch::Session(id) => Some(id),
        };
        let requested_program = program;
        let wrapped;
        let (program, argv) = if environment == Environment::System {
            (program, argv)
        } else {
            wrapped = environment.wrap(
                self.workspace.root.root(),
                program,
                argv,
                matches!(launch, Launch::Session(_)),
            )?;
            ("bash", wrapped.as_slice())
        };
        if caps.is_full_access() {
            if !read_dirs.is_empty() || !write_dirs.is_empty() {
                return Err(ToolError::InvalidInput(
                    "omit directory requests in full-access mode".into(),
                ));
            }
            mount.verify_execution(&self.workspace).await?;
            let mut cmd = std::process::Command::new(program);
            cmd.current_dir(&self.cwd)
                .args(argv)
                .env_clear()
                .env("PATH", mcptun_runtime::process::build_sanitized_path())
                .env(
                    "HOME",
                    std::env::var_os("HOME")
                        .ok_or_else(|| ToolError::Internal("missing HOME".into()))?,
                );
            mcptun_runtime::process::configure_child(&mut cmd, true);
            return Ok(mcptun_sandbox::PreparedCommand {
                cmd,
                resources: Default::default(),
                git: None,
                home_grants: Default::default(),
            });
        }
        if !write_dirs.is_empty() && !caps.edit {
            return Err(ToolError::PermissionDenied(
                "write_dirs requires edit".into(),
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
                program: requested_program.chars().take(128).collect(),
            })
        });
        let mut excluded = mount.execution.home_exclusions.clone();
        if let Some(paths) = mount.workspaces.state_paths.get() {
            excluded.push(paths.state.clone());
        }
        let root = mount.root_path().to_owned();
        let reads = read_dirs.to_vec();
        let writes = write_dirs.to_vec();
        let rules = mount.execution.review_dirs.clone();
        let saved = reviewer
            .as_ref()
            .map(|r| r.directories())
            .unwrap_or_default();
        let home = tokio::task::spawn_blocking(move || {
            mcptun_sandbox::HomeView::resolve(
                &root, excluded, &rules, caps.edit, &reads, &writes, &saved,
            )
        })
        .await
        .map_err(|e| ToolError::Internal(e.to_string()))?
        .map_err(crate::isolation::sandbox_error)?;
        if !home.grants().is_empty() {
            let review = reviewer.as_ref().ok_or_else(|| {
                ToolError::PermissionDenied(
                    "restricted directory requires join --review-access".into(),
                )
            })?;
            let targets = home
                .grants()
                .iter()
                .map(|g| mcptun_protocol::AccessTarget::Directory {
                    directory: g.name.clone(),
                    device: g.device,
                    inode: g.inode,
                    writable: g.writable,
                })
                .collect::<Vec<_>>();
            for (g, target) in home.grants().iter().zip(&targets) {
                if (read_dirs.contains(&g.name) || write_dirs.contains(&g.name))
                    && !review.request(target.clone()).await
                {
                    return Err(ToolError::PermissionDenied(format!(
                        "access to {} denied or expired; review in Dashboard",
                        g.name
                    )));
                }
            }
            if !targets.iter().all(|target| review.approved(target)) {
                return Err(ToolError::PermissionDenied(
                    "directory authorization changed; retry the launch".into(),
                ));
            }
        }
        let verified = mount
            .verify_execution(&self.workspace)
            .await?
            .ok_or_else(|| ToolError::Internal("expected sandbox verification".into()))?;
        let launch = environment.launch_environment(home, mount.execution.nix_socket.clone());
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
    nix_socket: Option<PathBuf>,
    home_exclusions: Vec<PathBuf>,
    review_dirs: Vec<PathBuf>,
    pub(crate) sandbox: SandboxBackend,
    pub(crate) reviews: Option<Arc<review::Reviews>>,
    pub(crate) network: mcptun_sandbox::NetworkPolicy,
    pub(crate) resources: crate::execution::resources::WorkspacePool,
    exec_semaphore: Semaphore,
    pub(crate) sessions: session::SessionMap,
    session_slots: Arc<Semaphore>,
    session_reaper: std::sync::OnceLock<tokio::task::JoinHandle<()>>,
}

impl Mount {
    pub fn configure_home(
        &mut self,
        paths: Vec<PathBuf>,
        rules: &[String],
    ) -> Result<(), ToolError> {
        let mut dirs = rules
            .iter()
            .map(|s| mcptun_sandbox::review_path(s).map_err(crate::isolation::sandbox_error))
            .collect::<Result<Vec<_>, _>>()?;
        dirs.sort();
        dirs.dedup();
        self.execution.review_dirs = dirs;
        self.execution.home_exclusions = paths;
        Ok(())
    }

    pub fn authorization_fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        if !self.capabilities().exec {
            return self.root_fingerprint().into();
        }
        let mut h = Sha256::new();
        h.update(b"execution-project-env-v1");
        h.update(self.root_fingerprint());
        h.update(self.capabilities().mode_label());
        h.update([u8::from(self.execution.reviews.is_some())]);
        if !self.capabilities().is_full_access()
            && let Some(socket) = &self.execution.nix_socket
        {
            h.update(b"nix-daemon\0");
            h.update(socket.as_os_str().as_encoded_bytes());
        }
        let mut exclusions = self.execution.home_exclusions.clone();
        exclusions.sort();
        for path in &exclusions {
            h.update([0]);
            h.update(path.as_os_str().as_encoded_bytes());
        }
        h.update([0, 0]);
        for path in &self.execution.review_dirs {
            h.update([0]);
            h.update(path.as_os_str().as_encoded_bytes());
        }
        hex::encode(h.finalize())
    }

    pub(crate) fn backend_name(&self) -> &'static str {
        if self.capabilities().is_full_access() {
            "full-access"
        } else {
            self.execution.sandbox.short_name()
        }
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
            nix_socket: std::env::var_os("MCPTUN_NIX_SOCKET").map(PathBuf::from),
            home_exclusions: Vec::new(),
            review_dirs: Vec::new(),
            sandbox,
            resources: Default::default(),
            exec_semaphore: Semaphore::new(MAX_CONCURRENT_EXEC),
            sessions: Default::default(),
            session_slots: Arc::new(Semaphore::new(session::MAX_SESSIONS)),
            session_reaper: std::sync::OnceLock::new(),
        }
    }
}
