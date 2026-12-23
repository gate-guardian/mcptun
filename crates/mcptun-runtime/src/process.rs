//! Controlled child-process launch, process-group reaping, and parent-death binding.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::{OnceLock, mpsc};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{
    Child as TokioChild, ChildStderr, ChildStdin, ChildStdout, Command as TokioCommand,
};
use tokio::runtime::Handle;

use crate::cancel::CancelFlag;
use crate::error::ToolError;
use crate::report::{AllowedExitCodes, Outcome};

const ALLOWED_PATH_PREFIXES: &[&str] = &[
    "/nix/store/",
    "/run/current-system/sw/bin",
    "/etc/profiles/per-user/",
    "/nix/var/nix/profiles/",
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
];

const FALLBACK_PATH_DIRS: &[&str] = &["/run/current-system/sw/bin", "/usr/bin", "/bin"];

fn kill_process_group(pgid: Option<i32>) {
    #[cfg(target_os = "linux")]
    if let Some(pgid) = pgid {
        unsafe {
            libc::killpg(pgid, libc::SIGKILL);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = pgid;
}

pub fn build_sanitized_path() -> OsString {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    if let Some(host_path) = std::env::var_os("PATH") {
        for entry in std::env::split_paths(&host_path) {
            let s = entry.to_string_lossy();
            if ALLOWED_PATH_PREFIXES.iter().any(|p| s.starts_with(p))
                && entry.exists()
                && seen.insert(entry.clone())
            {
                dirs.push(entry);
            }
        }
    }

    for fallback in FALLBACK_PATH_DIRS {
        let p = PathBuf::from(fallback);
        if p.exists() && seen.insert(p.clone()) {
            dirs.push(p);
        }
    }

    std::env::join_paths(dirs).unwrap_or_else(|_| OsString::from("/usr/bin:/bin"))
}

/// Arrange process-group cancellation and parent-death handling for host commands.
pub fn configure_child(cmd: &mut StdCommand, create_group: bool) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;

        let parent_pid = unsafe { libc::getpid() };
        unsafe {
            cmd.pre_exec(move || {
                if create_group && libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent_pid {
                    libc::_exit(127);
                }
                Ok(())
            });
        }
    }
}

struct SpawnRequest {
    cmd: StdCommand,
    handle: Handle,
    reply: mpsc::SyncSender<std::io::Result<TokioChild>>,
}

static SPAWNER: OnceLock<mpsc::Sender<SpawnRequest>> = OnceLock::new();

fn spawner() -> &'static mpsc::Sender<SpawnRequest> {
    SPAWNER.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<SpawnRequest>();
        std::thread::Builder::new()
            .name("mcptun-spawner".into())
            .spawn(move || {
                while let Ok(req) = rx.recv() {
                    let _guard = req.handle.enter();
                    let mut cmd = TokioCommand::from(req.cmd);
                    let _ = req.reply.send(cmd.spawn());
                }
            })
            .expect("failed to spawn mcptun process spawner thread");
        tx
    })
}

/// Spawn a `std::process::Command` on the persistent spawner thread so
/// `PR_SET_PDEATHSIG` and `--die-with-parent` never bind to ephemeral worker
/// threads, and wrap it as a `tokio::process::Child`.
pub fn spawn_tokio(cmd: StdCommand) -> std::io::Result<TokioChild> {
    let handle = Handle::try_current()
        .map_err(|_| std::io::Error::other("tokio runtime handle required to spawn child"))?;
    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
    spawner()
        .send(SpawnRequest {
            cmd,
            handle,
            reply: reply_tx,
        })
        .map_err(|_| std::io::Error::other("process spawner thread stopped"))?;
    reply_rx
        .recv()
        .map_err(|_| std::io::Error::other("process spawner dropped reply"))?
}

/// What ended waiting for a managed child process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildWait {
    Exited(Option<i32>),
    TimedOut,
    Cancelled,
}

impl ChildWait {
    pub fn outcome(self, allowed: &AllowedExitCodes) -> Outcome {
        match self {
            Self::Exited(Some(code)) => Outcome::exited(code, allowed),
            Self::Exited(None) => Outcome::Signaled,
            Self::TimedOut => Outcome::Timeout,
            Self::Cancelled => Outcome::Cancelled,
        }
    }
}

/// Owns a child's process group ID (when created with `setpgid(0, 0)`) and
/// terminates the entire group on drop or explicit termination.
#[derive(Debug)]
struct ProcessGroup(Option<i32>);

impl ProcessGroup {
    fn terminate(&mut self) {
        kill_process_group(self.0.take());
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        self.terminate();
    }
}

#[derive(Debug)]
pub struct ManagedChild {
    child: Option<TokioChild>,
    group: ProcessGroup,
    _scratch: Option<tempfile::TempDir>,
}

async fn drain_vec<R: AsyncRead + Unpin>(reader: Option<R>, sink: &std::sync::Mutex<Vec<u8>>) {
    let Some(mut reader) = reader else {
        return;
    };
    let mut buf = [0u8; 8192];
    while let Ok(n) = reader.read(&mut buf).await {
        if n == 0 {
            break;
        }
        if let Ok(mut out) = sink.lock() {
            out.extend_from_slice(&buf[..n]);
        }
    }
}

impl ManagedChild {
    pub fn from_child(child: TokioChild, has_process_group: bool) -> Self {
        let pgid = child
            .id()
            .filter(|_| has_process_group)
            .and_then(|id| i32::try_from(id).ok());
        Self {
            child: Some(child),
            group: ProcessGroup(pgid),
            _scratch: None,
        }
    }

    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.as_mut().and_then(|c| c.stdin.take())
    }

    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.as_mut().and_then(|c| c.stdout.take())
    }

    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.as_mut().and_then(|c| c.stderr.take())
    }
    pub fn id(&self) -> Option<u32> {
        self.child.as_ref().and_then(TokioChild::id)
    }
    pub fn is_running(&mut self) -> bool {
        if self
            .child
            .as_mut()
            .is_some_and(|child| matches!(child.try_wait(), Ok(None)))
        {
            return true;
        }
        self.group.terminate();
        false
    }
    pub async fn wait_with_output(mut self) -> std::io::Result<std::process::Output> {
        let stdout_reader = self.take_stdout();
        let stderr_reader = self.take_stderr();
        let out_buf = std::sync::Mutex::new(Vec::new());
        let err_buf = std::sync::Mutex::new(Vec::new());

        let status = {
            let streams = async {
                tokio::join!(
                    drain_vec(stdout_reader, &out_buf),
                    drain_vec(stderr_reader, &err_buf),
                );
            };
            let wait = self.wait();
            tokio::pin!(streams, wait);
            tokio::select! {
                _ = &mut streams => wait.await?,
                res = &mut wait => {
                    let status = res?;
                    let _ = tokio::time::timeout(Duration::from_millis(250), streams).await;
                    status
                }
            }
        };
        Ok(std::process::Output {
            status,
            stdout: out_buf.into_inner().unwrap_or_default(),
            stderr: err_buf.into_inner().unwrap_or_default(),
        })
    }
    pub async fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| std::io::Error::other("managed child already consumed"))?;
        let status = child.wait().await;
        // Reap any surviving process-group members even when the direct child exited normally.
        self.group.terminate();
        status
    }

    pub async fn wait_until(
        &mut self,
        deadline: Option<Instant>,
        cancel: Option<&CancelFlag>,
    ) -> std::io::Result<ChildWait> {
        let cancelled = async {
            match cancel {
                Some(flag) => flag.notified().await,
                None => std::future::pending::<()>().await,
            }
        };
        let sleep_deadline = async {
            match deadline {
                Some(d) => tokio::time::sleep_until(d.into()).await,
                None => std::future::pending::<()>().await,
            }
        };
        let Some(child) = self.child.as_mut() else {
            return Err(std::io::Error::other("managed child already consumed"));
        };
        let outcome = tokio::select! {
            biased;
            _ = cancelled => Ok(ChildWait::Cancelled),
            _ = sleep_deadline => Ok(ChildWait::TimedOut),
            res = child.wait() => res.map(|status| ChildWait::Exited(status.code())),
        };
        match &outcome {
            Ok(ChildWait::Exited(_)) => self.group.terminate(),
            Ok(ChildWait::TimedOut | ChildWait::Cancelled) | Err(_) => {
                self.terminate_and_reap().await;
            }
        }
        outcome
    }

    pub async fn terminate_and_reap(&mut self) {
        self.group.terminate();
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            if tokio::time::timeout(Duration::from_millis(500), child.wait())
                .await
                .is_err()
            {
                tokio::spawn(async move {
                    let _ = child.wait().await;
                });
            }
        }
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        self.group.terminate();
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomePolicy {
    Isolated,
    RealUserHome,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdioMode {
    Null,
    Piped,
    Inherit,
}

impl StdioMode {
    fn into_stdio(self) -> Stdio {
        match self {
            Self::Null => Stdio::null(),
            Self::Piped => Stdio::piped(),
            Self::Inherit => Stdio::inherit(),
        }
    }
}
#[derive(Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretSource {
    #[serde(rename = "env")]
    EnvVar(String),
    File(PathBuf),
}

impl fmt::Debug for SecretSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EnvVar(_) => f.write_str("EnvVar([REDACTED])"),
            Self::File(_) => f.write_str("File([REDACTED])"),
        }
    }
}

#[derive(Clone)]
pub struct ProcessSpec {
    pub program: OsString,
    pub args: Vec<OsString>,
    pub cwd: PathBuf,
    pub home: HomePolicy,
    pub extra_env: BTreeMap<String, OsString>,
    pub stdin: StdioMode,
    pub stdout: StdioMode,
    pub stderr: StdioMode,
    pub process_group: bool,
}

impl fmt::Debug for ProcessSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessSpec")
            .field("program", &self.program)
            .field("arg_count", &self.args.len())
            .field("cwd", &self.cwd)
            .field("home", &self.home)
            .field("extra_env_keys", &self.extra_env.keys().collect::<Vec<_>>())
            .field("process_group", &self.process_group)
            .finish()
    }
}
fn is_forbidden_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.starts_with("MCPTUN_") || upper == "CLOUDFLARED_TOKEN"
}

pub fn validate_env_name(name: &str) -> Result<(), ToolError> {
    if name.is_empty()
        || name.starts_with(|c: char| c.is_ascii_digit())
        || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return Err(ToolError::InvalidInput(
            "invalid environment variable name".into(),
        ));
    }
    if is_forbidden_env_name(name) || matches!(name, "PATH" | "HOME" | "TMPDIR") {
        return Err(ToolError::PermissionDenied(format!(
            "reserved environment variable '{name}'"
        )));
    }
    Ok(())
}

fn normalize_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    let mut stack = Vec::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => stack.push(comp),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(stack.last(), Some(Component::Normal(_))) {
                    stack.pop();
                }
            }
        }
    }
    let normalized: PathBuf = stack.iter().collect();

    // Canonicalize the deepest existing ancestor so symlinks like /tmp -> /private/tmp match.
    let mut existing = normalized.as_path();
    let mut tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            return normalized;
        };
        tail.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            return normalized;
        };
        existing = parent;
    }
    if let Ok(mut base) = fs::canonicalize(existing) {
        for part in tail.into_iter().rev() {
            base.push(part);
        }
        return base;
    }
    normalized
}
fn mcptun_state_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = std::env::var_os("MCPTUN_HOME").filter(|v| !v.is_empty()) {
        dirs.push(normalize_path(Path::new(&home)));
    }
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        dirs.push(normalize_path(&PathBuf::from(xdg).join("mcptun")));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        dirs.push(normalize_path(
            &PathBuf::from(home).join(".local/state/mcptun"),
        ));
    }
    dirs
}
pub fn validate_not_mcptun_credential(source: &SecretSource) -> Result<(), ToolError> {
    match source {
        SecretSource::EnvVar(name) => {
            if name.trim().is_empty() {
                return Err(ToolError::InvalidInput(
                    "secret env var name must not be empty".into(),
                ));
            }
            if is_forbidden_env_name(name) {
                return Err(ToolError::PermissionDenied(format!(
                    "refusing to expose mcptun credential environment variable '{name}'"
                )));
            }
            Ok(())
        }
        SecretSource::File(path) => {
            let is_admin_token_name = |p: &Path| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|name| name.starts_with("relay-admin.token"))
            };
            if is_admin_token_name(path) {
                return Err(ToolError::PermissionDenied(
                    "refusing to expose mcptun relay-admin.token file".into(),
                ));
            }
            let target = normalize_path(path);
            if is_admin_token_name(&target) {
                return Err(ToolError::PermissionDenied(
                    "refusing to expose mcptun relay-admin.token file".into(),
                ));
            }
            for state_dir in mcptun_state_dirs() {
                if target.starts_with(&state_dir) {
                    return Err(ToolError::PermissionDenied(
                        "refusing to expose secret inside mcptun state directory".into(),
                    ));
                }
            }
            Ok(())
        }
    }
}
/// Resolve once when binding a local identity. Launches reuse the signed snapshot.
pub fn resolve_secret(source: &SecretSource) -> Result<String, ToolError> {
    validate_not_mcptun_credential(source)?;
    let value = match source {
        SecretSource::EnvVar(name) => std::env::var(name).map_err(|_| {
            ToolError::InvalidInput("secret environment variable missing or not UTF-8".into())
        })?,
        SecretSource::File(path) => {
            let content = fs::read_to_string(path).map_err(|err| {
                ToolError::InvalidInput(format!("cannot read secret file: {}", err.kind()))
            })?;
            content.trim_end_matches(['\r', '\n']).to_owned()
        }
    };
    if value.is_empty() || value.contains('\0') {
        return Err(ToolError::InvalidInput(
            "empty secret or embedded NUL".into(),
        ));
    }
    Ok(value)
}

/// Spawn a controlled child process with a cleared environment, isolated temp dir,
/// per-process secret injection, and process-group/parent-death bindings.
pub fn spawn_managed(spec: &ProcessSpec) -> Result<ManagedChild, ToolError> {
    for key in spec.extra_env.keys() {
        validate_env_name(key)?;
    }

    let real_home = match spec.home {
        HomePolicy::RealUserHome => std::env::var_os("HOME"),
        HomePolicy::Isolated => None,
    };

    #[cfg(unix)]
    let scratch = {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new()
            .prefix("mcptun-proc-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?
    };
    #[cfg(not(unix))]
    let scratch = tempfile::Builder::new().prefix("mcptun-proc-").tempdir()?;

    let mut cmd = StdCommand::new(&spec.program);
    cmd.args(&spec.args);
    cmd.current_dir(&spec.cwd);
    cmd.env_clear();
    cmd.env("PATH", build_sanitized_path());
    cmd.env("LANG", "C.UTF-8");
    cmd.env("LC_ALL", "C.UTF-8");
    cmd.env("TMPDIR", scratch.path());
    match spec.home {
        HomePolicy::Isolated => {
            cmd.env("HOME", scratch.path());
        }
        HomePolicy::RealUserHome => {
            if let Some(home) = real_home {
                cmd.env("HOME", home);
            }
        }
    }
    for (k, v) in &spec.extra_env {
        cmd.env(k, v);
    }
    cmd.stdin(spec.stdin.into_stdio());
    cmd.stdout(spec.stdout.into_stdio());
    cmd.stderr(spec.stderr.into_stdio());

    configure_child(&mut cmd, spec.process_group);
    let child = spawn_tokio(cmd)?;
    let pgid = child
        .id()
        .filter(|_| spec.process_group)
        .and_then(|id| i32::try_from(id).ok());

    Ok(ManagedChild {
        child: Some(child),
        group: ProcessGroup(pgid),
        _scratch: Some(scratch),
    })
}

#[cfg(test)]
mod tests;
