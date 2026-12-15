use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;

use mcptun_protocol::Capabilities;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

use crate::boundary::{ToolError, WorkspaceRoot, ensure_directory, ensure_regular_file};

const DEFAULT_TIMEOUT_MS: u64 = 15_000;
const MIN_TIMEOUT_MS: u64 = 100;
const MAX_TIMEOUT_MS: u64 = 60_000;
const MAX_STREAM_BYTES: usize = 48 * 1024;
const MAX_SENSITIVE_MASK_FILES: usize = 64;
const MAX_SENSITIVE_SCAN_DEPTH: usize = 6;
const MAX_SENSITIVE_SCAN_DIRS: usize = 2000;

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

const READ_ONLY_SYSTEM_DIRS: &[&str] = &[
    "/usr",
    "/bin",
    "/lib",
    "/lib64",
    "/nix/store",
    "/run/current-system",
    "/etc/static",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/profiles",
    "/nix/var/nix/profiles",
];

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "tier", rename_all = "snake_case")]
pub enum SandboxBackend {
    Bubblewrap {
        bwrap_bin: PathBuf,
    },
    Landlock {
        abi: i32,
        tcp_isolated: bool,
        scoped_ipc: bool,
    },
    Unavailable {
        reason: String,
    },
}

#[derive(Debug, Deserialize)]
pub struct ExecArgs {
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct ExecOutput {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub backend: &'static str,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

impl SandboxBackend {
    /// Detects and caches the strongest working sandbox backend on this host.
    #[must_use]
    pub fn detect() -> Self {
        static DETECTED: OnceLock<SandboxBackend> = OnceLock::new();
        DETECTED.get_or_init(detect_uncached).clone()
    }

    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::Bubblewrap { bwrap_bin } => {
                format!("Tier 1: Bubblewrap ({})", bwrap_bin.display())
            }
            Self::Landlock {
                abi,
                tcp_isolated,
                scoped_ipc,
            } => format!(
                "Tier 2: Landlock ABI v{abi} (read-only exec; tcp_isolated={tcp_isolated}, scoped_ipc={scoped_ipc})"
            ),
            Self::Unavailable { reason } => format!("Unavailable ({reason})"),
        }
    }
}

fn detect_uncached() -> SandboxBackend {
    let mut bwrap_probe_err: Option<String> = None;
    if let Some(bwrap_bin) = find_bwrap_binary() {
        let probe = std::process::Command::new(&bwrap_bin)
            .args([
                "--unshare-all",
                "--die-with-parent",
                "--tmpfs",
                "/",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--ro-bind-try",
                "/bin",
                "/bin",
                "--ro-bind-try",
                "/usr",
                "/usr",
                "--ro-bind-try",
                "/lib",
                "/lib",
                "--ro-bind-try",
                "/lib64",
                "/lib64",
                "--ro-bind-try",
                "/nix/store",
                "/nix/store",
                "--ro-bind-try",
                "/run/current-system",
                "/run/current-system",
                "--",
                "/bin/sh",
                "-c",
                ":",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        match probe {
            Ok(status) if status.success() => {
                return SandboxBackend::Bubblewrap { bwrap_bin };
            }
            Ok(status) => {
                bwrap_probe_err = Some(format!(
                    "bwrap smoke probe exited with code {}",
                    status.code().unwrap_or(-1)
                ));
            }
            Err(err) => {
                bwrap_probe_err = Some(format!("failed to execute bwrap probe: {err}"));
            }
        }
    }

    if let Some(abi) = crate::doctor::probe_landlock_abi() {
        return SandboxBackend::Landlock {
            abi,
            tcp_isolated: abi >= 4,
            scoped_ipc: abi >= 6,
        };
    }

    let reason = match bwrap_probe_err {
        Some(err) => format!("{err}; Landlock LSM unavailable"),
        None => "neither bubblewrap (bwrap) nor Landlock LSM is available".to_string(),
    };
    SandboxBackend::Unavailable { reason }
}

fn find_bwrap_binary() -> Option<PathBuf> {
    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            let candidate = dir.join("bwrap");
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }

    let mut fallbacks = Vec::new();
    if let Ok(user) = std::env::var("USER")
        && !user.is_empty()
    {
        fallbacks.push(PathBuf::from(format!(
            "/etc/profiles/per-user/{user}/bin/bwrap"
        )));
    }
    fallbacks.push(PathBuf::from("/run/current-system/sw/bin/bwrap"));
    fallbacks.push(PathBuf::from("/usr/bin/bwrap"));
    fallbacks.push(PathBuf::from("/bin/bwrap"));

    fallbacks.into_iter().find(|p| is_executable_file(p))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub async fn exec_command(
    root: &WorkspaceRoot,
    caps: &Capabilities,
    backend: &SandboxBackend,
    raw_args: Value,
) -> Result<Value, ToolError> {
    if !caps.exec {
        return Err(ToolError::PermissionDenied(
            "exec capability disabled (start agent with --allow-exec)".into(),
        ));
    }

    let parsed: ExecArgs = serde_json::from_value(raw_args)
        .map_err(|e| ToolError::InvalidInput(format!("invalid exec_command arguments: {e}")))?;

    let validated = validate_exec_args(root, &parsed)?;

    let output = match backend {
        SandboxBackend::Bubblewrap { bwrap_bin } => {
            exec_bwrap(bwrap_bin, root, caps, &validated, &parsed.args).await?
        }
        SandboxBackend::Landlock { abi, .. } => {
            exec_landlock(*abi, root, caps, &validated, &parsed.args).await?
        }
        SandboxBackend::Unavailable { reason } => {
            return Err(ToolError::PermissionDenied(format!(
                "no working sandbox backend available: {reason}"
            )));
        }
    };

    serde_json::to_value(output)
        .map_err(|e| ToolError::Io(std::io::Error::other(format!("serialize exec output: {e}"))))
}

struct ValidatedExec {
    program: String,
    program_is_bare: bool,
    cwd: PathBuf,
    timeout: Duration,
}

fn validate_exec_args(root: &WorkspaceRoot, parsed: &ExecArgs) -> Result<ValidatedExec, ToolError> {
    let trimmed = parsed.program.trim();
    if trimmed.is_empty() {
        return Err(ToolError::InvalidInput("program must not be empty".into()));
    }
    if parsed.program.contains('\0') {
        return Err(ToolError::InvalidInput(
            "program must not contain NUL byte".into(),
        ));
    }
    for (idx, arg) in parsed.args.iter().enumerate() {
        if arg.contains('\0') {
            return Err(ToolError::InvalidInput(format!(
                "args[{idx}] must not contain NUL byte"
            )));
        }
    }

    if Path::new(&parsed.program).is_absolute() {
        return Err(ToolError::PermissionDenied(
            "absolute program paths are not allowed; use a command name on PATH or a workspace-relative path".into(),
        ));
    }

    let (program, program_is_bare) = if parsed.program.contains('/') || parsed.program.contains('\\') {
        let resolved = root.resolve_existing(&parsed.program)?;
        ensure_regular_file(&resolved)?;
        (resolved.to_string_lossy().into_owned(), false)
    } else {
        (parsed.program.clone(), true)
    };

    let cwd_rel = parsed.cwd.as_deref().unwrap_or(".");
    let cwd = root.resolve_existing(cwd_rel)?;
    ensure_directory(&cwd)?;

    let timeout_ms = parsed
        .timeout_ms
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);

    Ok(ValidatedExec {
        program,
        program_is_bare,
        cwd,
        timeout: Duration::from_millis(timeout_ms),
    })
}

fn build_sanitized_path() -> OsString {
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

fn build_sanitized_pkg_config_path() -> Option<OsString> {
    let host = std::env::var_os("PKG_CONFIG_PATH")?;
    let dirs: Vec<PathBuf> = std::env::split_paths(&host)
        .filter(|entry| {
            let s = entry.to_string_lossy();
            (s.starts_with("/nix/store/") || s.starts_with("/usr/") || s.starts_with("/lib/"))
                && entry.exists()
        })
        .collect();
    if dirs.is_empty() {
        None
    } else {
        std::env::join_paths(dirs).ok()
    }
}

fn find_sensitive_files(root_dir: &Path) -> Vec<PathBuf> {
    let mut masked = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root_dir.to_path_buf(), 0)];
    let mut dirs_visited = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        if dirs_visited >= MAX_SENSITIVE_SCAN_DIRS || masked.len() >= MAX_SENSITIVE_MASK_FILES {
            break;
        }
        dirs_visited += 1;

        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<_> = entries.filter_map(Result::ok).collect();
        children.sort_by_key(|e| e.file_name());

        for entry in children {
            if masked.len() >= MAX_SENSITIVE_MASK_FILES {
                break;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let name_os = entry.file_name();
            let name = name_os.to_string_lossy();

            if ft.is_dir() && !ft.is_symlink() {
                if depth < MAX_SENSITIVE_SCAN_DEPTH
                    && !matches!(
                        name.as_ref(),
                        ".git" | "target" | "node_modules" | ".direnv" | ".venv" | "dist" | "build"
                    )
                {
                    stack.push((entry.path(), depth + 1));
                }
                continue;
            }

            if is_sensitive_env_filename(&name) {
                masked.push(entry.path());
            }
        }
    }

    masked
}

fn is_sensitive_env_filename(name: &str) -> bool {
    if name == ".envrc" || name == ".env" {
        return true;
    }
    if name.starts_with(".env.") {
        return !matches!(
            name,
            ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
        );
    }
    false
}

async fn exec_bwrap(
    bwrap_bin: &Path,
    root: &WorkspaceRoot,
    caps: &Capabilities,
    validated: &ValidatedExec,
    args: &[String],
) -> Result<ExecOutput, ToolError> {
    let ws = root.root();
    let sanitized_path = build_sanitized_path();
    let pkg_config_path = build_sanitized_pkg_config_path();
    let sensitive_files = find_sensitive_files(ws);

    let mut cmd = Command::new(bwrap_bin);
    cmd.args([
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
    ]);
    if !caps.net {
        cmd.arg("--unshare-net");
    }
    cmd.args([
        "--die-with-parent",
        "--new-session",
        "--tmpfs",
        "/",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--dir",
        "/tmp/mcptun-home",
        "--dir",
        "/tmp/mcptun-cargo",
    ]);

    for sys_dir in READ_ONLY_SYSTEM_DIRS {
        cmd.arg("--ro-bind-try").arg(sys_dir).arg(sys_dir);
    }

    if caps.net {
        for net_file in ["/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"] {
            cmd.arg("--ro-bind-try").arg(net_file).arg(net_file);
        }
    }

    if let Some(cargo_home) = resolve_host_cargo_home() {
        let reg = cargo_home.join("registry");
        if reg.is_dir() {
            cmd.arg("--ro-bind-try")
                .arg(&reg)
                .arg("/tmp/mcptun-cargo/registry");
        }
        let git_db = cargo_home.join("git").join("db");
        if git_db.is_dir() {
            cmd.arg("--dir").arg("/tmp/mcptun-cargo/git");
            cmd.arg("--ro-bind-try")
                .arg(&git_db)
                .arg("/tmp/mcptun-cargo/git/db");
        }
    }

    if caps.edit {
        cmd.arg("--bind").arg(ws).arg(ws);
    } else {
        cmd.arg("--ro-bind").arg(ws).arg(ws);
    }

    // Lock down existing .git metadata in read-write mode (never create a new .git on host)
    let dot_git = ws.join(".git");
    let git_is_symlink = caps.edit
        && fs::symlink_metadata(&dot_git).is_ok_and(|m| m.file_type().is_symlink());
    if caps.edit
        && !git_is_symlink
        && fs::symlink_metadata(&dot_git).is_ok()
    {
        cmd.arg("--ro-bind").arg(&dot_git).arg(&dot_git);
    }

    // Bind-mount an empty 0-byte regular file (not /dev/null, which bwrap mounts with MS_NODEV -> EACCES)
    // so reads return 0 bytes cleanly while writes hit EROFS and unlink/rename hit EBUSY.
    let mask_file_guard = if !sensitive_files.is_empty() || git_is_symlink {
        Some(EmptyFileGuard::new()?)
    } else {
        None
    };
    if let Some(ref mask) = mask_file_guard {
        if git_is_symlink {
            cmd.arg("--ro-bind").arg(mask.path()).arg(&dot_git);
        }
        for secret_path in &sensitive_files {
            cmd.arg("--ro-bind").arg(mask.path()).arg(secret_path);
        }
    }

    cmd.arg("--clearenv");
    cmd.arg("--setenv").arg("PATH").arg(&sanitized_path);
    cmd.args(["--setenv", "HOME", "/tmp/mcptun-home"]);
    cmd.args(["--setenv", "CARGO_HOME", "/tmp/mcptun-cargo"]);
    if !caps.net {
        cmd.args(["--setenv", "CARGO_NET_OFFLINE", "true"]);
    }
    cmd.args(["--setenv", "TMPDIR", "/tmp"]);
    cmd.args(["--setenv", "GIT_OPTIONAL_LOCKS", "0"]);
    cmd.args(["--setenv", "GIT_CONFIG_GLOBAL", "/dev/null"]);
    cmd.args(["--setenv", "GIT_CONFIG_NOSYSTEM", "1"]);
    if let Some(ref pcp) = pkg_config_path {
        cmd.arg("--setenv").arg("PKG_CONFIG_PATH").arg(pcp);
    }
    cmd.arg("--chdir").arg(&validated.cwd);
    cmd.arg("--").arg(&validated.program).args(args);

    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|e| {
        ToolError::Io(std::io::Error::other(format!(
            "failed to spawn bwrap sandbox: {e}"
        )))
    })?;

    let result = run_child_with_limits(&mut child, validated.timeout, "bwrap", None, None).await;
    drop(mask_file_guard);
    result
}

struct EmptyFileGuard(PathBuf);

impl EmptyFileGuard {
    fn new() -> Result<Self, ToolError> {
        let p = std::env::temp_dir().join(format!("mcptun-mask-{}", uuid::Uuid::new_v4()));
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&p)?;
        Ok(Self(p))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for EmptyFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn resolve_host_cargo_home() -> Option<PathBuf> {
    if let Some(ch) = std::env::var_os("CARGO_HOME") {
        let p = PathBuf::from(ch);
        if p.is_dir() {
            return Some(p);
        }
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo"))
}

#[cfg(target_os = "linux")]
async fn exec_landlock(
    abi: i32,
    root: &WorkspaceRoot,
    caps: &Capabilities,
    validated: &ValidatedExec,
    args: &[String],
) -> Result<ExecOutput, ToolError> {
    if caps.edit {
        return Err(ToolError::PermissionDenied(
            "writable exec requires bubblewrap (bwrap); install bubblewrap or disable --allow-edit for read-only Landlock exec".into(),
        ));
    }

    let sensitive_files = find_sensitive_files(root.root());
    let warning = if !sensitive_files.is_empty() {
        Some(
            "Landlock cannot mask .env/.envrc files inside the workspace; install bubblewrap for full isolation"
                .to_string(),
        )
    } else {
        None
    };

    let sanitized_path = build_sanitized_path();
    let pkg_config_path = build_sanitized_pkg_config_path();

    let resolved_program = if validated.program_is_bare {
        resolve_program_in_path(&validated.program, &sanitized_path).ok_or_else(|| {
            ToolError::InvalidInput(format!(
                "program '{}' not found in sanitized PATH",
                validated.program
            ))
        })?
    } else {
        PathBuf::from(&validated.program)
    };

    let tmp_guard = TempDirGuard::new()?;
    let ruleset_fd = build_landlock_ruleset(abi, root.root(), tmp_guard.path(), caps.net)?;
    let raw_ruleset_fd = ruleset_fd.raw_fd();

    let mut cmd = Command::new(&resolved_program);
    cmd.args(args);
    cmd.current_dir(&validated.cwd);
    cmd.env_clear();
    cmd.env("PATH", &sanitized_path);
    cmd.env("HOME", tmp_guard.path());
    cmd.env("TMPDIR", tmp_guard.path());
    cmd.env("GIT_OPTIONAL_LOCKS", "0");
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    if let Some(ref pcp) = pkg_config_path {
        cmd.env("PKG_CONFIG_PATH", pcp);
    }
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.kill_on_drop(true);

    let parent_pid = unsafe { libc::getpid() };
    unsafe {
        cmd.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != parent_pid {
                libc::_exit(127);
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::syscall(libc::SYS_landlock_restrict_self, raw_ruleset_fd, 0usize) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(|e| {
        ToolError::Io(std::io::Error::other(format!(
            "failed to spawn Landlock-confined child: {e}"
        )))
    })?;
    let child_pid = child.id().and_then(|id| i32::try_from(id).ok());

    // Parent no longer needs ruleset_fd once child has forked
    drop(ruleset_fd);

    let result =
        run_child_with_limits(&mut child, validated.timeout, "landlock", warning, child_pid)
            .await;

    drop(tmp_guard);
    result
}

#[cfg(not(target_os = "linux"))]
async fn exec_landlock(
    _abi: i32,
    _root: &WorkspaceRoot,
    _caps: &Capabilities,
    _validated: &ValidatedExec,
    _args: &[String],
) -> Result<ExecOutput, ToolError> {
    Err(ToolError::PermissionDenied(
        "Landlock sandbox is only supported on Linux".into(),
    ))
}

#[cfg(target_os = "linux")]
fn resolve_program_in_path(program: &str, sanitized_path: &std::ffi::OsStr) -> Option<PathBuf> {
    for dir in std::env::split_paths(sanitized_path) {
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

async fn run_child_with_limits(
    child: &mut tokio::process::Child,
    timeout: Duration,
    backend: &'static str,
    warning: Option<String>,
    kill_pgid: Option<i32>,
) -> Result<ExecOutput, ToolError> {
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| ToolError::Io(std::io::Error::other("missing child stdout pipe")))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| ToolError::Io(std::io::Error::other("missing child stderr pipe")))?;

    let out_task = tokio::spawn(drain_bounded_stream(stdout, MAX_STREAM_BYTES));
    let err_task = tokio::spawn(drain_bounded_stream(stderr, MAX_STREAM_BYTES));

    let mut timed_out = false;
    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(wait_res) => Some(wait_res?),
        Err(_) => {
            timed_out = true;
            #[cfg(target_os = "linux")]
            if let Some(pgid) = kill_pgid {
                unsafe {
                    libc::killpg(pgid, libc::SIGKILL);
                }
            }
            #[cfg(not(target_os = "linux"))]
            let _ = kill_pgid;
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
            None
        }
    };

    let (stdout_str, out_trunc) = join_stream_task(out_task).await;
    let (stderr_str, err_trunc) = join_stream_task(err_task).await;

    Ok(ExecOutput {
        exit_code: status.and_then(|s| s.code()),
        timed_out,
        backend,
        stdout: stdout_str,
        stderr: stderr_str,
        truncated: out_trunc || err_trunc,
        warning,
    })
}

async fn drain_bounded_stream<R: AsyncRead + Unpin>(mut reader: R, limit: usize) -> (String, bool) {
    let mut buf = Vec::with_capacity(limit.min(8192));
    let mut truncated = false;
    let mut chunk = [0u8; 4096];

    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < limit {
                    let take = (limit - buf.len()).min(n);
                    buf.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }

    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if truncated {
        text.push_str("\n... [output truncated at 48 KiB]");
    }
    (text, truncated)
}

async fn join_stream_task(
    task: tokio::task::JoinHandle<(String, bool)>,
) -> (String, bool) {
    match tokio::time::timeout(Duration::from_millis(250), task).await {
        Ok(Ok(res)) => res,
        _ => (String::new(), false),
    }
}

#[cfg(target_os = "linux")]
mod landlock_sys {
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use uuid::Uuid;

    use crate::boundary::ToolError;

    const LANDLOCK_RULE_PATH_BENEATH: libc::c_uint = 1;

    const FS_EXECUTE: u64 = 1 << 0;
    const FS_WRITE_FILE: u64 = 1 << 1;
    const FS_READ_FILE: u64 = 1 << 2;
    const FS_READ_DIR: u64 = 1 << 3;
    const FS_REMOVE_DIR: u64 = 1 << 4;
    const FS_REMOVE_FILE: u64 = 1 << 5;
    const FS_MAKE_CHAR: u64 = 1 << 6;
    const FS_MAKE_DIR: u64 = 1 << 7;
    const FS_MAKE_REG: u64 = 1 << 8;
    const FS_MAKE_SOCK: u64 = 1 << 9;
    const FS_MAKE_FIFO: u64 = 1 << 10;
    const FS_MAKE_BLOCK: u64 = 1 << 11;
    const FS_MAKE_SYM: u64 = 1 << 12;
    const FS_REFER: u64 = 1 << 13;
    const FS_TRUNCATE: u64 = 1 << 14;
    const FS_IOCTL_DEV: u64 = 1 << 15;

    const FILE_ACCESS_MASK: u64 = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV;

    const NET_BIND_TCP: u64 = 1 << 0;
    const NET_CONNECT_TCP: u64 = 1 << 1;

    const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
    const SCOPE_SIGNAL: u64 = 1 << 1;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    pub struct OwnedFdGuard(libc::c_int);

    impl OwnedFdGuard {
        pub fn raw_fd(&self) -> libc::c_int {
            self.0
        }
    }

    impl Drop for OwnedFdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    pub struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        pub fn new() -> Result<Self, ToolError> {
            let dir = std::env::temp_dir().join(format!("mcptun-ll-{}", Uuid::new_v4()));
            fs::create_dir_all(&dir)?;
            Ok(Self(dir))
        }

        pub fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub fn build_landlock_ruleset(
        abi: i32,
        workspace: &Path,
        tmp_dir: &Path,
        allow_net: bool,
    ) -> Result<OwnedFdGuard, ToolError> {
        let mut handled_fs: u64 = FS_EXECUTE
            | FS_WRITE_FILE
            | FS_READ_FILE
            | FS_READ_DIR
            | FS_REMOVE_DIR
            | FS_REMOVE_FILE
            | FS_MAKE_CHAR
            | FS_MAKE_DIR
            | FS_MAKE_REG
            | FS_MAKE_SOCK
            | FS_MAKE_FIFO
            | FS_MAKE_BLOCK
            | FS_MAKE_SYM;
        if abi >= 2 {
            handled_fs |= FS_REFER;
        }
        if abi >= 3 {
            handled_fs |= FS_TRUNCATE;
        }
        if abi >= 5 {
            handled_fs |= FS_IOCTL_DEV;
        }

        let handled_net = if !allow_net && abi >= 4 {
            NET_BIND_TCP | NET_CONNECT_TCP
        } else {
            0
        };

        let scoped = if abi >= 6 {
            SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
        } else {
            0
        };

        let attr = LandlockRulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
            scoped,
        };
        let attr_size = if abi < 4 {
            8usize
        } else if abi < 6 {
            16usize
        } else {
            24usize
        };

        let raw_fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const LandlockRulesetAttr,
                attr_size,
                0usize,
            )
        };
        if raw_fd < 0 {
            return Err(ToolError::Io(std::io::Error::last_os_error()));
        }
        let ruleset = OwnedFdGuard(raw_fd as libc::c_int);
        unsafe {
            libc::fcntl(ruleset.raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        }

        let dir_rx = (FS_READ_FILE | FS_READ_DIR | FS_EXECUTE) & handled_fs;
        for p in super::READ_ONLY_SYSTEM_DIRS {
            add_path_rule_if_exists(ruleset.raw_fd(), Path::new(p), dir_rx)?;
        }

        let file_ro = FS_READ_FILE & handled_fs;
        for p in ["/etc/ld.so.cache", "/dev/zero", "/dev/urandom"] {
            add_path_rule_if_exists(ruleset.raw_fd(), Path::new(p), file_ro)?;
        }
        if allow_net {
            for p in ["/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"] {
                add_path_rule_if_exists(ruleset.raw_fd(), Path::new(p), file_ro)?;
            }
        }

        // /proc read-only allows binaries (such as NixOS wrapped-sh) to inspect /proc/self/exe
        add_path_rule_if_exists(
            ruleset.raw_fd(),
            Path::new("/proc"),
            (FS_READ_FILE | FS_READ_DIR) & handled_fs,
        )?;

        let dev_null_access = (FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE | FS_IOCTL_DEV) & handled_fs;
        add_path_rule_if_exists(ruleset.raw_fd(), Path::new("/dev/null"), dev_null_access)?;

        // Workspace is strictly read-only under Landlock
        add_path_rule(
            ruleset.raw_fd(),
            workspace,
            (FS_READ_FILE | FS_READ_DIR) & handled_fs,
        )?;

        // Private scratch directory for TMPDIR / HOME
        let tmp_access = handled_fs & !(FS_MAKE_CHAR | FS_MAKE_BLOCK | FS_IOCTL_DEV);
        add_path_rule(ruleset.raw_fd(), tmp_dir, tmp_access)?;

        Ok(ruleset)
    }

    fn add_path_rule_if_exists(
        ruleset_fd: libc::c_int,
        path: &Path,
        access: u64,
    ) -> Result<(), ToolError> {
        if !path.exists() {
            return Ok(());
        }
        add_path_rule(ruleset_fd, path, access)
    }

    fn add_path_rule(
        ruleset_fd: libc::c_int,
        path: &Path,
        access: u64,
    ) -> Result<(), ToolError> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| ToolError::InvalidInput("path contains NUL byte".into()))?;
        let raw_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                return Ok(());
            }
            return Err(ToolError::Io(err));
        }
        let path_fd = OwnedFdGuard(raw_fd);

        let is_dir = fs::metadata(path).is_ok_and(|m| m.is_dir());
        let allowed_access = if is_dir {
            access
        } else {
            access & FILE_ACCESS_MASK
        };
        if allowed_access == 0 {
            return Ok(());
        }

        let attr = LandlockPathBeneathAttr {
            allowed_access,
            parent_fd: path_fd.raw_fd(),
        };
        let res = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &attr as *const LandlockPathBeneathAttr,
                0usize,
            )
        };
        if res != 0 {
            return Err(ToolError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
use landlock_sys::{TempDirGuard, build_landlock_ruleset};
