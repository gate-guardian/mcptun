use std::any::Any;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mcptun_protocol::Capabilities;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::task::JoinHandle;

use crate::WorkspaceEngine;
use crate::boundary::{ToolError, WorkspaceRoot, ensure_directory, ensure_regular_file};
use crate::cancel::CancelFlag;
use crate::capbuf::CappedBuffer;
use crate::sandbox::MaskedEntries;
use crate::sandbox::linux::{bwrap, kill_process_group, landlock};
use crate::sandbox::scan::SensitiveScanBudget;

pub use crate::sandbox::SandboxBackend;
pub(crate) use crate::sandbox::linux::build_sanitized_path;

const DEFAULT_TIMEOUT_MS: u64 = 15_000;
const MIN_TIMEOUT_MS: u64 = 100;
const MAX_TIMEOUT_MS: u64 = 60_000;
const MAX_STREAM_BYTES: usize = 48 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecArgs {
    /// Command name on PATH or workspace-relative path (no absolute paths).
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Relative subdir (default '.').
    #[serde(default)]
    pub cwd: Option<String>,
    /// Default 15000, max 60000.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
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

pub async fn exec_command(
    root: &WorkspaceRoot,
    caps: &Capabilities,
    backend: &SandboxBackend,
    args: ExecArgs,
) -> Result<ExecOutput, ToolError> {
    let validated = validate_exec_args(root, &args, MAX_TIMEOUT_MS)?;
    let masked = crate::sandbox::verify_and_scan_for_exec(
        *caps,
        backend,
        root.root(),
        SensitiveScanBudget::default(),
        None,
    )
    .await?;
    let prepared = prepare_command(
        backend,
        root,
        caps,
        masked,
        &validated.program,
        &args.args,
        &validated.cwd,
    )?;
    run_prepared(prepared, validated.timeout, None).await
}

pub(crate) async fn run_command(
    engine: &WorkspaceEngine,
    args: ExecArgs,
) -> Result<ExecOutput, ToolError> {
    let validated = validate_exec_args(&engine.root, &args, MAX_TIMEOUT_MS)?;
    let prepared =
        sandbox_program_command(engine, &validated.program, &args.args, &validated.cwd).await?;
    run_prepared(prepared, validated.timeout, Some(&engine.root_cancel)).await
}

async fn run_prepared(
    mut prepared: PreparedCommand,
    timeout: Duration,
    cancel: Option<&CancelFlag>,
) -> Result<ExecOutput, ToolError> {
    let mut child = prepared
        .cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|err| {
            ToolError::Io(std::io::Error::other(format!(
                "failed to spawn {} sandbox: {err}",
                prepared.backend
            )))
        })?;
    let group = prepared.process_group(&child);
    run_child_with_limits(&mut child, timeout, prepared.backend, group, cancel).await
}

/// A sandbox-wrapped command not yet spawned. `cmd` is fully configured
/// (sandbox argv, sanitized env, confinement hooks); callers only choose
/// stdio before spawning.
///
/// Keep `guards` alive through child exit for the mask file and scratch directory.
pub(crate) struct PreparedCommand {
    pub(crate) cmd: tokio::process::Command,
    pub(crate) backend: &'static str,
    pub(crate) guards: Vec<Box<dyn Any + Send>>,
    pub(crate) masked_entries: MaskedEntries,
}

/// `kill_on_drop` covers the direct child. Landlock also needs its process
/// group cleaned up if a job deadline drops the future mid-command.
pub(crate) struct ProcessGroup(Option<i32>);

impl ProcessGroup {
    pub(crate) fn terminate(&mut self) {
        kill_process_group(self.0.take());
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        self.terminate();
    }
}

impl PreparedCommand {
    pub(crate) fn process_group(&self, child: &tokio::process::Child) -> ProcessGroup {
        ProcessGroup(
            child
                .id()
                .filter(|_| self.backend == "landlock")
                .and_then(|id| i32::try_from(id).ok()),
        )
    }
}

/// Build a sandboxed `program argv` at `cwd` without spawning it.
///
/// `program` is an absolute path or bare name; bare names resolve against the
/// sanitized PATH inside bwrap, or eagerly here for Landlock.
pub(crate) async fn sandbox_program_command(
    engine: &WorkspaceEngine,
    program: &str,
    argv: &[String],
    cwd: &Path,
) -> Result<PreparedCommand, ToolError> {
    let masked_entries = engine.verify_execution(None).await?;
    prepare_command(
        &engine.sandbox,
        &engine.root,
        &engine.capabilities(),
        masked_entries,
        program,
        argv,
        cwd,
    )
}

fn prepare_command(
    backend: &SandboxBackend,
    root: &WorkspaceRoot,
    caps: &Capabilities,
    masked_entries: MaskedEntries,
    program: &str,
    argv: &[String],
    cwd: &Path,
) -> Result<PreparedCommand, ToolError> {
    match backend {
        SandboxBackend::Bubblewrap {
            bwrap_bin,
            net_isolated,
        } => {
            let (mut cmd, mask) =
                bwrap::bwrap_command(bwrap_bin, *net_isolated, root, caps, cwd, &masked_entries)?;
            cmd.arg("--").arg(program).args(argv);
            Ok(PreparedCommand {
                cmd,
                backend: "bwrap",
                guards: mask
                    .map(|m| vec![Box::new(m) as Box<dyn Any + Send>])
                    .unwrap_or_default(),
                masked_entries,
            })
        }
        SandboxBackend::Landlock { abi, .. } => {
            landlock::landlock_command(*abi, root, caps, program, argv, cwd)
        }
        SandboxBackend::Unavailable { reason } => Err(ToolError::PermissionDenied(format!(
            "no working sandbox backend available: {reason}"
        ))),
    }
}

pub(crate) struct ValidatedExec {
    pub(crate) program: String,
    pub(crate) cwd: PathBuf,
    pub(crate) timeout: Duration,
}

pub(crate) fn validate_exec_args(
    root: &WorkspaceRoot,
    args: &ExecArgs,
    max_timeout_ms: u64,
) -> Result<ValidatedExec, ToolError> {
    let trimmed = args.program.trim();
    if trimmed.is_empty() {
        return Err(ToolError::InvalidInput("program must not be empty".into()));
    }
    if args.program.contains('\0') {
        return Err(ToolError::InvalidInput(
            "program must not contain NUL byte".into(),
        ));
    }
    for (idx, arg) in args.args.iter().enumerate() {
        if arg.contains('\0') {
            return Err(ToolError::InvalidInput(format!(
                "args[{idx}] must not contain NUL byte"
            )));
        }
    }

    if Path::new(&args.program).is_absolute() {
        return Err(ToolError::PermissionDenied(
            "absolute program paths are not allowed; use a command name on PATH or a workspace-relative path".into(),
        ));
    }

    let program = if args.program.contains('/') || args.program.contains('\\') {
        let resolved = root.resolve_existing(&args.program)?;
        ensure_regular_file(&resolved)?;
        resolved.to_string_lossy().into_owned()
    } else {
        args.program.clone()
    };

    let cwd_rel = args.cwd.as_deref().unwrap_or(".");
    let cwd = root.resolve_existing(cwd_rel)?;
    ensure_directory(&cwd)?;

    let timeout_ms = args
        .timeout_ms
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .clamp(MIN_TIMEOUT_MS, max_timeout_ms);

    Ok(ValidatedExec {
        program,
        cwd,
        timeout: Duration::from_millis(timeout_ms),
    })
}

/// What ended a child wait.
#[derive(Debug)]
pub(crate) enum ChildWait {
    Exited(Option<i32>),
    TimedOut,
    Cancelled,
}

/// Wait for `child` up to `timeout`, or until `cancel` fires. Kills the whole
/// process group when available, then the child itself.
pub(crate) async fn wait_for_child(
    child: &mut tokio::process::Child,
    timeout: Duration,
    cancel: Option<&CancelFlag>,
    mut group: ProcessGroup,
) -> Result<ChildWait, ToolError> {
    let cancelled = async {
        match cancel {
            Some(flag) => flag.notified().await,
            None => std::future::pending::<()>().await,
        }
    };

    let outcome = tokio::select! {
        res = child.wait() => ChildWait::Exited(res?.code()),
        _ = tokio::time::sleep(timeout) => ChildWait::TimedOut,
        _ = cancelled => ChildWait::Cancelled,
    };

    match outcome {
        ChildWait::Exited(_) => group.0 = None,
        _ => {
            group.terminate();
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
        }
    }
    Ok(outcome)
}

/// Drain an async byte stream into a shared capped sink until EOF.
pub(crate) fn spawn_drain<R>(mut reader: R, sink: Arc<Mutex<CappedBuffer>>) -> JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if let Ok(mut buf) = sink.lock() {
                        buf.push(&chunk[..n]);
                    }
                }
            }
        }
    })
}

/// Join a drain task; output collected so far is preserved on timeout.
pub(crate) async fn join_drain(task: JoinHandle<()>) {
    let _ = tokio::time::timeout(Duration::from_millis(250), task).await;
}

async fn run_child_with_limits(
    child: &mut tokio::process::Child,
    timeout: Duration,
    backend: &'static str,
    group: ProcessGroup,
    cancel: Option<&CancelFlag>,
) -> Result<ExecOutput, ToolError> {
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| ToolError::Io(std::io::Error::other("missing child stdout pipe")))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| ToolError::Io(std::io::Error::other("missing child stderr pipe")))?;

    let out_buf = Arc::new(Mutex::new(CappedBuffer::new(MAX_STREAM_BYTES)));
    let err_buf = Arc::new(Mutex::new(CappedBuffer::new(MAX_STREAM_BYTES)));
    let out_task = spawn_drain(stdout, Arc::clone(&out_buf));
    let err_task = spawn_drain(stderr, Arc::clone(&err_buf));

    let wait = wait_for_child(child, timeout, cancel, group).await?;
    join_drain(out_task).await;
    join_drain(err_task).await;

    if matches!(wait, ChildWait::Cancelled) {
        return Err(ToolError::Conflict(
            "workspace root was replaced; re-register workspace".into(),
        ));
    }

    let (stdout_str, out_trunc) = render_sink(&out_buf);
    let (stderr_str, err_trunc) = render_sink(&err_buf);

    Ok(ExecOutput {
        exit_code: match wait {
            ChildWait::Exited(code) => code,
            _ => None,
        },
        timed_out: matches!(wait, ChildWait::TimedOut),
        backend,
        stdout: stdout_str,
        stderr: stderr_str,
        truncated: out_trunc || err_trunc,
        warning: None,
    })
}

pub(crate) fn render_sink(sink: &Mutex<CappedBuffer>) -> (String, bool) {
    match sink.lock() {
        Ok(buf) => (buf.render_string(), buf.is_truncated()),
        Err(_) => (String::new(), false),
    }
}
