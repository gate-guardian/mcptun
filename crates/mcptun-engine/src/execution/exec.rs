use std::path::Path;
use std::process::Stdio;

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt};

use super::command_output::{Capture, SavedOutput};
use crate::Mount;
use crate::ToolError;
use crate::execution::command_output::OutputMode;
use mcptun_runtime::cancel::CancelFlag;

use mcptun_runtime::context::{EventEmitter, ExecutionContext};
use mcptun_runtime::events::{StreamKind, Utf8StreamDecoder};
use mcptun_runtime::process::{ChildWait, ManagedChild, spawn_tokio};
use mcptun_runtime::report::{AllowedExitCodes, Outcome};
use mcptun_sandbox::PreparedCommand;

const DEFAULT_TIMEOUT_MS: u64 = 300_000;
const MIN_TIMEOUT_MS: u64 = 100;
pub(crate) const MAX_TIMEOUT_MS: u64 = 600_000;
const MAX_STREAM_BYTES: usize = 48 * 1024;

pub(crate) fn effective_timeout_ms(timeout_ms: Option<u64>) -> u64 {
    timeout_ms
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExecArgs {
    /// Command name on PATH or workspace-relative path (no absolute paths).
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Relative subdir (default '.').
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub read_dirs: Vec<String>,
    pub write_dirs: Vec<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub allowed_exit_codes: AllowedExitCodes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ExecOutput {
    pub outcome: Outcome,
    pub backend: &'static str,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub outputs: Vec<SavedOutput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
}

async fn execute_in_context(
    engine: &Mount,
    command: &ValidatedExec,
    ctx: &ExecutionContext,
    out_sink: &mut Capture,
    err_sink: &mut Capture,
) -> Result<Outcome, ToolError> {
    // Bound the whole execution (slot wait + scan + child runtime) from a single
    // absolute deadline computed before acquiring resources or scanning.
    let exec_ctx = ctx.with_timeout(command.timeout);
    let resolve_wait = |wait: ChildWait| -> Result<Outcome, ToolError> {
        if matches!(wait, ChildWait::Cancelled) && engine.is_root_replaced() {
            return Err(ToolError::Conflict(
                "workspace root was replaced; re-register workspace".into(),
            ));
        }
        Ok(wait.outcome(&command.allowed_exit_codes))
    };

    if exec_ctx.is_cancelled() {
        return resolve_wait(ChildWait::Cancelled);
    }
    if exec_ctx.is_expired() {
        return resolve_wait(ChildWait::TimedOut);
    }

    let _permit = tokio::select! {
        biased;
        _ = exec_ctx.cancel.notified() => return resolve_wait(ChildWait::Cancelled),
        _ = exec_ctx.sleep_until_deadline() => return resolve_wait(ChildWait::TimedOut),
        res = engine.execution.exec_semaphore.acquire() => {
            res.map_err(|_| ToolError::Internal("exec semaphore closed".into()))?
        }
    };
    if exec_ctx.is_cancelled() {
        return resolve_wait(ChildWait::Cancelled);
    }
    if exec_ctx.is_expired() {
        return resolve_wait(ChildWait::TimedOut);
    }

    let prepared = tokio::select! {
        biased;
        _ = exec_ctx.cancel.notified() => return resolve_wait(ChildWait::Cancelled),
        _ = exec_ctx.sleep_until_deadline() => return resolve_wait(ChildWait::TimedOut),
        res = command.binding.prepare(engine,&command.program,&command.args,super::Launch::Command(exec_ctx.job_id.as_deref()),&command.read_dirs,&command.write_dirs) => res?,
    };
    if exec_ctx.is_cancelled() {
        return resolve_wait(ChildWait::Cancelled);
    }
    if exec_ctx.is_expired() {
        return resolve_wait(ChildWait::TimedOut);
    }

    let mut spawned = spawn(prepared, engine.capabilities().is_full_access())?;
    let wait = tokio::select! {
        err = super::environment::invalidated(&command.binding.workspace) => return Err(err),
        result = wait_with_output(
            &mut spawned,
            exec_ctx.deadline,
            Some(&exec_ctx.cancel),
            out_sink,
            err_sink,
            ctx.output.as_ref(),
        ) => result?,
    };
    resolve_wait(wait)
}

pub(crate) async fn run_in_context(
    engine: &Mount,
    validated: &ValidatedExec,
    ctx: &ExecutionContext,
    mode: OutputMode,
) -> Result<ExecOutput, ToolError> {
    let mut out_buf = Capture::new(MAX_STREAM_BYTES);
    let mut err_buf = Capture::new(MAX_STREAM_BYTES);
    let outcome = execute_in_context(engine, validated, ctx, &mut out_buf, &mut err_buf).await?;
    let (stdout, out_trunc, out_log) = out_buf
        .finish(mode, "stdout.log", &engine.tasks.outputs)
        .await;
    let (stderr, err_trunc, err_log) = err_buf
        .finish(mode, "stderr.log", &engine.tasks.outputs)
        .await;
    Ok(ExecOutput {
        outputs: [out_log, err_log].into_iter().flatten().collect(),
        outcome,
        backend: engine.backend_name(),
        stdout,
        stderr,
        truncated: out_trunc || err_trunc,
        job_id: None,
    })
}

struct SpawnedCommand {
    process: ManagedChild,
    // Keep the bind source alive through process exit.
    _resources: mcptun_sandbox::LaunchResources,
}

fn spawn(mut prepared: PreparedCommand, process_group: bool) -> Result<SpawnedCommand, ToolError> {
    prepared
        .cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = spawn_tokio(prepared.cmd).map_err(|err| {
        ToolError::Io(std::io::Error::other(format!(
            "failed to spawn command: {err}"
        )))
    })?;
    Ok(SpawnedCommand {
        process: ManagedChild::from_child(child, process_group),
        _resources: prepared.resources,
    })
}

pub(crate) struct ValidatedExec {
    binding: super::ExecutionBinding,
    read_dirs: Vec<String>,
    write_dirs: Vec<String>,
    pub(crate) program: String,
    pub(crate) args: Vec<String>,

    pub(crate) timeout: Duration,
    allowed_exit_codes: AllowedExitCodes,
}

impl ValidatedExec {
    pub(crate) fn logical_cwd(&self) -> String {
        self.binding.workspace.display(&self.binding.cwd)
    }
}

pub(crate) fn validate_exec_args(
    engine: &Mount,
    args: ExecArgs,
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

    let binding = super::ExecutionBinding::resolve(engine, args.cwd.as_deref())?;
    let root = &binding.workspace.root;
    let program = if args.program.contains('/') || args.program.contains('\\') {
        let resolved = root
            .resolve_existing(&args.program)
            .map_err(crate::workspace::tool_error)?;
        if !root
            .metadata(&resolved)
            .map_err(crate::workspace::tool_error)?
            .is_file()
        {
            return Err(ToolError::InvalidInput(format!(
                "'{}' is not a regular file",
                args.program
            )));
        }
        resolved.to_string_lossy().into_owned()
    } else {
        args.program
    };

    Ok(ValidatedExec {
        binding,
        read_dirs: args.read_dirs,
        write_dirs: args.write_dirs,
        program,
        args: args.args,
        timeout: Duration::from_millis(effective_timeout_ms(args.timeout_ms)),
        allowed_exit_codes: args.allowed_exit_codes,
    })
}

async fn drain(
    mut reader: impl AsyncRead + Unpin,
    sink: &mut Capture,
    stream: StreamKind,
    emitter: Option<&EventEmitter>,
) {
    let mut chunk = [0u8; 8192];
    let mut decoder = Utf8StreamDecoder::default();
    while let Ok(n) = reader.read(&mut chunk).await {
        if n == 0 {
            sink.end_stream();
            break;
        }
        let slice = &chunk[..n];
        sink.push(slice).await;
        if let Some(emitter) = emitter {
            let text = decoder.push(slice);
            if !text.is_empty() {
                emitter.emit_output(stream, &text);
            }
        }
    }
    if let Some(emitter) = emitter {
        let tail = decoder.finish();
        if !tail.is_empty() {
            emitter.emit_output(stream, &tail);
        }
    }
}

/// The wait owns both readers. Dropping it closes the pipes even if descendants
/// are still holding their write ends.
async fn wait_with_output(
    spawned: &mut SpawnedCommand,
    deadline: Option<Instant>,
    cancel: Option<&CancelFlag>,
    out: &mut Capture,
    err: &mut Capture,
    emitter: Option<&EventEmitter>,
) -> Result<ChildWait, ToolError> {
    let stdout = spawned.process.take_stdout().expect("piped stdout");
    let stderr = spawned.process.take_stderr().expect("piped stderr");
    let streams = async {
        tokio::join!(
            drain(stdout, out, StreamKind::Stdout, emitter),
            drain(stderr, err, StreamKind::Stderr, emitter)
        );
    };
    let wait = spawned.process.wait_until(deadline, cancel);
    tokio::pin!(streams, wait);
    tokio::select! {
        () = &mut streams => Ok(wait.await?),
        result = &mut wait => {
            let _ = tokio::time::timeout(Duration::from_millis(250), streams).await;
            Ok(result?)
        }
    }
}

#[cfg(test)]
mod tests;
