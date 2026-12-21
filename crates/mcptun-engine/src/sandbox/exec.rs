mod libtest;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use mcptun_protocol::Capabilities;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::ToolError;
use crate::WorkspaceEngine;
use crate::runtime::cancel::CancelFlag;
use crate::runtime::capbuf::CappedBuffer;
use crate::runtime::command_output::OutputMode;
use crate::runtime::context::{EventEmitter, ExecutionContext};
use crate::runtime::events::{StreamKind, Utf8StreamDecoder};
pub(crate) use crate::runtime::process::{ChildWait, ManagedChild, spawn_tokio};
use crate::runtime::report::{AllowedExitCodes, Outcome, TestEvidence};
use crate::sandbox::MaskedEntries;
use crate::sandbox::linux::{bwrap, landlock};
use crate::workspace::WorkspaceRoot;
use mcptun_runtime::artifact::ArtifactRef;

use crate::sandbox::SandboxBackend;
pub(crate) use crate::sandbox::linux::build_sanitized_path;

const DEFAULT_TIMEOUT_MS: u64 = 300_000;
const MIN_TIMEOUT_MS: u64 = 100;
const MAX_TIMEOUT_MS: u64 = 600_000;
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
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub allowed_exit_codes: AllowedExitCodes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ExecOutput {
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<TestEvidence>,
    pub backend: &'static str,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<ArtifactRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
}

pub(crate) struct SandboxedRun {
    pub(crate) backend: &'static str,
    pub(crate) outcome: Outcome,
    pub(crate) evidence: Option<TestEvidence>,
}

pub(crate) async fn run_sandboxed_in_context(
    engine: &WorkspaceEngine,
    command: &ValidatedExec,
    ctx: &ExecutionContext,
    out_sink: &Mutex<CappedBuffer>,
    err_sink: &Mutex<CappedBuffer>,
) -> Result<SandboxedRun, ToolError> {
    // Bound the whole execution (slot wait + scan + child runtime) from a single
    // absolute deadline computed before acquiring resources or scanning.
    let exec_ctx = ctx.with_timeout(command.timeout);
    let aborted = |wait: ChildWait| -> Result<SandboxedRun, ToolError> {
        if matches!(wait, ChildWait::Cancelled) && engine.is_root_replaced() {
            return Err(ToolError::Conflict(
                "workspace root was replaced; re-register workspace".into(),
            ));
        }
        Ok(SandboxedRun {
            backend: engine.sandbox.short_name(),
            outcome: wait.outcome(&command.allowed_exit_codes),
            evidence: None,
        })
    };

    if exec_ctx.is_cancelled() {
        return aborted(ChildWait::Cancelled);
    }
    if exec_ctx.is_expired() {
        return aborted(ChildWait::TimedOut);
    }

    let _permit = tokio::select! {
        biased;
        _ = exec_ctx.cancel.notified() => return aborted(ChildWait::Cancelled),
        _ = exec_ctx.sleep_until_deadline() => return aborted(ChildWait::TimedOut),
        res = engine.exec_semaphore.acquire() => {
            res.map_err(|_| ToolError::Internal("exec semaphore closed".into()))?
        }
    };
    if exec_ctx.is_cancelled() {
        return aborted(ChildWait::Cancelled);
    }
    if exec_ctx.is_expired() {
        return aborted(ChildWait::TimedOut);
    }

    let prepared = tokio::select! {
        biased;
        _ = exec_ctx.cancel.notified() => return aborted(ChildWait::Cancelled),
        _ = exec_ctx.sleep_until_deadline() => return aborted(ChildWait::TimedOut),
        res = sandbox_program_command(engine, &command.program, &command.args, &command.cwd) => res?,
    };
    if exec_ctx.is_cancelled() {
        return aborted(ChildWait::Cancelled);
    }
    if exec_ctx.is_expired() {
        return aborted(ChildWait::TimedOut);
    }

    let mut spawned = prepared.spawn("sandbox")?;
    let backend = spawned.sandbox.name();
    let mut tests = libtest::Summaries::for_command(&command.program, &command.args);
    let (wait, stdout_complete) = wait_with_output(
        &mut spawned,
        exec_ctx.deadline,
        Some(&exec_ctx.cancel),
        out_sink,
        err_sink,
        ctx.output.as_ref(),
        |bytes| {
            if let Some(tests) = &mut tests {
                tests.push(bytes);
            }
        },
    )
    .await?;
    if matches!(wait, ChildWait::Cancelled) && engine.is_root_replaced() {
        return Err(ToolError::Conflict(
            "workspace root was replaced; re-register workspace".into(),
        ));
    }
    let mut outcome = wait.outcome(&command.allowed_exit_codes);
    let evidence = tests.map(|tests| tests.finish(&outcome, stdout_complete));
    if matches!(evidence, Some(TestEvidence::Failed { .. }))
        && matches!(outcome, Outcome::Ok { .. })
    {
        outcome = Outcome::Error {
            error: "libtest reported failed tests".into(),
            error_code: None,
            exit_code: outcome.exit_code(),
        };
    }
    Ok(SandboxedRun {
        backend,
        outcome,
        evidence,
    })
}

pub(crate) async fn run_in_context(
    engine: &WorkspaceEngine,
    validated: &ValidatedExec,
    ctx: &ExecutionContext,
    mode: OutputMode,
) -> Result<ExecOutput, ToolError> {
    let out_buf = Mutex::new(mode.capture(MAX_STREAM_BYTES));
    let err_buf = Mutex::new(mode.capture(MAX_STREAM_BYTES));
    let run = run_sandboxed_in_context(engine, validated, ctx, &out_buf, &err_buf).await?;
    let (stdout, out_trunc, out_log) = mode
        .finish(
            out_buf.into_inner().unwrap(),
            MAX_STREAM_BYTES,
            "stdout.log",
            &engine.artifacts,
        )
        .await;
    let (stderr, err_trunc, err_log) = mode
        .finish(
            err_buf.into_inner().unwrap(),
            MAX_STREAM_BYTES,
            "stderr.log",
            &engine.artifacts,
        )
        .await;
    Ok(ExecOutput {
        artifacts: [out_log, err_log].into_iter().flatten().collect(),
        outcome: run.outcome,
        evidence: run.evidence,
        backend: run.backend,
        stdout,
        stderr,
        truncated: out_trunc || err_trunc,
        job_id: None,
    })
}

#[cfg(test)]
pub(crate) async fn run_prepared(
    prepared: PreparedCommand,
    timeout: Duration,
    cancel: Option<&CancelFlag>,
    allowed: &AllowedExitCodes,
) -> Result<ExecOutput, ToolError> {
    let mut spawned = prepared.spawn("sandbox")?;
    let backend = spawned.sandbox.name();
    let out_buf = Mutex::new(CappedBuffer::new(MAX_STREAM_BYTES));
    let err_buf = Mutex::new(CappedBuffer::new(MAX_STREAM_BYTES));
    let (wait, _) = wait_with_output(
        &mut spawned,
        Some(Instant::now() + timeout),
        cancel,
        &out_buf,
        &err_buf,
        None,
        |_| {},
    )
    .await?;
    let (stdout, out_trunc) = render_sink(&out_buf);
    let (stderr, err_trunc) = render_sink(&err_buf);
    Ok(ExecOutput {
        artifacts: Vec::new(),
        outcome: match wait.outcome(allowed) {
            Outcome::Cancelled => {
                return Err(ToolError::Conflict(
                    "workspace root was replaced; re-register workspace".into(),
                ));
            }
            outcome => outcome,
        },
        evidence: None,
        backend,
        stdout,
        stderr,
        truncated: out_trunc || err_trunc,
        job_id: None,
    })
}

/// A sandbox-wrapped command not yet spawned. `cmd` is fully configured
/// (sandbox argv, sanitized env, confinement hooks); callers only choose
/// stdio before spawning.
pub(crate) struct PreparedCommand {
    pub(crate) cmd: Command,
    pub(crate) sandbox: CommandSandbox,
    pub(crate) masked_entries: MaskedEntries,
}

pub(crate) struct SpawnedCommand {
    pub(crate) process: ManagedChild,
    pub(crate) sandbox: CommandSandbox,
}

/// The sandbox owns its temporary resources through process exit.
pub(crate) enum CommandSandbox {
    Bubblewrap {
        _mask: Option<tempfile::NamedTempFile>,
    },
    Landlock {
        _scratch: tempfile::TempDir,
    },
}

impl CommandSandbox {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Bubblewrap { .. } => "bwrap",
            Self::Landlock { .. } => "landlock",
        }
    }
}

impl PreparedCommand {
    pub(crate) fn spawn(mut self, label: &str) -> Result<SpawnedCommand, ToolError> {
        self.cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = spawn_tokio(self.cmd).map_err(|err| {
            ToolError::Io(std::io::Error::other(format!(
                "failed to spawn {label} ({}): {err}",
                self.sandbox.name()
            )))
        })?;
        let process = ManagedChild::from_child(
            child,
            matches!(self.sandbox, CommandSandbox::Landlock { .. }),
        );
        Ok(SpawnedCommand {
            process,
            sandbox: self.sandbox,
        })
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
                sandbox: CommandSandbox::Bubblewrap { _mask: mask },
                masked_entries,
            })
        }
        SandboxBackend::Landlock { abi, .. } => {
            landlock::landlock_command(*abi, root, program, argv, cwd)
        }
        SandboxBackend::Unavailable { reason } => Err(ToolError::PermissionDenied(format!(
            "no working sandbox backend available: {reason}"
        ))),
    }
}

pub(crate) struct ValidatedExec {
    pub(crate) program: String,
    pub(crate) args: Vec<String>,
    pub(crate) cwd: PathBuf,
    pub(crate) timeout: Duration,
    allowed_exit_codes: AllowedExitCodes,
}

pub(crate) fn validate_exec_args(
    root: &WorkspaceRoot,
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

    let program = if args.program.contains('/') || args.program.contains('\\') {
        let resolved = root.resolve_existing(&args.program)?;
        if !root.metadata(&resolved)?.is_file() {
            return Err(ToolError::InvalidInput(format!(
                "'{}' is not a regular file",
                args.program
            )));
        }
        resolved.to_string_lossy().into_owned()
    } else {
        args.program
    };

    let cwd_rel = args.cwd.as_deref().unwrap_or(".");
    let cwd = root.resolve_existing(cwd_rel)?;
    root.open_dir(&cwd)?;

    Ok(ValidatedExec {
        program,
        args: args.args,
        cwd,
        timeout: Duration::from_millis(effective_timeout_ms(args.timeout_ms)),
        allowed_exit_codes: args.allowed_exit_codes,
    })
}

async fn drain(
    mut reader: impl AsyncRead + Unpin,
    sink: &Mutex<CappedBuffer>,
    stream: StreamKind,
    emitter: Option<&EventEmitter>,
    mut observe: impl FnMut(&[u8]),
) -> bool {
    let mut chunk = [0u8; 8192];
    let mut decoder = Utf8StreamDecoder::default();
    while let Ok(n) = reader.read(&mut chunk).await {
        if n == 0 {
            if let Some(emitter) = emitter {
                let tail = decoder.finish();
                if !tail.is_empty() {
                    emitter.emit_output(stream, &tail);
                }
            }
            return true;
        }
        let slice = &chunk[..n];
        observe(slice);
        if let Ok(mut buf) = sink.lock() {
            buf.push(slice);
        }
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
    false
}

/// The wait owns both readers. Dropping it closes the pipes even if descendants
/// are still holding their write ends. Only a complete stdout can attest test counts.
async fn wait_with_output(
    spawned: &mut SpawnedCommand,
    deadline: Option<Instant>,
    cancel: Option<&CancelFlag>,
    out: &Mutex<CappedBuffer>,
    err: &Mutex<CappedBuffer>,
    emitter: Option<&EventEmitter>,
    observe_stdout: impl FnMut(&[u8]),
) -> Result<(ChildWait, bool), ToolError> {
    let stdout = spawned.process.take_stdout().expect("piped stdout");
    let stderr = spawned.process.take_stderr().expect("piped stderr");
    let streams = async {
        let (complete, _) = tokio::join!(
            drain(stdout, out, StreamKind::Stdout, emitter, observe_stdout),
            drain(stderr, err, StreamKind::Stderr, emitter, |_| {})
        );
        complete
    };
    let wait = spawned.process.wait_until(deadline, cancel);
    tokio::pin!(streams, wait);
    tokio::select! {
        complete = &mut streams => Ok((wait.await?, complete)),
        result = &mut wait => {
            let complete = tokio::time::timeout(Duration::from_millis(250), streams).await.unwrap_or(false);
            Ok((result?, complete))
        }
    }
}

#[cfg(test)]
fn render_sink(sink: &Mutex<CappedBuffer>) -> (String, bool) {
    match sink.lock() {
        Ok(buf) => (buf.render_string(), buf.is_truncated()),
        Err(_) => (String::new(), false),
    }
}

#[cfg(test)]
mod tests;
