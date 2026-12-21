//! `run_command` action dispatch: one-shot exec + persistent shell sessions.

use std::fmt::Write;
use std::sync::Arc;
use std::time::Duration;

use mcptun_protocol::Capabilities;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::WorkspaceEngine;
use crate::error::ToolError;
use crate::registry::{
    JobVerification, ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry,
};
use crate::runtime::admission::AdmissionClass;
use crate::runtime::command_output::OutputMode;
use crate::runtime::context::ExecutionContext;
use crate::runtime::jobs::{
    self, JobSnapshot, JobSubmission, SingleAdmission, SingleJobSpec, StepKind,
};
use crate::runtime::report::{AllowedExitCodes, Outcome, Report};
use crate::runtime::session::{self, SessionClosed, SessionCommandOutput, SessionStarted};
use crate::sandbox::exec::{self, ExecArgs, ExecOutput};

/// `run_command` action union. `"run"` is a one-shot execve; the other three
/// actions manage persistent shell sessions.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum RunCommandArgs {
    /// Run `program` with `args` once via execve — there is no shell, so pipes/globs do not expand. For shell syntax use program="sh", args=["-c", "<command>"].
    Run {
        /// Command name on PATH or workspace-relative path (no absolute paths).
        program: String,
        #[serde(default)]
        args: Vec<String>,
        /// Relative subdir (default '.').
        #[serde(default)]
        cwd: Option<String>,
        /// Execution budget in milliseconds, including queue time. Default 300000, max 600000.
        #[serde(default)]
        #[schemars(range(min = 100, max = 600000))]
        timeout_ms: Option<u64>,
        /// Successful exit codes (default [0]). Cannot override failed tests, timeouts or signals.
        #[serde(default)]
        allowed_exit_codes: AllowedExitCodes,
        /// Fold Cargo progress runs: auto (10+ lines), summary (4+), raw (no folding).
        #[serde(default)]
        output_mode: OutputMode,
        /// Foreground wait budget in milliseconds (0 returns job_id immediately; max 300000).
        #[serde(default)]
        #[schemars(range(min = 0, max = 300000))]
        wait_ms: Option<u64>,
        /// Optional caller-supplied idempotency key (top-level calls only).
        #[serde(default)]
        request_key: Option<String>,
    },
    /// Start a persistent sandboxed `sh` session and return its session_id. Commands share cwd/env across calls.
    StartSession {
        /// Relative subdir for the session's initial cwd (default '.').
        #[serde(default)]
        cwd: Option<String>,
        /// Optional caller-supplied idempotency key (top-level calls only).
        #[serde(default)]
        request_key: Option<String>,
    },
    /// Run a shell command string inside an existing session (sh syntax; cd/export persist). Cancelling or timing out after a command is sent to the shell kills the session — start a new one with start_session.
    SessionCommand {
        session_id: String,
        command: String,
        /// Default 60000, max 300000.
        #[serde(default)]
        #[schemars(range(min = 100, max = 300000))]
        timeout_ms: Option<u64>,
        /// Fold Cargo progress runs: auto (10+ lines), summary (4+), raw (no folding).
        #[serde(default)]
        output_mode: OutputMode,
        /// Foreground wait budget in milliseconds (0 returns job_id immediately; max 300000).
        #[serde(default)]
        #[schemars(range(min = 0, max = 300000))]
        wait_ms: Option<u64>,
        /// Optional caller-supplied idempotency key (top-level calls only).
        #[serde(default)]
        request_key: Option<String>,
    },
    /// Terminate a session (idempotent).
    CloseSession { session_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RunCommandOutput {
    Exec(ExecOutput),
    SessionStarted(SessionStarted),
    SessionCommand(SessionCommandOutput),
    SessionClosed(SessionClosed),
    Accepted(JobSnapshot),
    Aborted(Outcome),
    Report(Report),
}

fn description(caps: &Capabilities) -> String {
    let rw_mode = if caps.edit { "read-write" } else { "read-only" };
    let net_mode = if caps.net { "enabled" } else { "disabled" };
    format!(
        "Run commands in sandbox (mode: {rw_mode}, network: {net_mode}). Use run with program and args (5 min default, 10 min max). Direct cargo test reports libtest evidence. For shell syntax use program=\"sh\", args=[\"-c\",\"<command>\"]. Sessions share cwd/env. Cancellation or timeout kills a session only after the command is sent."
    )
}

fn annotations(caps: &Capabilities) -> Value {
    json!({
        "readOnlyHint": !caps.edit,
        "destructiveHint": caps.edit,
        "idempotentHint": false
    })
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    let entry = registry.register_async_ctx(
        ToolMeta {
            name: "run_command",
            capability: ToolCapability::Exec,
            allow_in_job: true,
            description: ToolDescription::Dynamic(description),
            annotations: ToolAnnotations::Dynamic(annotations),
        },
        execute_with_ctx,
        report,
        |args| match args {
            RunCommandArgs::Run { .. }
            | RunCommandArgs::StartSession { .. }
            | RunCommandArgs::SessionCommand { .. } => {
                (JobVerification::AtExecution, AdmissionClass::Execute)
            }
            RunCommandArgs::CloseSession { .. } => {
                (JobVerification::BeforeDispatch, AdmissionClass::Control)
            }
        },
    );
    entry.finish_on_cancel = true;
    entry.action_classes = &[("close_session", AdmissionClass::Control)];
    entry.job_identity = |raw| {
        let args: RunCommandArgs = crate::registry::parse_args(raw)?;
        args.request(true)?;
        Ok(json!(args.identity()))
    };
}

#[cfg(test)]
pub(crate) async fn execute(
    engine: Arc<WorkspaceEngine>,
    args: RunCommandArgs,
) -> Result<RunCommandOutput, ToolError> {
    let ctx = ExecutionContext::top_level(engine.root_cancel.clone());
    execute_with_ctx(engine, args, ctx).await
}

impl RunCommandArgs {
    fn request(&self, in_job: bool) -> Result<Option<(&str, Option<u64>)>, ToolError> {
        let (key, wait) = match self {
            Self::Run {
                request_key,
                wait_ms,
                ..
            }
            | Self::SessionCommand {
                request_key,
                wait_ms,
                ..
            } => (request_key, *wait_ms),
            Self::StartSession { request_key, .. } => (request_key, None),
            Self::CloseSession { .. } => return Ok(None),
        };
        if in_job && key.is_some() {
            return Err(ToolError::InvalidInput(
                "request_key is only supported on top-level calls".into(),
            ));
        }
        Ok(key.as_deref().map(|key| (key, wait)))
    }

    fn identity(&self) -> (&'static str, Value) {
        match self {
            Self::Run {
                program,
                args,
                cwd,
                timeout_ms,
                output_mode,
                allowed_exit_codes,
                ..
            } => (
                "run",
                json!({
                    "program": program,
                    "args": args,
                    "cwd": cwd.as_deref().unwrap_or("."),
                    "output_mode":output_mode,
                    "timeout_ms": exec::effective_timeout_ms(*timeout_ms),
                    "allowed_exit_codes": allowed_exit_codes,
                }),
            ),
            Self::StartSession { cwd, .. } => (
                "start_session",
                json!({
                    "cwd": cwd.as_deref().unwrap_or("."),
                }),
            ),
            Self::SessionCommand {
                session_id,
                command,
                output_mode,
                timeout_ms,
                ..
            } => (
                "session_command",
                json!({
                    "session_id": session_id,
                    "command": command,
                    "output_mode":output_mode,
                    "timeout_ms": session::command_timeout_ms(*timeout_ms),
                }),
            ),
            Self::CloseSession { session_id } => {
                ("close_session", json!({"session_id": session_id}))
            }
        }
    }
}

pub(crate) async fn execute_with_ctx(
    engine: Arc<WorkspaceEngine>,
    args: RunCommandArgs,
    ctx: ExecutionContext,
) -> Result<RunCommandOutput, ToolError> {
    let receipt = if let Some((key, wait_ms)) = args.request(ctx.in_job())? {
        engine.check_root_live()?;
        let (action, params) = args.identity();
        match jobs::begin_single(&engine, key, "run_command", action, &params, wait_ms).await? {
            SingleAdmission::Leader(guard) => Some(guard),
            SingleAdmission::Accepted(snap) => return Ok(RunCommandOutput::Accepted(snap)),
            SingleAdmission::Replayed(report) => return Ok(RunCommandOutput::Report(report)),
        }
    } else {
        None
    };
    match args {
        RunCommandArgs::Run {
            program,
            args,
            cwd,
            timeout_ms,
            allowed_exit_codes,
            wait_ms,
            output_mode,
            ..
        } => {
            engine.check_root_live()?;
            let header = format!("== run_command: {program} ==");
            let validated = exec::validate_exec_args(
                &engine.root,
                ExecArgs {
                    program,
                    args,
                    cwd,
                    timeout_ms,
                    allowed_exit_codes,
                },
            )?;
            if ctx.in_job() {
                let out = exec::run_in_context(&engine, &validated, &ctx, output_mode).await?;
                return Ok(RunCommandOutput::Exec(out));
            }
            let timeout = validated.timeout;
            let engine_task = Arc::clone(&engine);
            let wait = jobs::submit_single_job(
                engine,
                SingleJobSpec {
                    job_id: None,
                    session_id: None,
                    worktree_id: None,
                    kind: StepKind::Tool,
                    header,
                    timeout,
                    wait_ms,
                    on_queued_abort: None,
                    receipt,
                },
                move |job_ctx| async move {
                    let mut out =
                        exec::run_in_context(&engine_task, &validated, &job_ctx, output_mode)
                            .await?;
                    out.job_id = job_ctx.job_id.clone();
                    let wrapped = RunCommandOutput::Exec(out);
                    let rep = report(&wrapped);
                    Ok((wrapped, rep))
                },
            )
            .await?;
            match wait {
                JobSubmission::Completed { output, .. } => Ok(output),
                JobSubmission::Accepted(snap) => Ok(RunCommandOutput::Accepted(snap)),
                JobSubmission::Failed { job_id, error } => {
                    Ok(RunCommandOutput::Report(Report::failed_job(&job_id, error)))
                }
            }
        }
        RunCommandArgs::StartSession { cwd, .. } => {
            engine.check_root_live()?;
            match session::start_session_in_context(&engine, cwd.as_deref(), &ctx).await {
                Ok(session::StartSessionOutcome::Started(started)) => {
                    let session_id = started.session_id.clone();
                    let out = RunCommandOutput::SessionStarted(started);
                    if let Some(guard) = receipt {
                        guard.complete_ok(&render(&out), Some(session_id));
                    }
                    Ok(out)
                }
                Ok(session::StartSessionOutcome::Cancelled) => {
                    Ok(RunCommandOutput::Aborted(Outcome::Cancelled))
                }
                Ok(session::StartSessionOutcome::TimedOut) => {
                    Ok(RunCommandOutput::Aborted(Outcome::Timeout))
                }
                Err(err) => {
                    if let Some(guard) = receipt
                        && !matches!(err, ToolError::Busy(_))
                    {
                        guard.complete_err(&err);
                    }
                    Err(err)
                }
            }
        }
        RunCommandArgs::SessionCommand {
            session_id,
            command,
            timeout_ms,
            wait_ms,
            output_mode,
            ..
        } => {
            if let Some(job_id) = ctx.job_id.as_deref() {
                let claim = session::claim_for_job(&engine.sessions, &session_id, job_id)?;
                let out = session::run_claimed_command(
                    &engine,
                    claim,
                    &command,
                    timeout_ms,
                    &ctx,
                    output_mode,
                )
                .await?;
                return Ok(RunCommandOutput::SessionCommand(out));
            }
            engine.check_root_live()?;
            let job_id = jobs::new_job_id();
            let claim = session::claim_for_job(&engine.sessions, &session_id, &job_id)?;
            let on_queued_abort = Box::new(claim.lease.release_handle());
            let timeout = Duration::from_millis(session::command_timeout_ms(timeout_ms));
            let header = format!("== session {session_id}: command ==");
            let engine_task = Arc::clone(&engine);
            let wait = jobs::submit_single_job(
                engine,
                SingleJobSpec {
                    job_id: Some(job_id),
                    session_id: Some(session_id),
                    worktree_id: None,
                    kind: StepKind::Tool,
                    header,
                    timeout,
                    wait_ms,
                    on_queued_abort: Some(on_queued_abort),
                    receipt,
                },
                move |job_ctx| async move {
                    let mut out = session::run_claimed_command(
                        &engine_task,
                        claim,
                        &command,
                        timeout_ms,
                        &job_ctx,
                        output_mode,
                    )
                    .await?;
                    out.job_id = job_ctx.job_id.clone();
                    let wrapped = RunCommandOutput::SessionCommand(out);
                    let rep = report(&wrapped);
                    let RunCommandOutput::SessionCommand(out) = wrapped else {
                        unreachable!()
                    };
                    Ok((out, rep))
                },
            )
            .await?;
            match wait {
                JobSubmission::Completed { job_id, mut output } => {
                    output.job_id = Some(job_id);
                    Ok(RunCommandOutput::SessionCommand(output))
                }
                JobSubmission::Accepted(snap) => Ok(RunCommandOutput::Accepted(snap)),
                JobSubmission::Failed { job_id, error } => {
                    Ok(RunCommandOutput::Report(Report::failed_job(&job_id, error)))
                }
            }
        }
        RunCommandArgs::CloseSession { session_id } => {
            if ctx.is_cancelled() {
                if engine.is_root_replaced() {
                    return Err(ToolError::Conflict(
                        "workspace root was replaced; re-register workspace".into(),
                    ));
                }
                return Ok(RunCommandOutput::Aborted(Outcome::Cancelled));
            }
            if ctx.is_expired() {
                return Ok(RunCommandOutput::Aborted(Outcome::Timeout));
            }
            let closed = session::close_session(&engine.sessions, &session_id).await?;
            Ok(RunCommandOutput::SessionClosed(closed))
        }
    }
}

fn report(out: &RunCommandOutput) -> Report {
    let mut report = command_report(out);
    let artifacts = match out {
        RunCommandOutput::Exec(exec) => &exec.artifacts,
        RunCommandOutput::SessionCommand(session) => &session.artifacts,
        _ => return report,
    };
    if !artifacts.is_empty() {
        report.facts.insert("artifacts".into(), json!(artifacts));
        for log in artifacts {
            write!(
                report.text,
                "\nFull {}: jobs.read_artifact artifact_id={}",
                log.name, log.artifact_id
            )
            .unwrap();
        }
    }
    report
}

fn command_report(out: &RunCommandOutput) -> Report {
    let outcome = match out {
        RunCommandOutput::Exec(exec) => {
            return Report::execution(
                render(out),
                exec.outcome.clone(),
                exec.evidence,
                exec.job_id.as_deref(),
            );
        }
        RunCommandOutput::SessionCommand(s) if s.cancelled => Outcome::Cancelled,
        RunCommandOutput::SessionCommand(s) if s.timed_out => Outcome::Timeout,
        RunCommandOutput::SessionCommand(s) => match s.exit_code {
            Some(code) => Outcome::exited(code, &AllowedExitCodes::default()),
            None => Outcome::Error {
                error: "shell exited without a completion record; start a new session".into(),
                exit_code: None,
                error_code: None,
            },
        },
        RunCommandOutput::SessionStarted(_) | RunCommandOutput::SessionClosed(_) => {
            Outcome::Ok { exit_code: None }
        }
        RunCommandOutput::Accepted(snap) => return crate::tools::jobs::snapshot_report(snap, true),
        RunCommandOutput::Report(report) => return report.clone(),
        RunCommandOutput::Aborted(outcome) => outcome.clone(),
    };
    let job_id = match out {
        RunCommandOutput::SessionCommand(s) => s.job_id.as_deref(),
        _ => None,
    };
    let mut report = Report::execution(render(out), outcome, None, job_id);
    let session_id = match out {
        RunCommandOutput::SessionStarted(s) => Some(&s.session_id),
        RunCommandOutput::SessionCommand(s) => Some(&s.session_id),
        RunCommandOutput::SessionClosed(s) => Some(&s.session_id),
        _ => None,
    };
    if let Some(id) = session_id {
        report.facts.insert("session_id".into(), json!(id));
    }
    report
}

fn render(out: &RunCommandOutput) -> String {
    match out {
        RunCommandOutput::SessionStarted(s) => format!(
            "# session {} cwd={} backend={}",
            s.session_id, s.cwd, s.backend
        ),
        RunCommandOutput::SessionCommand(s) => {
            let mut text = format!("# session {}", s.session_id);
            if let Some(cwd) = &s.cwd {
                write!(text, " cwd={cwd}").unwrap();
            }
            if s.cwd_outside_workspace {
                text.push_str(" cwd_outside_workspace=true");
            }
            if s.timed_out {
                text.push_str(" timed_out=true");
            }
            if s.cancelled {
                text.push_str(" cancelled=true");
            }
            if s.session_dead {
                text.push_str(" session_dead=true");
            }
            if s.truncated {
                text.push_str(" truncated=true");
            }
            if let Some(code) = s.exit_code {
                write!(text, " exit={code}").unwrap();
            }
            if let Some(job_id) = &s.job_id {
                write!(text, " job={job_id}").unwrap();
            }
            if let Some(note) = s.note {
                write!(text, "\nnote: {note}").unwrap();
            }
            if !s.output.is_empty() {
                text.push('\n');
                text.push_str(&s.output);
            }
            text
        }
        RunCommandOutput::SessionClosed(s) => format!("# session {} closed", s.session_id),
        RunCommandOutput::Accepted(snap) => {
            crate::tools::jobs::render(&crate::tools::jobs::JobsOutput::Snapshot(snap.clone()))
        }
        RunCommandOutput::Report(report) => report.text.clone(),
        RunCommandOutput::Aborted(Outcome::Cancelled) => "# run_command cancelled".into(),
        RunCommandOutput::Aborted(Outcome::Timeout) => "# run_command timed out".into(),
        RunCommandOutput::Aborted(_) => "# run_command aborted".into(),
        RunCommandOutput::Exec(val) => {
            let exit = val
                .outcome
                .exit_code()
                .map_or_else(|| "none".to_string(), |c| c.to_string());
            let mut text = format!("# exec [{}] exit={exit}", val.backend);
            if val.outcome == Outcome::Timeout {
                text.push_str(" timed_out=true");
            } else if val.outcome == Outcome::Signaled {
                text.push_str(" signaled=true");
            } else if val.outcome == Outcome::Cancelled {
                text.push_str(" cancelled=true");
            }
            if let Some(evidence) = val.evidence {
                write!(text, " {evidence}").unwrap();
            }
            if val.truncated {
                text.push_str(" truncated=true");
            }
            if let Some(job_id) = &val.job_id {
                write!(text, " job={job_id}").unwrap();
            }
            match (!val.stdout.is_empty(), !val.stderr.is_empty()) {
                (true, false) => {
                    text.push('\n');
                    text.push_str(&val.stdout);
                }
                (true, true) => {
                    text.push_str("\n[stdout]\n");
                    text.push_str(&val.stdout);
                    text.push_str("\n[stderr]\n");
                    text.push_str(&val.stderr);
                }
                (false, true) => {
                    text.push_str("\n[stderr]\n");
                    text.push_str(&val.stderr);
                }
                (false, false) => {}
            }
            text
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{RunCommandArgs, RunCommandOutput, execute, render};
    use crate::error::ToolError;
    use crate::runtime::session::SessionCommandOutput;
    use crate::sandbox::exec::ExecOutput;

    use crate::test_support::TempDir;

    #[tokio::test]
    async fn run_command_exec_session_and_render() {
        let ws = TempDir::new("sess");
        std::fs::create_dir(ws.0.join("sub")).unwrap();
        let Some(engine) = ws.read_exec_engine() else {
            return;
        };

        let started = execute(
            Arc::clone(&engine),
            RunCommandArgs::StartSession {
                cwd: None,
                request_key: None,
            },
        )
        .await
        .unwrap();
        let session_id = match &started {
            RunCommandOutput::SessionStarted(s) => s.session_id.clone(),
            other => panic!("expected SessionStarted, got {other:?}"),
        };
        assert!(render(&started).contains(" backend="));

        let set = execute(
            Arc::clone(&engine),
            RunCommandArgs::SessionCommand {
                session_id: session_id.clone(),
                command: "export MCPTUN_T=42".into(),
                timeout_ms: None,
                output_mode: Default::default(),
                wait_ms: None,
                request_key: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            &set,
            RunCommandOutput::SessionCommand(SessionCommandOutput {
                exit_code: Some(0),
                ..
            })
        ));

        let get = execute(
            Arc::clone(&engine),
            RunCommandArgs::SessionCommand {
                session_id: session_id.clone(),
                command: "cd sub && pwd && echo V=$MCPTUN_T".into(),
                timeout_ms: None,
                output_mode: Default::default(),
                wait_ms: None,
                request_key: None,
            },
        )
        .await
        .unwrap();
        match &get {
            RunCommandOutput::SessionCommand(s) => {
                assert_eq!(s.exit_code, Some(0));
                assert!(s.output.contains("V=42"));
                assert!(s.cwd.as_deref().unwrap().ends_with("/sub"));
            }
            other => panic!("expected SessionCommand, got {other:?}"),
        }

        let dead_out = execute(
            Arc::clone(&engine),
            RunCommandArgs::SessionCommand {
                session_id: session_id.clone(),
                command: "exit 7".into(),
                timeout_ms: None,
                output_mode: Default::default(),
                wait_ms: None,
                request_key: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            dead_out,
            RunCommandOutput::SessionCommand(SessionCommandOutput {
                session_dead: true,
                ..
            })
        ));

        let conflict = execute(
            Arc::clone(&engine),
            RunCommandArgs::SessionCommand {
                session_id: session_id.clone(),
                command: "echo hi".into(),
                timeout_ms: None,
                output_mode: Default::default(),
                wait_ms: None,
                request_key: None,
            },
        )
        .await;
        assert!(matches!(conflict, Err(ToolError::Conflict(_))));

        let closed = execute(
            Arc::clone(&engine),
            RunCommandArgs::CloseSession { session_id },
        )
        .await
        .unwrap();
        assert!(matches!(closed, RunCommandOutput::SessionClosed(_)));

        assert_eq!(
            render(&RunCommandOutput::Exec(ExecOutput {
                outcome: super::Outcome::Ok { exit_code: Some(0) },
                evidence: None,
                backend: "bwrap",
                stdout: "ok\n".into(),
                stderr: String::new(),
                artifacts: vec![],
                truncated: false,
                job_id: None,
            })),
            "# exec [bwrap] exit=0\nok\n"
        );
        assert_eq!(
            render(&RunCommandOutput::SessionCommand(SessionCommandOutput {
                session_id: "sess_x".into(),
                timed_out: false,
                cancelled: false,
                session_dead: false,
                exit_code: Some(0),
                output: "hi\n".into(),
                artifacts: vec![],
                truncated: false,
                cwd: Some("/tmp".into()),
                cwd_outside_workspace: true,
                note: None,
                job_id: None,
            })),
            "# session sess_x cwd=/tmp cwd_outside_workspace=true exit=0\nhi\n"
        );
    }
}
