use super::run_command::{
    RunCommandOutput, annotations, report, submission_report, validate_timeouts,
};
use crate::execution::{command_output::OutputMode, session};
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};
use crate::{AdmissionClass, Mount, ToolError};
use mcptun_runtime::context::ExecutionContext;
use mcptun_runtime::jobs::{self, Admission, JobSpec};
use mcptun_runtime::report::{Outcome, Report};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum ShellArgs {
    /// Enumerate sessions with their last reported cwd and active job.
    List,
    /// Return a session_id.
    Start {
        /// Relative subdir for the session's initial cwd (default '.').
        #[serde(default)]
        cwd: Option<String>,
        /// Request read-only access to restricted sandbox HOME subdirectories.
        #[serde(default)]
        #[schemars(length(max = 8), inner(length(min = 3, max = 512)))]
        read_dirs: Vec<String>,
        /// Request read-write access to restricted sandbox HOME subdirectories. Requires edit.
        #[serde(default)]
        #[schemars(length(max = 8), inner(length(min = 3, max = 512)))]
        write_dirs: Vec<String>,
        /// Optional caller-supplied idempotency key (top-level calls only).
        #[serde(default)]
        request_key: Option<String>,
    },
    /// Run sh syntax. cd and export persist.
    Exec {
        /// ID returned by shell start or list.
        session_id: String,
        /// Shell script evaluated in the persistent session.
        command: String,
        /// Default 60000, max 300000.
        #[serde(default)]
        #[schemars(range(min = 100, max = 300000))]
        timeout_ms: Option<u64>,
        /// Auto folds progress runs and long lines. Raw keeps the bounded preview verbatim.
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
    Close {
        /// ID returned by shell start or list.
        session_id: String,
    },
}

pub(super) fn register(registry: &mut ToolRegistry) {
    registry.register_async_ctx(
        ToolMeta {
            name: "shell",
            capability: ToolCapability::Exec,
            description: ToolDescription::Dynamic(|caps| {
                if caps.is_full_access() {"Full access: persistent shell with Agent files and network. Omit directory requests. Project environment loads once per session. Restart to refresh.".into()}
                else {"Reuse a sandbox shell for sequential commands. Project environment loads once per session. Restart to refresh. Request read_dirs/write_dirs at start. Timeout or cancellation after dispatch ends the session.".into()}
            }),
            annotations: ToolAnnotations::Dynamic(annotations),
        },
        execute,
        &[
            ("list", true, AdmissionClass::Query),
            ("start", true, AdmissionClass::Execute),
            ("exec", true, AdmissionClass::Execute),
            ("close", true, AdmissionClass::Control),
        ],
    );
}

impl ShellArgs {
    fn request(&self) -> Option<(&str, Option<u64>)> {
        let (key, wait) = match self {
            Self::Exec {
                request_key,
                wait_ms,
                ..
            } => (request_key, *wait_ms),
            Self::Start { request_key, .. } => (request_key, None),
            Self::List | Self::Close { .. } => return None,
        };
        key.as_deref().map(|key| (key, wait))
    }

    fn identity(&self) -> (&'static str, Value) {
        match self {
            Self::List => ("list", json!({})),
            Self::Start {
                cwd,
                read_dirs,
                write_dirs,
                ..
            } => (
                "start",
                json!({
                    "read_dirs":read_dirs,"write_dirs":write_dirs,"cwd": cwd.as_deref().unwrap_or("."),
                }),
            ),
            Self::Exec {
                session_id,
                command,
                output_mode,
                timeout_ms,
                ..
            } => (
                "exec",
                json!({
                    "session_id": session_id,
                    "command": command,
                    "output_mode":output_mode,
                    "timeout_ms": session::command_timeout_ms(*timeout_ms),
                }),
            ),
            Self::Close { session_id } => ("close", json!({"session_id": session_id})),
        }
    }
}

async fn execute(
    engine: Arc<Mount>,
    args: ShellArgs,
    ctx: ExecutionContext,
) -> Result<Report, ToolError> {
    if let ShellArgs::Exec {
        timeout_ms,
        wait_ms,
        ..
    } = &args
    {
        validate_timeouts(*timeout_ms, session::SESSION_CMD_MAX_MS, *wait_ms)?;
    }
    let receipt = if let Some((key, wait_ms)) = args.request() {
        engine.check_root_live()?;
        let (action, params) = args.identity();
        match jobs::begin(engine.as_ref(), key, "shell", action, &params, wait_ms).await? {
            Admission::Leader(guard) => Some(guard),
            Admission::Accepted(snap) => return Ok(super::jobs::snapshot_report(&snap)),
            Admission::Replayed(report) => return Ok(report),
        }
    } else {
        None
    };
    match args {
        ShellArgs::List => {
            use std::fmt::Write;
            engine.check_root_live()?;
            let sessions = session::list(&engine.execution.sessions)?;
            let mut text = String::from("# sessions\n");
            for s in &sessions {
                writeln!(
                    text,
                    "{}  {}  {}  {}",
                    s.session_id,
                    s.cwd,
                    s.state,
                    s.job_id
                        .clone()
                        .unwrap_or_else(|| format!("{}ms", s.idle_ms))
                )
                .unwrap();
            }
            let mut report = Report::from(text);
            report.facts.insert("sessions".into(), json!(sessions));
            Ok(report)
        }
        ShellArgs::Start {
            cwd,
            read_dirs,
            write_dirs,
            ..
        } => {
            engine.check_root_live()?;
            match session::start_session_in_context(
                &engine,
                cwd.as_deref(),
                &read_dirs,
                &write_dirs,
                &ctx,
            )
            .await
            {
                Ok(session::StartSessionOutcome::Started(started)) => {
                    let session_id = started.session_id.clone();
                    let out = RunCommandOutput::SessionStarted(started);
                    let report = report(&out);
                    if let Some(guard) = receipt {
                        guard.complete_ok(&report.text, Some(session_id));
                    }
                    Ok(report)
                }
                Ok(session::StartSessionOutcome::Cancelled) => {
                    Ok(report(&RunCommandOutput::Aborted(Outcome::Cancelled)))
                }
                Ok(session::StartSessionOutcome::TimedOut) => {
                    Ok(report(&RunCommandOutput::Aborted(Outcome::Timeout)))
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
        ShellArgs::Exec {
            session_id,
            command,
            timeout_ms,
            wait_ms,
            output_mode,
            ..
        } => {
            engine.check_root_live()?;
            let job_id = jobs::new_job_id();
            let claim = session::claim_for_job(&engine.execution.sessions, &session_id, &job_id)?;
            let on_queued_abort = Box::new(claim.lease.release_handle());
            let timeout = Duration::from_millis(session::command_timeout_ms(timeout_ms));
            let header = format!("== session {session_id}: command ==");
            let engine_task = Arc::clone(&engine);
            let wait = jobs::submit(
                engine,
                JobSpec {
                    cwd: Some(claim.cwd.clone()),
                    name: format!("shell {}", session_id),
                    job_id: Some(job_id),
                    session_id: Some(session_id),
                    worktree_id: None,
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
                    Ok(report(&RunCommandOutput::SessionCommand(out)))
                },
            )
            .await?;
            Ok(submission_report(wait))
        }
        ShellArgs::Close { session_id } => {
            if ctx.is_cancelled() {
                if engine.is_root_replaced() {
                    return Err(ToolError::Conflict(
                        "workspace root was replaced; re-register workspace".into(),
                    ));
                }
                return Ok(report(&RunCommandOutput::Aborted(Outcome::Cancelled)));
            }
            if ctx.is_expired() {
                return Ok(report(&RunCommandOutput::Aborted(Outcome::Timeout)));
            }
            let closed = session::close_session(&engine.execution.sessions, &session_id).await?;
            Ok(report(&RunCommandOutput::SessionClosed(closed)))
        }
    }
}
