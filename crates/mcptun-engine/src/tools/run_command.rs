//! One-shot execution and shared command report rendering.

use std::fmt::Write;
use std::sync::Arc;

use mcptun_protocol::Capabilities;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Mount;
use crate::error::ToolError;
use crate::execution::command_output::OutputMode;
use crate::execution::exec::{self, ExecArgs, ExecOutput};
use crate::execution::session::{SessionClosed, SessionCommandOutput, SessionStarted};
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};
use mcptun_runtime::context::ExecutionContext;
use mcptun_runtime::jobs::{self, Admission, JobSpec, JobSubmission};
use mcptun_runtime::report::{AllowedExitCodes, Outcome, Report};

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RunArgs {
    /// Command name on PATH or workspace-relative path (no absolute paths).
    program: String,
    #[serde(default)]
    args: Vec<String>,
    /// Relative subdir (default '.').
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
    /// Execution budget in milliseconds, including queue time. Default 300000, max 600000.
    #[serde(default)]
    #[schemars(range(min = 100, max = 600000))]
    timeout_ms: Option<u64>,
    /// Successful exit codes (default [0]). Timeouts, cancellation and signals always stop execution.
    #[serde(default)]
    allowed_exit_codes: AllowedExitCodes,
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RunCommandOutput {
    Exec(ExecOutput),
    SessionStarted(SessionStarted),
    SessionCommand(SessionCommandOutput),
    SessionClosed(SessionClosed),
    Aborted(Outcome),
}

fn description(caps: &Capabilities) -> String {
    if caps.is_full_access() {
        return "Full access: run commands as the Agent OS user with host filesystem and network access. Omit read_dirs and write_dirs.".into();
    }
    let rw_mode = if caps.edit { "read-write" } else { "read-only" };
    let net_mode = if caps.net {
        "package registries via HTTPS proxy only"
    } else {
        "disabled"
    };
    format!(
        "Run commands in sandbox (mode: {rw_mode}, network: {net_mode}). Project files including .env are visible. HOME root is read-only. Existing ordinary directories follow edit. Request restricted paths with read_dirs or write_dirs. Use cwd to select a project in a collection. Pass program and args (5 min default, 10 min max). For shell syntax use program=\"sh\", args=[\"-c\",\"<command>\"]."
    )
}

pub(super) fn annotations(caps: &Capabilities) -> Value {
    json!({
        "readOnlyHint": !caps.edit,
        "destructiveHint": caps.edit,
        "idempotentHint": false
    })
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_async_ctx(
        ToolMeta {
            name: "run_command",
            capability: ToolCapability::Exec,
            description: ToolDescription::Dynamic(description),
            annotations: ToolAnnotations::Dynamic(annotations),
        },
        run,
        &[],
    );
}

// Only expose known command selectors. Never copy script bodies, env assignments
// or arbitrary positional arguments into the persistent job index.
fn command_label(program: &str, args: &[String]) -> String {
    let program = program.rsplit('/').next().unwrap_or(program);
    let mut label = program.to_owned();
    if let [flag, script, ..] = args
        && matches!(program, "sh" | "bash" | "zsh")
        && flag == "-c"
    {
        let command = script.split_ascii_whitespace().next().unwrap_or("");
        if matches!(
            command,
            "cargo" | "git" | "make" | "npm" | "gradle" | "./gradlew" | "sleep" | "echo" | "printf"
        ) {
            return format!("{program} -c {command} …");
        }
    }
    for arg in args {
        if !matches!(
            arg.as_str(),
            "check"
                | "test"
                | "build"
                | "run"
                | "fmt"
                | "clippy"
                | "status"
                | "diff"
                | "log"
                | "install"
                | "--workspace"
                | "--locked"
                | "--tests"
                | "--lib"
                | "--release"
                | "--all-targets"
                | "--version"
        ) {
            label.push_str(" …");
            break;
        }
        label.push(' ');
        label.push_str(arg);
    }
    label
}

pub(super) fn validate_timeouts(
    timeout: Option<u64>,
    max: u64,
    wait: Option<u64>,
) -> Result<(), ToolError> {
    if timeout.is_some_and(|v| !(100..=max).contains(&v)) {
        return Err(ToolError::InvalidInput(format!(
            "timeout_ms must be 100..={max}"
        )));
    }
    if wait.is_some_and(|v| v > 300_000) {
        return Err(ToolError::InvalidInput("wait_ms must be 0..=300000".into()));
    }
    Ok(())
}

async fn run(
    engine: Arc<Mount>,
    input: RunArgs,
    ctx: ExecutionContext,
) -> Result<Report, ToolError> {
    let _permit = ctx.admission;
    let RunArgs {
        program,
        args,
        cwd,
        read_dirs,
        write_dirs,
        timeout_ms,
        allowed_exit_codes,
        wait_ms,
        output_mode,
        request_key,
    } = input;
    validate_timeouts(timeout_ms, exec::MAX_TIMEOUT_MS, wait_ms)?;
    engine.check_root_live()?;
    let receipt = if let Some(key) = request_key {
        let params = json!({"program":program,"args":args,"cwd":cwd.as_deref().unwrap_or("."),
                    "read_dirs":read_dirs,"write_dirs":write_dirs,"output_mode":output_mode,"timeout_ms":exec::effective_timeout_ms(timeout_ms),"allowed_exit_codes":allowed_exit_codes});
        match jobs::begin(
            engine.as_ref(),
            &key,
            "run_command",
            "run",
            &params,
            wait_ms,
        )
        .await?
        {
            Admission::Leader(guard) => Some(guard),
            Admission::Accepted(snap) => return Ok(super::jobs::snapshot_report(&snap)),
            Admission::Replayed(report) => return Ok(report),
        }
    } else {
        None
    };
    let name = command_label(&program, &args);
    let header = format!("== run_command: {program} ==");
    let validated = exec::validate_exec_args(
        &engine,
        ExecArgs {
            program,
            args,
            cwd,
            read_dirs,
            write_dirs,
            timeout_ms,
            allowed_exit_codes,
        },
    )?;
    let timeout = validated.timeout;
    let engine_task = Arc::clone(&engine);
    let wait = jobs::submit(
        engine,
        JobSpec {
            cwd: Some(validated.logical_cwd()),
            name,
            job_id: None,
            session_id: None,
            worktree_id: None,
            header,
            timeout,
            wait_ms,
            on_queued_abort: None,
            receipt,
        },
        move |job_ctx| async move {
            let mut out =
                exec::run_in_context(&engine_task, &validated, &job_ctx, output_mode).await?;
            out.job_id = job_ctx.job_id.clone();
            Ok(report(&RunCommandOutput::Exec(out)))
        },
    )
    .await?;
    Ok(submission_report(wait))
}

pub(super) fn submission_report(submission: JobSubmission) -> Report {
    match submission {
        JobSubmission::Completed { output, .. } => output,
        JobSubmission::Accepted(snap) => super::jobs::snapshot_report(&snap),
        JobSubmission::Failed { job_id, error } => Report::failed_job(&job_id, error),
    }
}

pub(super) fn report(out: &RunCommandOutput) -> Report {
    let mut report = command_report(out);
    let (outputs, truncated) = match out {
        RunCommandOutput::Exec(exec) => (&exec.outputs, exec.truncated),
        RunCommandOutput::SessionCommand(session) => (&session.outputs, session.truncated),
        _ => return report,
    };
    if truncated {
        report.facts.insert("truncated".into(), true.into());
    }
    if !outputs.is_empty() {
        report.facts.insert("outputs".into(), json!(outputs));
        for log in outputs {
            use crate::execution::command_output::SavedOutput;
            match log {
                SavedOutput::Stored(log) => write!(
                    report.text,
                    "\n{} {}: read_files path={}",
                    if log.complete { "Full" } else { "Partial" },
                    log.name,
                    log.path
                ),
                SavedOutput::Missing {
                    name,
                    dropped_bytes,
                    reason,
                    ..
                } => write!(
                    report.text,
                    "\n{name}: output unavailable ({reason}, {dropped_bytes} bytes dropped)"
                ),
            }
            .unwrap();
        }
    }
    report
}

fn command_report(out: &RunCommandOutput) -> Report {
    let outcome = match out {
        RunCommandOutput::Exec(exec) => {
            return Report::execution(render(out), exec.outcome.clone(), exec.job_id.as_deref());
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
        RunCommandOutput::Aborted(outcome) => outcome.clone(),
    };
    let job_id = match out {
        RunCommandOutput::SessionCommand(s) => s.job_id.as_deref(),
        _ => None,
    };
    let mut report = Report::execution(render(out), outcome, job_id);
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
    use super::{RunCommandOutput, render};
    use crate::execution::exec::ExecOutput;
    use crate::execution::session::SessionCommandOutput;

    #[test]
    fn renders_exec_and_session_outputs() {
        assert_eq!(
            render(&RunCommandOutput::Exec(ExecOutput {
                outcome: super::Outcome::Ok { exit_code: Some(0) },
                backend: "bwrap",
                stdout: "ok\n".into(),
                stderr: String::new(),
                outputs: vec![],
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
                outputs: vec![],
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
