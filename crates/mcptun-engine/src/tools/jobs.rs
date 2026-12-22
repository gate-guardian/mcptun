use std::fmt::Write;
use std::sync::Arc;

use mcptun_protocol::ContentBlock;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Mount;
use crate::error::ToolError;
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};
use mcptun_runtime::admission::AdmissionClass;
use mcptun_runtime::jobs::{JobListEntry, JobSnapshot, JobStatus, Observation, RecoverReport};
use mcptun_runtime::report::{Outcome, Report};

use mcptun_runtime::jobs::{Cancellation, JobPage, WaitCondition, cancel, list, observe, recover};
use mcptun_runtime::jobs::{JobTarget, ListStatus, WaitMode, WakeOn};

/// `jobs` action union.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum JobsArgs {
    /// Read targets in order. Positive wait_ms waits for any (default) or all targets.
    Observe {
        /// Each job_id must be distinct.
        #[schemars(length(min = 1, max = 32))]
        targets: Vec<JobTarget>,
        /// Wait until any target (default) or all targets satisfy wake_on.
        #[serde(default)]
        mode: WaitMode,
        /// Wake on completion (default), a change, or new output.
        #[serde(default)]
        wake_on: WakeOn,
        /// Foreground wait only, in milliseconds. Zero or omitted reads immediately.
        #[serde(default)]
        #[schemars(range(min = 0, max = 300000))]
        wait_ms: Option<u64>,
        /// Shared event budget (default 16384). Retry with required_bytes and the same cursor if needed.
        #[serde(default)]
        #[schemars(range(min = 1, max = 65536))]
        max_bytes: Option<usize>,
    },
    /// Active jobs first, newest first within each group. Repeat the filter with next_cursor.
    List {
        /// Filter jobs by lifecycle status. Keep the filter unchanged across pages.
        #[serde(default)]
        status: ListStatus,
        /// Page size (default 20).
        #[schemars(range(min = 1, max = 100))]
        limit: Option<usize>,
        /// Opaque cursor from the previous list page.
        cursor: Option<String>,
    },
    /// Request cancellation of a queued or running job.
    Cancel {
        /// Job to cancel, from submission or jobs list.
        job_id: String,
        /// Wait for termination up to this many milliseconds. Zero returns immediately.
        #[serde(default)]
        #[schemars(range(min = 0, max = 300000))]
        wait_ms: u64,
    },
    /// Recover a receipt without running anything. `latest_cursor` is a watermark.
    /// Resume with your last delivered `next_cursor`, or 0 for the first read.
    Recover {
        /// Retry key originally supplied to the operation.
        request_key: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JobsOutput {
    Observation(Observation),
    Recovered(RecoverReport),
    List {
        jobs: Vec<JobListEntry>,
        next_cursor: Option<String>,
    },
    Cancel {
        job_id: String,
        status: String,
        exit_code: Option<i32>,
        note: Option<&'static str>,
    },
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    let caps = registry.capabilities();
    let control = caps.exec || registry.external;
    let recover = control || caps.edit || caps.delete;
    registry.register_async(
        ToolMeta {
            name: "jobs",
            capability: ToolCapability::Mount,
            description: ToolDescription::Static(if control {
                "List jobs, observe targets with optional wait_ms, cancel a job, or recover a request_key receipt."
            } else {
                "Recover a request_key receipt without repeating a change."
            }),
            annotations: ToolAnnotations::Static(if control {
                || json!({"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false})
            } else {
                || json!({"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true})
            }),
        },
        |mount, args| async move { execute(mount, args).await.map(|out| report(&out)) },
        &[
            ("observe", control, AdmissionClass::Wait),
            ("list", control, AdmissionClass::Query),
            ("cancel", control, AdmissionClass::Control),
            ("recover", recover, AdmissionClass::Query),
        ],
    );
}

pub(crate) async fn execute(engine: Arc<Mount>, args: JobsArgs) -> Result<JobsOutput, ToolError> {
    match args {
        JobsArgs::Recover { request_key } => {
            engine.check_root_live()?;
            recover(engine.as_ref(), &request_key).map(JobsOutput::Recovered)
        }
        JobsArgs::Observe {
            targets,
            mode,
            wake_on,
            wait_ms,
            max_bytes,
        } => {
            let wait = wait_ms.filter(|&ms| ms > 0).map(|wait_ms| WaitCondition {
                mode,
                wake_on,
                wait_ms,
            });
            observe(&engine.tasks.jobs, targets, max_bytes, wait)
                .await
                .map(JobsOutput::Observation)
        }
        JobsArgs::List {
            status,
            limit,
            cursor,
        } => list(
            &engine.tasks.jobs,
            status,
            limit.unwrap_or(20),
            cursor.as_deref(),
        )
        .map(|JobPage { jobs, next_cursor }| JobsOutput::List { jobs, next_cursor }),
        JobsArgs::Cancel { job_id, wait_ms } => {
            if wait_ms > 300_000 {
                return Err(ToolError::InvalidInput("wait_ms must be 0..=300000".into()));
            }
            // Preserve cancellation even if foreground observers already fill the wait quota.
            let permit = (wait_ms > 0)
                .then(|| engine.tasks.quotas.try_acquire_wait())
                .flatten();
            let wait_ms = if permit.is_some() { wait_ms } else { 0 };
            let Cancellation {
                job_id,
                status,
                note,
                exit_code,
            } = cancel(&engine.tasks.jobs, &job_id, wait_ms).await?;
            Ok(JobsOutput::Cancel {
                job_id,
                status,
                note,
                exit_code,
            })
        }
    }
}

fn report(out: &JobsOutput) -> Report {
    let mut report = Report::from(render(out));
    match out {
        JobsOutput::Recovered(rep) => {
            if let Some(facts) = &rep.direct_facts {
                report.facts = facts.clone();
            }
            if rep.truncated {
                report.facts.insert("truncated".into(), true.into());
            }
            report.facts.insert("status".into(), json!(rep.status));
            report
                .facts
                .insert("history_expired".into(), json!(rep.history_expired));
            if let Some(id) = &rep.job_id {
                report.facts.insert("job_id".into(), json!(id));
            }
            if let Some(id) = &rep.session_id {
                report.facts.insert(session_field(id).into(), json!(id));
            }
            if let Some(id) = &rep.worktree_id {
                report.facts.insert("worktree_id".into(), json!(id));
            }
            if let Some(code) = rep.error_code {
                report.facts.insert("error_code".into(), json!(code));
            }
            if let Some(cursor) = rep.latest_cursor {
                report.facts.insert("latest_cursor".into(), json!(cursor));
            }
        }
        JobsOutput::Cancel {
            job_id,
            status,
            exit_code,
            ..
        } => {
            if let Some(code) = exit_code {
                report.facts.insert("exit_code".into(), json!(code));
            }
            report.facts.insert("job_id".into(), json!(job_id));
            report.facts.insert("status".into(), json!(status));
        }
        JobsOutput::List { jobs, next_cursor } => {
            if let Some(cursor) = next_cursor {
                report.facts.insert("next_cursor".into(), json!(cursor));
            }
            let jobs: Vec<_> = jobs
                .iter()
                .map(|j| json!({"job_id": j.job_id, "status": j.status, "name":j.name,"cwd":j.cwd,"elapsed_ms":j.elapsed_ms}))
                .collect();
            report.facts.insert("jobs".into(), Value::Array(jobs));
        }
        JobsOutput::Observation(obs) => {
            if let Some((reason, _)) = obs.wake {
                report.facts.insert("wake".into(), json!(reason.as_str()));
            }
            let mut jobs = Vec::with_capacity(obs.jobs.len());
            for j in &obs.jobs {
                let mut entry = j.delivery.facts.clone();
                entry.insert("job_id".into(), json!(j.job_id));
                entry.insert("status".into(), json!(j.status));
                insert_outcome(&mut entry, j.outcome.as_ref());
                entry.insert("truncated".into(), json!(j.truncated));
                entry.insert("next_cursor".into(), json!(j.next_cursor));
                entry.insert("latest_cursor".into(), json!(j.latest_cursor));
                entry.insert("has_more".into(), json!(j.has_more));
                entry.insert("required_bytes".into(), json!(j.required_bytes));
                entry.insert("gap".into(), j.gap.map_or(Value::Null, |gap| json!({
                    "missed_from": gap.missed_from, "missed_through": gap.missed_through,
                    "available_from": gap.available_from, "available_through": gap.available_through,
                })));
                if let Some(id) = &j.session_id {
                    entry.insert(session_field(id).into(), json!(id));
                }
                if let Some(id) = &j.worktree_id {
                    entry.insert("worktree_id".into(), json!(id));
                }
                jobs.push(Value::Object(entry));
                if !j.delivery.blocks.is_empty() {
                    if obs.jobs.len() > 1 {
                        report.attachments.push(ContentBlock::Text {
                            text: format!("# job {} attachments", j.job_id),
                        });
                    }
                    report.attachments.extend_from_slice(&j.delivery.blocks);
                }
            }
            report.facts.insert("jobs".into(), Value::Array(jobs));
        }
    }
    report
}

fn insert_outcome(fields: &mut serde_json::Map<String, Value>, outcome: Option<&Outcome>) {
    if let Some(outcome) = outcome {
        if let Some(code) = outcome.exit_code() {
            fields.insert("exit_code".into(), json!(code));
        }
        match outcome {
            Outcome::Error {
                error_code: Some(code),
                ..
            } => {
                fields.insert("error_code".into(), json!(code));
            }
            Outcome::Signaled => {
                fields.insert("signaled".into(), true.into());
            }
            _ => {}
        }
    }
}

fn session_field(id: &str) -> &'static str {
    if id.starts_with(crate::harness::ID_PREFIX) {
        "agent_id"
    } else {
        "session_id"
    }
}

pub(crate) fn snapshot_report(snap: &JobSnapshot) -> Report {
    let mut report = Report::from(render_snapshot(snap));
    snap.delivery.clone().append_to(&mut report);
    insert_outcome(&mut report.facts, snap.outcome.as_ref());
    report.facts.insert("job_id".into(), json!(snap.job_id));
    report.facts.insert("status".into(), json!(snap.status));
    report
        .facts
        .insert("truncated".into(), json!(snap.truncated));
    if let Some(id) = &snap.session_id {
        report.facts.insert(session_field(id).into(), json!(id));
    }
    if let Some(id) = &snap.worktree_id {
        report.facts.insert("worktree_id".into(), json!(id));
    }
    report.submission(&snap.job_id, snap.status)
}

fn render_outcome(text: &mut String, outcome: &Option<Outcome>) {
    let Some(outcome) = outcome else { return };
    match outcome {
        Outcome::Ok { exit_code } => {
            text.push_str("ok");
            if let Some(code) = exit_code {
                write!(text, " exit={code}").unwrap();
            }
        }
        Outcome::Error {
            error,
            error_code,
            exit_code,
        } => {
            write!(text, "error ({error})").unwrap();
            if let Some(code) = error_code {
                write!(text, " code={code:?}").unwrap();
            }
            if let Some(code) = exit_code {
                write!(text, " exit={code}").unwrap();
            }
        }
        Outcome::Signaled => text.push_str("error (terminated by signal)"),
        Outcome::Cancelled => text.push_str("cancelled"),
        Outcome::Timeout => text.push_str("timeout"),
        Outcome::Unknown { error } => write!(text, "unknown ({error})").unwrap(),
    }
    text.push('\n');
}

fn render(out: &JobsOutput) -> String {
    match out {
        JobsOutput::Cancel {
            job_id,
            status,
            note,
            exit_code,
        } => {
            let mut text = format!("# job {job_id} ({status})\n");
            if let Some(code) = exit_code {
                writeln!(text, "exit_code={code}").unwrap();
            }
            if let Some(n) = note {
                text.push_str(&format!("note: {n}\n"));
            }
            text
        }
        JobsOutput::List { jobs, next_cursor } => {
            let mut text = String::from("# jobs\n");
            for j in jobs {
                writeln!(
                    text,
                    "{}  {}  {:.1}s  {}  {}",
                    j.job_id,
                    j.status.as_str(),
                    j.elapsed_ms as f64 / 1000.0,
                    j.cwd.as_deref().unwrap_or("-"),
                    j.name
                )
                .unwrap();
            }
            if let Some(cursor) = next_cursor {
                writeln!(text, "next_cursor={cursor}").unwrap();
            }
            text
        }
        JobsOutput::Observation(obs) => {
            let mut text = match obs.wake {
                Some((reason, mode)) => {
                    let mode_s = match mode {
                        WaitMode::Any => "any",
                        WaitMode::All => "all",
                    };
                    format!("# wait wake={} mode={mode_s}\n", reason.as_str())
                }
                None => String::from("# job_events\n"),
            };
            for j in &obs.jobs {
                write!(
                    text,
                    "job {} ({}) next_cursor={} latest_cursor={}",
                    j.job_id,
                    j.status.as_str(),
                    j.next_cursor,
                    j.latest_cursor
                )
                .unwrap();
                if let Some(elapsed) = j.elapsed_ms {
                    write!(text, " elapsed_ms={elapsed}").unwrap();
                }
                if let Some(sid) = &j.session_id {
                    write!(text, " session={sid}").unwrap();
                }
                if let Some(id) = &j.worktree_id {
                    write!(text, " worktree_id={id}").unwrap();
                }
                if j.has_more {
                    text.push_str(" has_more=true");
                }
                if let Some(bytes) = j.required_bytes {
                    write!(text, " required_bytes={bytes}").unwrap();
                }
                if j.truncated {
                    text.push_str(" truncated=true");
                }
                text.push('\n');
                if let Some(gap) = j.gap {
                    writeln!(
                        text,
                        "gap: missed={}..={} available={}..={}",
                        gap.missed_from,
                        gap.missed_through,
                        gap.available_from,
                        gap.available_through
                    )
                    .unwrap();
                }
                if let Some(outputs) = j.delivery.facts.get("outputs").and_then(Value::as_array) {
                    for output in outputs {
                        if let Some(path) = output["path"].as_str() {
                            writeln!(text, "read_files path={path}").unwrap();
                        } else if let Some(reason) = output["reason"].as_str() {
                            writeln!(text, "output unavailable: {reason}").unwrap();
                        }
                    }
                }
                for ev in &j.events {
                    write!(text, "[{}]", ev.seq).unwrap();
                    if ev.stream == mcptun_runtime::events::StreamKind::System {
                        write!(text, " [+{}ms]", ev.elapsed_ms).unwrap();
                    }
                    let line = ev.text.strip_suffix('\n').unwrap_or(&ev.text);
                    writeln!(text, " {}: {line}", ev.stream.as_str()).unwrap();
                }
                if j.status != JobStatus::Cancelled {
                    render_outcome(&mut text, &j.outcome);
                }
                if let Some(err) = &j.error
                    && err != "job cancelled"
                    && err != "job cancelled while queued"
                {
                    writeln!(text, "error: {err}").unwrap();
                }
            }
            text
        }
        JobsOutput::Recovered(rep) => {
            let mut text = format!(
                "# recover key={} status={}",
                rep.request_key,
                rep.status.as_str()
            );
            if let Some(tool) = &rep.tool {
                write!(text, " tool={tool}").unwrap();
            }
            if let Some(action) = &rep.action {
                write!(text, " action={action}").unwrap();
            }
            if let Some(job_id) = &rep.job_id {
                write!(text, " job_id={job_id}").unwrap();
            }
            if let Some(session_id) = &rep.session_id {
                write!(text, " {}={session_id}", session_field(session_id)).unwrap();
            }
            if let Some(id) = &rep.worktree_id {
                write!(text, " worktree_id={id}").unwrap();
            }
            if let Some(cursor) = rep.latest_cursor {
                write!(text, " latest_cursor={cursor}").unwrap();
            }
            if rep.history_expired {
                text.push_str(" history=expired");
            }
            if rep.truncated {
                text.push_str(" truncated=true");
            }
            text.push('\n');
            if rep.status == JobStatus::Unknown {
                text.push_str("Execution is unconfirmed. Inspect the workspace before retrying.\n");
            }
            if let Some(code) = rep.error_code {
                writeln!(text, "error_code: {code:?}").unwrap();
            }
            if let Some(err) = &rep.error {
                writeln!(text, "error: {err}").unwrap();
            }
            if let Some(summary) = &rep.summary {
                text.push_str(summary);
                if !summary.ends_with('\n') {
                    text.push('\n');
                }
            }
            text
        }
    }
}

pub(crate) fn render_snapshot(snap: &JobSnapshot) -> String {
    let mut text = format!("# job {} ({})", snap.job_id, snap.status.as_str());
    if let Some(session_id) = &snap.session_id {
        write!(text, " session={session_id}").unwrap();
    }
    if let Some(id) = &snap.worktree_id {
        write!(text, " worktree_id={id}").unwrap();
    }
    if let Some(end) = snap.finished_ms {
        write!(text, " elapsed_ms={}", end.saturating_sub(snap.created_ms)).unwrap();
    }
    text.push('\n');
    if !snap.status.is_done() {
        writeln!(
            text,
            "note: poll via jobs observe with targets=[{{\"job_id\":\"{}\"}}]",
            snap.job_id
        )
        .unwrap();
    }
    render_outcome(&mut text, &snap.outcome);
    if let Some(e) = &snap.error {
        text.push_str(&format!("error: {e}\n"));
    }
    if snap.truncated {
        text.push_str("[output truncated]\n");
    }
    text.push_str(&snap.output);
    text
}

#[cfg(test)]
mod tests {
    use super::{JobSnapshot, JobStatus, Outcome, render_snapshot};

    #[test]
    fn renders_compact_jobs_text() {
        let out = render_snapshot(&JobSnapshot {
            cwd: None,
            delivery: Default::default(),
            job_id: "job_1".into(),
            name: "cargo".into(),
            status: JobStatus::Ok,
            session_id: None,
            worktree_id: None,
            created_ms: 1,
            finished_ms: Some(2),
            outcome: Some(Outcome::Ok { exit_code: Some(0) }),
            output: "== cargo test ==\npassed\n".into(),
            truncated: false,
            error: None,
        });
        assert!(out.starts_with("# job job_1 (ok) elapsed_ms=1\n"));
        assert!(out.contains("ok exit=0"));
        assert!(out.contains("passed"));
    }
}
