use std::fmt::Write;
use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use mcptun_protocol::{Capabilities, ContentBlock};
use mcptun_runtime::artifact::ArtifactChunk;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::WorkspaceEngine;
use crate::error::ToolError;
use crate::registry::{
    JobVerification, ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry,
};
use crate::runtime::admission::AdmissionClass;
use crate::runtime::jobs::{
    self, JobListEntry, JobSnapshot, JobStatus, Observation, RecoverReport, StepKind, StepResult,
};
use crate::runtime::report::{AllowedExitCodes, Outcome, Report};

/// One step of a `jobs start` plan.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum JobStep {
    /// Sandboxed execve program+argv — same rules as run_command "run".
    Exec {
        program: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        cwd: Option<String>,
        /// Step budget in milliseconds. Default 300000, max 600000, bounded by the job deadline.
        #[serde(default)]
        #[schemars(range(min = 100, max = 600000))]
        timeout_ms: Option<u64>,
        /// Successful exit codes (default [0]). Cannot override failed tests, timeouts or signals.
        #[serde(default)]
        allowed_exit_codes: AllowedExitCodes,
    },
    /// Invoke another workspace tool ("jobs" itself is not allowed).
    Tool {
        tool: String,
        #[serde(default)]
        arguments: Value,
    },
}

/// One tool invocation inside `jobs parallel`.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct JobToolCall {
    /// Any workspace tool except "jobs".
    pub tool: String,
    #[serde(default)]
    pub arguments: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WaitMode {
    #[default]
    Any,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WakeOn {
    #[default]
    Done,
    Change,
    Output,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct JobTarget {
    #[schemars(length(min = 1))]
    pub job_id: String,
    /// Resume after the last delivered next_cursor. Defaults to 0.
    #[serde(default)]
    pub cursor: u64,
}

/// `jobs` action union.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum JobsArgs {
    /// Start a multi-step background job; returns job_id immediately. Steps run in order; a failed step stops the job unless continue_on_error=true.
    Start {
        steps: Vec<JobStep>,
        #[serde(default)]
        group: Option<String>,
        /// Job-wide deadline including queue wait. Default 600000 (10 min), max 21600000 (6 h).
        #[serde(default)]
        #[schemars(range(min = 1000, max = 21600000))]
        timeout_ms: Option<u64>,
        #[serde(default)]
        continue_on_error: bool,
        /// Optional idempotency key for safe retry without duplicate job creation.
        #[serde(default)]
        request_key: Option<String>,
    },
    /// Wait for any (default) or all targets. Returns the same ordered jobs as get, plus wake.
    Wait {
        /// Each job_id must be distinct.
        #[schemars(length(min = 1, max = 32))]
        targets: Vec<JobTarget>,
        #[serde(default)]
        mode: WaitMode,
        /// Wake on completion (default), a change, or new output.
        #[serde(default)]
        wake_on: WakeOn,
        /// Foreground wait only, in milliseconds. Default 30000.
        #[serde(default)]
        #[schemars(range(min = 100, max = 300000))]
        wait_ms: Option<u64>,
        /// Shared event budget (default 16384). Retry with required_bytes and the same cursor if needed.
        #[serde(default)]
        #[schemars(range(min = 1, max = 65536))]
        max_bytes: Option<usize>,
    },
    /// Read status and incremental output immediately, in target order.
    Get {
        /// Each job_id must be distinct.
        #[schemars(length(min = 1, max = 32))]
        targets: Vec<JobTarget>,
        /// Shared event budget (default 16384). Retry with required_bytes and the same cursor if needed.
        #[serde(default)]
        #[schemars(range(min = 1, max = 65536))]
        max_bytes: Option<usize>,
    },
    /// List jobs newest-first, optionally filtered by group.
    List {
        #[serde(default)]
        group: Option<String>,
    },
    /// Request cancellation: queued jobs cancel immediately; running jobs are killed at the next step boundary.
    Cancel { job_id: String },
    /// Run independent tool calls concurrently. Returns the job snapshot. If still running at timeout_ms, poll the job_id with get or wait.
    Parallel {
        calls: Vec<JobToolCall>,
        /// Foreground wait only (default 30000, max 300000). The job has a separate 10-minute deadline.
        #[serde(default)]
        #[schemars(range(min = 100, max = 300000))]
        timeout_ms: Option<u64>,
        /// Optional idempotency key for safe retry without duplicate job creation.
        #[serde(default)]
        request_key: Option<String>,
    },
    /// Recover a receipt without running anything. `latest_cursor` is a watermark.
    /// Resume with your last delivered `next_cursor`, or 0 for the first read.
    Recover { request_key: String },
    /// Read original bytes from this mount, or a PNG thumbnail (offset 0).
    ReadArtifact {
        artifact_id: String,
        #[serde(default)]
        offset: usize,
        #[schemars(range(min = 1, max = 524288))]
        max_bytes: Option<usize>,
        #[serde(default)]
        thumbnail: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JobsOutput {
    Artifact(ArtifactChunk),
    Started {
        job_id: String,
        status: JobStatus,
    },
    Snapshot(JobSnapshot),
    Observation(Observation),
    Recovered(RecoverReport),
    List {
        jobs: Vec<JobListEntry>,
    },
    Cancel {
        job_id: String,
        status: String,
        note: Option<&'static str>,
    },
}

#[derive(Clone, Copy)]
pub(crate) struct JobsAccess {
    plans: bool,
    control: bool,
    recover: bool,
}

impl JobsAccess {
    pub(crate) fn new(caps: &Capabilities, external: bool) -> Self {
        let control = caps.exec || external;
        Self {
            plans: caps.exec,
            control,
            recover: control || caps.edit || caps.delete,
        }
    }

    pub(crate) fn check(self, action: &str) -> Result<(), ToolError> {
        let (allowed, required) = match action {
            "read_artifact" => return Ok(()),
            "recover" => (self.recover, "edit, delete, exec or a local extension"),
            "get" | "list" | "cancel" | "wait" => {
                (self.control, "exec or an authorized job producer")
            }
            "start" | "parallel" => (self.plans, "exec capability"),
            _ => return Err(ToolError::InvalidInput("unknown jobs action".into())),
        };
        if !allowed {
            return Err(ToolError::PermissionDenied(format!(
                "this jobs action requires {required}"
            )));
        }
        Ok(())
    }

    pub(crate) fn authorize(self, args: &JobsArgs) -> Result<(), ToolError> {
        self.check(match args {
            JobsArgs::ReadArtifact { .. } => "read_artifact",
            JobsArgs::Start { .. } => "start",
            JobsArgs::Parallel { .. } => "parallel",
            JobsArgs::Recover { .. } => "recover",
            JobsArgs::Get { .. } => "get",
            JobsArgs::List { .. } => "list",
            JobsArgs::Wait { .. } => "wait",
            JobsArgs::Cancel { .. } => "cancel",
        })
    }

    fn description(self) -> String {
        let mut text = String::from(
            "Read mount-owned results with \"read_artifact\". Use next_offset for the next byte segment or thumbnail=true for a preview.",
        );
        if self.control {
            text.push_str(" Use \"list\" to find jobs. Pass targets to \"get\" for immediate status and output or \"wait\" to wait for changes. End a request to stop waiting. Only \"cancel\" requests that the job stop.");
        }
        if self.plans {
            text.push_str(" \"start\" runs a step plan. \"parallel\" fans out tool calls.");
        }
        if self.recover {
            text.push_str(" \"recover\" reads a request_key receipt without re-executing.");
        }
        text
    }

    fn annotations(self) -> Value {
        json!({
            "readOnlyHint": !self.control,
            "destructiveHint": self.control,
            "idempotentHint": !self.control
        })
    }

    pub(crate) fn configure(self, def: &mut mcptun_protocol::ToolDefinition) {
        def.description = self.description();
        def.annotations = self.annotations();
        if let Some(actions) = def.input_schema["oneOf"].as_array_mut() {
            actions.retain(|schema| {
                schema["properties"]["action"]["const"]
                    .as_str()
                    .is_some_and(|name| self.check(name).is_ok())
            });
        }
    }
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    let entry = registry.register_async(
        ToolMeta {
            name: "jobs",
            capability: ToolCapability::Mount,
            allow_in_job: false,
            description: ToolDescription::Dynamic(|caps| {
                JobsAccess::new(caps, false).description()
            }),
            annotations: ToolAnnotations::Dynamic(|caps| {
                JobsAccess::new(caps, false).annotations()
            }),
        },
        |engine, args| async move {
            let submission = matches!(args, JobsArgs::Start { .. } | JobsArgs::Parallel { .. });
            execute(engine, args).await.map(|out| (out, submission))
        },
        |(out, submission)| report(out, *submission),
        |args| {
            (
                JobVerification::BeforeDispatch,
                match args {
                    JobsArgs::Cancel { .. } => AdmissionClass::Control,
                    JobsArgs::Get { .. }
                    | JobsArgs::List { .. }
                    | JobsArgs::Recover { .. }
                    | JobsArgs::ReadArtifact { .. } => AdmissionClass::Query,
                    JobsArgs::Wait { .. } => AdmissionClass::Wait,
                    JobsArgs::Start { .. } | JobsArgs::Parallel { .. } => AdmissionClass::Execute,
                },
            )
        },
    );
    entry.action_classes = &[
        ("cancel", AdmissionClass::Control),
        ("get", AdmissionClass::Query),
        ("list", AdmissionClass::Query),
        ("recover", AdmissionClass::Query),
        ("read_artifact", AdmissionClass::Query),
        ("wait", AdmissionClass::Wait),
    ];
}

pub(crate) async fn execute(
    engine: Arc<WorkspaceEngine>,
    args: JobsArgs,
) -> Result<JobsOutput, ToolError> {
    jobs::dispatch(engine, args).await
}

fn report(out: &JobsOutput, submission: bool) -> Report {
    if let JobsOutput::Artifact(chunk) = out {
        return artifact_report(chunk);
    }
    if let JobsOutput::Snapshot(snap) = out {
        return snapshot_report(snap, submission);
    }
    let mut report = Report::from(render(out));
    match out {
        JobsOutput::Started { job_id, status } => return report.submission(job_id, *status),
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
                if submission {
                    report = report.submission(id, rep.status);
                }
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
        JobsOutput::Cancel { job_id, status, .. } => {
            report.facts.insert("job_id".into(), json!(job_id));
            report.facts.insert("status".into(), json!(status));
        }
        JobsOutput::List { jobs } => {
            let jobs: Vec<_> = jobs
                .iter()
                .map(|j| json!({"job_id": j.job_id, "status": j.status}))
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
                entry.insert("steps".into(), step_facts(&j.step_results));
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
        JobsOutput::Snapshot(_) | JobsOutput::Artifact(_) => unreachable!(),
    }
    report
}

fn artifact_report(chunk: &ArtifactChunk) -> Report {
    let meta = &chunk.artifact;
    let count = chunk.bytes.len();
    let next = if chunk.preview {
        0
    } else {
        chunk.offset + count
    };
    let complete = !chunk.preview && next == meta.length;
    let mut report = Report::from(format!(
        "artifact_id={} length={} sha256={} offset={} bytes={} next_offset={} complete={} thumbnail={}",
        meta.artifact_id,
        meta.length,
        meta.sha256,
        chunk.offset,
        count,
        next,
        complete,
        chunk.preview
    ));
    report.facts = json!({
        "artifact": meta, "offset": chunk.offset, "bytes": count,
        "next_offset": next, "complete": complete, "thumbnail": chunk.preview
    })
    .as_object()
    .unwrap()
    .clone();
    let data = STANDARD.encode(&chunk.bytes);
    if chunk.preview
        || (complete
            && chunk.offset == 0
            && matches!(meta.mime_type.as_str(), "image/png" | "image/jpeg"))
    {
        report.attachments.push(ContentBlock::Image {
            data,
            mime_type: if chunk.preview {
                "image/png".into()
            } else {
                meta.mime_type.clone()
            },
        });
    } else {
        report.facts.insert("encoding".into(), json!("base64"));
        report.attachments.push(ContentBlock::Text { text: data });
    }
    report
}

fn step_facts(steps: &[StepResult]) -> Value {
    Value::Array(
        steps
            .iter()
            .map(|step| {
                let mut facts = json!(step);
                // The diagnostic is already in the transcript and may be very large.
                facts.as_object_mut().unwrap().remove("error");
                facts
            })
            .collect(),
    )
}

fn session_field(id: &str) -> &'static str {
    if id.starts_with(crate::harness::ID_PREFIX) {
        "agent_id"
    } else {
        "session_id"
    }
}

pub(crate) fn snapshot_report(snap: &JobSnapshot, submission: bool) -> Report {
    let mut report = Report::from(render_snapshot(snap));
    snap.delivery.clone().append_to(&mut report);
    report.facts.insert("job_id".into(), json!(snap.job_id));
    report.facts.insert("status".into(), json!(snap.status));
    report
        .facts
        .insert("steps".into(), step_facts(&snap.step_results));
    report
        .facts
        .insert("truncated".into(), json!(snap.truncated));
    if let Some(id) = &snap.session_id {
        report.facts.insert(session_field(id).into(), json!(id));
    }
    if let Some(id) = &snap.worktree_id {
        report.facts.insert("worktree_id".into(), json!(id));
    }
    if submission {
        report = report.submission(&snap.job_id, snap.status);
    }
    report
}

fn render_step_results(text: &mut String, step_results: &[StepResult]) {
    for s in step_results {
        let kind = match s.kind {
            StepKind::Exec => "exec",
            StepKind::Tool => "tool",
        };
        write!(text, "step {} {kind}: ", s.index).unwrap();
        match &s.outcome {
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
        if let Some(evidence) = s.evidence {
            write!(text, " {evidence}").unwrap();
        }
        text.push('\n');
    }
}

pub(crate) fn render(out: &JobsOutput) -> String {
    match out {
        JobsOutput::Artifact(chunk) => artifact_report(chunk).text,
        JobsOutput::Started { job_id, status } => {
            format!("# job {job_id} ({})\n", status.as_str())
        }
        JobsOutput::Cancel {
            job_id,
            status,
            note,
        } => {
            let mut text = format!("# job {job_id} ({status})\n");
            if let Some(n) = note {
                text.push_str(&format!("note: {n}\n"));
            }
            text
        }
        JobsOutput::List { jobs } => {
            let mut text = String::from("# jobs\n");
            for j in jobs {
                text.push_str(&format!(
                    "{}  {}{}{}\n",
                    j.job_id,
                    j.status.as_str(),
                    j.group
                        .as_deref()
                        .map(|g| format!("  group={g}"))
                        .unwrap_or_default(),
                    j.error
                        .as_deref()
                        .map(|e| format!("  error={e}"))
                        .unwrap_or_default(),
                ));
            }
            text
        }
        JobsOutput::Snapshot(snap) => render_snapshot(snap),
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
                if let Some(group) = &j.group {
                    write!(text, " group={group}").unwrap();
                }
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
                for ev in &j.events {
                    write!(text, "[{}]", ev.seq).unwrap();
                    if let Some(step) = ev.step {
                        write!(text, " step={step}").unwrap();
                    }
                    let line = ev.text.strip_suffix('\n').unwrap_or(&ev.text);
                    writeln!(text, " {}: {line}", ev.stream.as_str()).unwrap();
                }
                render_step_results(&mut text, &j.step_results);
                if let Some(err) = &j.error {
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

fn render_snapshot(snap: &JobSnapshot) -> String {
    let mut text = format!("# job {} ({})", snap.job_id, snap.status.as_str());
    if let Some(group) = &snap.group {
        write!(text, " group={group}").unwrap();
    }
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
            "note: poll via jobs get or wait with targets=[{{\"job_id\":\"{}\"}}]",
            snap.job_id
        )
        .unwrap();
    }
    render_step_results(&mut text, &snap.step_results);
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
    use super::{JobSnapshot, JobStatus, JobsOutput, Outcome, StepKind, render};
    use crate::runtime::jobs::StepResult;

    #[test]
    fn renders_compact_jobs_text() {
        let out = render(&JobsOutput::Snapshot(JobSnapshot {
            delivery: Default::default(),
            job_id: "job_1".into(),
            status: JobStatus::Ok,
            group: Some("checks".into()),
            session_id: None,
            worktree_id: None,
            created_ms: 1,
            finished_ms: Some(2),
            step_results: vec![StepResult {
                index: 0,
                kind: StepKind::Exec,
                outcome: Outcome::Ok { exit_code: Some(0) },
                evidence: None,
            }],
            output: "== step 0: cargo test ==\npassed\n".into(),
            truncated: false,
            error: None,
        }));
        assert!(out.starts_with("# job job_1 (ok) group=checks elapsed_ms=1\n"));
        assert!(out.contains("step 0 exec: ok exit=0"));
        assert!(out.contains("passed"));
    }
}
