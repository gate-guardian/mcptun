use std::sync::Arc;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::WorkspaceEngine;
use crate::error::ToolError;
use crate::jobs::{self, JobListEntry, JobSnapshot, JobStatus, StepResult};
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};

/// One step of a `jobs start` plan.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum JobStep {
    /// Sandboxed execve program+argv — same rules as run_command "run".
    Exec {
        program: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
    /// Invoke another workspace tool ("jobs" itself is not allowed).
    Tool {
        tool: String,
        #[serde(default)]
        arguments: Value,
    },
}

/// One tool invocation inside `jobs parallel`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct JobToolCall {
    /// Any workspace tool except "jobs".
    pub tool: String,
    #[serde(default)]
    pub arguments: Value,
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
        continue_on_error: Option<bool>,
    },
    /// Wait for a job to finish, then return its snapshot (status/result/output tail). Default 30000, max 300000; returns early on completion.
    Wait {
        job_id: String,
        #[serde(default)]
        #[schemars(range(min = 100, max = 300000))]
        timeout_ms: Option<u64>,
    },
    /// Snapshot a job's state without waiting.
    Get { job_id: String },
    /// List jobs newest-first, optionally filtered by group.
    List {
        #[serde(default)]
        group: Option<String>,
    },
    /// Request cancellation: queued jobs cancel immediately; running jobs are killed at the next step boundary.
    Cancel { job_id: String },
    /// Run independent tool calls concurrently. Returns {results:[...]} once all finish; calls still running at timeout_ms are folded into a background job and its job_id is returned.
    Parallel {
        calls: Vec<JobToolCall>,
        /// Foreground wait only (default 30000, max 300000). The job has a separate 10-minute deadline.
        #[serde(default)]
        #[schemars(range(min = 100, max = 300000))]
        timeout_ms: Option<u64>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JobsOutput {
    Started {
        job_id: String,
        status: JobStatus,
    },
    Snapshot(JobSnapshot),
    List {
        jobs: Vec<JobListEntry>,
    },
    Cancel {
        job_id: String,
        status: String,
        note: Option<&'static str>,
    },
    ParallelRunning {
        job_id: String,
        status: JobStatus,
        note: &'static str,
    },
    ParallelDone {
        job_id: String,
        status: JobStatus,
        results: Vec<StepResult>,
        output: String,
    },
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_async(
        ToolMeta {
            name: "jobs",
            capability: ToolCapability::Exec,
            allow_in_job: false,
            description: ToolDescription::Static(
                "Background job control. \"start\" runs a step plan (exec steps sandboxed; tool steps call other workspace tools); \"wait\"/\"get\" poll status+output tail; \"list\"/\"cancel\" manage. \"parallel\" fans out tool calls concurrently. Long-running commands belong here, not in run_command.",
            ),
            annotations: ToolAnnotations::Static(|| {
                json!({ "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false })
            }),
        },
        execute,
        render,
    );
}

pub(crate) async fn execute(
    engine: Arc<WorkspaceEngine>,
    args: JobsArgs,
) -> Result<JobsOutput, ToolError> {
    jobs::dispatch(engine, args).await
}

pub(crate) fn render(out: &JobsOutput) -> String {
    match out {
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
        JobsOutput::ParallelRunning {
            job_id,
            status,
            note,
        } => {
            format!("# job {job_id} ({})\nnote: {note}\n", status.as_str())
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
        JobsOutput::ParallelDone {
            status,
            results,
            output,
            ..
        } => {
            let mut text = format!("# parallel (status: {})\n", status.as_str());
            for r in results {
                text.push_str(&format!(
                    "step {}: {}{}\n",
                    r.index,
                    r.status,
                    r.error
                        .as_deref()
                        .map(|e| format!(" ({e})"))
                        .unwrap_or_default()
                ));
            }
            if !output.is_empty() {
                text.push_str(output);
            }
            text
        }
        JobsOutput::Snapshot(snap) => {
            let mut text = format!("# job {} ({})\n", snap.job_id, snap.status.as_str());
            for s in &snap.step_results {
                text.push_str(&format!(
                    "step {} {}: {}{}{}\n",
                    s.index,
                    s.kind,
                    s.status,
                    s.exit_code
                        .map(|c| format!(" exit={c}"))
                        .unwrap_or_default(),
                    s.error
                        .as_deref()
                        .map(|e| format!(" ({e})"))
                        .unwrap_or_default()
                ));
            }
            if let Some(e) = &snap.error {
                text.push_str(&format!("error: {e}\n"));
            }
            if snap.truncated {
                text.push_str("[output truncated]\n");
            }
            if !snap.output.is_empty() {
                text.push_str(&snap.output);
            }
            text
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{JobSnapshot, JobStatus, JobsOutput, StepResult, render};
    use crate::jobs::JobMode;

    #[test]
    fn renders_compact_jobs_text() {
        let out = render(&JobsOutput::Snapshot(JobSnapshot {
            job_id: "job_1".into(),
            status: JobStatus::Ok,
            mode: JobMode::Serial,
            group: None,
            created_ms: 1,
            finished_ms: Some(2),
            elapsed_ms: 1,
            step_results: vec![StepResult {
                index: 0,
                kind: "exec",
                status: "ok",
                exit_code: Some(0),
                error_code: None,
                error: None,
            }],
            output: "== step 0: cargo test ==\npassed\n".into(),
            truncated: false,
            error: None,
            reported: true,
        }));
        assert!(out.starts_with("# job job_1 (ok)"));
        assert!(out.contains("step 0 exec: ok exit=0"));
        assert!(out.contains("passed"));
    }
}
