//! Top-level turns share the same job, receipt and observation machinery as commands.

use std::sync::Arc;
use std::time::Duration;

use mcptun_protocol::WorkspaceMode;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};
use crate::{AdmissionClass, Mount, ToolError};
use mcptun_runtime::jobs::{self, Admission, JobSpec, JobSubmission};
use mcptun_runtime::report::{Outcome, Report};
use mcptun_workspace::repository::{git, require_repo};
use mcptun_workspace::worktree::managed::{Base, Start};

#[derive(Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Args {
    List,
    /// Delegate to a local preset. A managed worktree requires edit and explicit delivery.
    Start {
        provider: String,
        task: String,
        workspace: Option<Workspace>,
        /// Worktree only. Default head. Current overlays local tracked changes.
        base: Option<Base>,
        #[serde(rename = "ref")]
        rev: Option<String>,
        /// Literal, non-ignored untracked files to include in a current baseline.
        include_untracked: Option<Vec<String>>,
        /// Overall deadline including queueing. Default 600000, max 21600000.
        timeout_ms: Option<u64>,
        /// Foreground wait only. Zero returns the IDs immediately.
        wait_ms: Option<u64>,
        request_key: Option<String>,
    },
    /// Continue an idle conversation in a new job.
    Message {
        agent_id: String,
        message: String,
        timeout_ms: Option<u64>,
        wait_ms: Option<u64>,
        request_key: Option<String>,
    },
    /// Only for providers reporting steer=true. Targets exactly one active turn.
    Steer {
        agent_id: String,
        job_id: String,
        message: String,
    },
    /// Close an idle session. Does not undo changes.
    Close {
        agent_id: String,
    },
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
enum Workspace {
    Current,
    Worktree,
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_async(
        ToolMeta {
            name: "subagent",
            capability: ToolCapability::Mount,
            description: ToolDescription::Static(
                "Delegate to a trusted local agent outside the built-in sandbox. Use list for providers and modes. start and message create jobs. Observe with jobs.observe, stop with jobs.cancel. Current writes are immediate. For worktree, review with worktrees.diff and explicitly apply selected paths.",
            ),
            annotations: ToolAnnotations::Static(|| json!({
                "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": true
            })),
        },
        execute,
        &[
            ("list", true, AdmissionClass::Query),
            ("close", true, AdmissionClass::Control),
            ("steer", true, AdmissionClass::Control),
            ("start", true, AdmissionClass::Execute),
            ("message", true, AdmissionClass::Execute),
        ],
    );
}

fn validate_text(text: &str) -> Result<(), ToolError> {
    if text.trim().is_empty() || text.len() > 128 * 1024 {
        return Err(ToolError::InvalidInput(
            "task or message must be nonempty and at most 128 KiB".into(),
        ));
    }
    Ok(())
}

fn list(engine: &Mount) -> Report {
    let providers: Vec<_> = engine.adapters.agents.providers.iter().map(|(name, harness)| {
        let capabilities = harness.capabilities();
        let mut actions = vec!["list", "start", "message", "close"];
        if capabilities.steer {
            actions.push("steer");
        }
        let workspaces: Vec<_> = engine.extensions().agents[name].workspaces.iter()
            .filter(|mode| **mode == WorkspaceMode::Current || engine.capabilities().edit).collect();
        json!({"provider":name, "workspaces":workspaces, "actions":actions, "capabilities":capabilities})
    }).collect();
    let result = json!({"providers":providers,"sessions":engine.adapters.agents.list()});
    let mut report = Report::from(result.to_string());
    report.facts = result.as_object().unwrap().clone();
    report
}

enum Target {
    Start(String, Option<Start>),
    Message(String),
}

async fn execute(engine: Arc<Mount>, args: Args) -> Result<Report, ToolError> {
    let (target, prompt, timeout_ms, wait_ms, key) = match args {
        Args::List => return Ok(list(&engine)),
        Args::Close { agent_id } => {
            engine.adapters.agents.close(&agent_id).await?;
            let mut report = Report::from(format!("# agent {agent_id} closed"));
            report.facts.insert("agent_id".into(), json!(agent_id));
            return Ok(report);
        }
        Args::Steer {
            agent_id,
            job_id,
            message,
        } => {
            validate_text(&message)?;
            engine.adapters.agents.steer(&agent_id, &job_id, &message)?;
            let mut report =
                Report::from(format!("# agent {agent_id} accepted steer for {job_id}"));
            report.facts.insert("agent_id".into(), json!(agent_id));
            report.facts.insert("job_id".into(), json!(job_id));
            return Ok(report);
        }
        Args::Start {
            provider,
            task,
            workspace,
            base,
            rev,
            include_untracked,
            timeout_ms,
            wait_ms,
            request_key,
        } => {
            if !engine.adapters.agents.providers.contains_key(&provider) {
                return Err(ToolError::PermissionDenied(
                    "provider unavailable on this mount; use subagent.list".into(),
                ));
            }
            let allowed = &engine.extensions().agents[&provider].workspaces;
            let mode = match workspace {
                Some(Workspace::Current) => WorkspaceMode::Current,
                Some(Workspace::Worktree) => WorkspaceMode::Worktree,
                None => *allowed.first().expect("validated nonempty modes"),
            };
            if !allowed.contains(&mode)
                || (mode == WorkspaceMode::Worktree && !engine.capabilities().edit)
            {
                return Err(ToolError::PermissionDenied(
                    "workspace mode not granted; worktree requires edit and an allowed preset"
                        .into(),
                ));
            }
            let options = if mode == WorkspaceMode::Worktree {
                Some(
                    Start::new(base, rev, include_untracked)
                        .map_err(crate::workspace::tool_error)?,
                )
            } else {
                if base.is_some() || rev.is_some() || include_untracked.is_some() {
                    return Err(ToolError::InvalidInput(
                        "base, ref and include_untracked require workspace=worktree".into(),
                    ));
                }
                None
            };
            (
                Target::Start(provider, options),
                task,
                timeout_ms,
                wait_ms,
                request_key,
            )
        }
        Args::Message {
            agent_id,
            message,
            timeout_ms,
            wait_ms,
            request_key,
        } => (
            Target::Message(agent_id),
            message,
            timeout_ms,
            wait_ms,
            request_key,
        ),
    };
    validate_text(&prompt)?;
    let timeout_ms = timeout_ms
        .unwrap_or(jobs::JOB_DEFAULT_TIMEOUT_MS)
        .clamp(100, jobs::JOB_MAX_TIMEOUT_MS);
    let receipt = if let Some(key) = key {
        let (action, id, worktree) = match &target {
            Target::Start(provider, options) => ("start", provider, options.as_ref()),
            Target::Message(agent) => ("message", agent, None),
        };
        let params =
            json!({"target":id, "prompt":prompt, "worktree":worktree, "timeout_ms": timeout_ms});
        match jobs::begin(engine.as_ref(), &key, "subagent", action, &params, wait_ms).await? {
            Admission::Leader(guard) => Some(guard),
            Admission::Accepted(snap) => {
                return Ok(super::jobs::snapshot_report(&snap));
            }
            Admission::Replayed(mut report) => {
                if let Some(id) = report.facts.remove("session_id") {
                    report.facts.insert("agent_id".into(), id);
                }
                return Ok(report);
            }
        }
    } else {
        None
    };
    let job = jobs::new_job_id();
    let (turn, git, start) = match target {
        Target::Start(provider, start) => {
            let git = if start.is_none() && engine.capabilities().read {
                Some(git_summary(&engine).await)
            } else {
                None
            };
            (
                engine.adapters.agents.start(
                    provider,
                    &job,
                    &engine.tasks.quotas,
                    start.is_some(),
                )?,
                git,
                start,
            )
        }
        Target::Message(id) => (engine.adapters.agents.message(id, &job)?, None, None),
    };
    let id = turn.id.clone();
    let worktree_id = turn.workspace.as_ref().map(|t| t.id.clone());
    let workspace = if worktree_id.is_some() {
        "worktree"
    } else {
        "current"
    };
    let mut header = format!(
        "# agent {id} provider={} job={job} workspace={workspace}",
        turn.provider
    );
    if let Some(wt) = &worktree_id {
        header.push_str(&format!(
            " worktree_id={wt}\nReview with worktrees.diff before applying selected paths."
        ));
        if start.as_ref().is_some_and(|s| s.base == Base::Head) {
            header.push_str(" Local changes are not inherited.");
        }
    } else {
        header.push_str("\nWrites are immediately visible. No isolated delivery baseline.");
    }
    if let Some(summary) = &git {
        header.push_str(&format!("\ngit_before={summary}"));
    }
    let title = header.clone();
    let spec = JobSpec {
        cwd: None,
        name: turn.provider.clone(),
        job_id: Some(job),
        session_id: Some(id.clone()),
        worktree_id: worktree_id.clone(),
        header: header.clone(),
        timeout: Duration::from_millis(timeout_ms),
        wait_ms,
        on_queued_abort: Some(turn.queued_abort()),
        receipt,
    };
    let result = jobs::submit(Arc::clone(&engine), spec, move |ctx| async move {
        engine.check_root_live()?;
        if let (Some(tree), Some(start)) = (&turn.workspace, start)
            && !ctx.is_cancelled()
            && !ctx.is_expired()
        {
            let checkout = engine
                .workspaces
                .worktrees
                .create(engine.as_ref(), &tree.id, &start, "")
                .await
                .map_err(crate::workspace::tool_error)?;
            tree.checkout.set(checkout).ok().expect("first turn");
        }
        let mut report = if ctx.is_cancelled() {
            Report::from(Outcome::Cancelled)
        } else if ctx.is_expired() {
            Report::from(Outcome::Timeout)
        } else {
            let conversation = turn.open(&engine.adapters.agents, engine.root_path())?;
            conversation.turn(ctx, prompt).await
        };
        report.text = format!("{title}\n{}", report.text);
        report.facts.insert("workspace".into(), json!(workspace));
        if let Some(checkout) = turn.workspace.as_ref().and_then(|tree| tree.checkout.get()) {
            report
                .facts
                .insert("commit".into(), json!(checkout.commit()));
            report.facts.insert("base".into(), json!(checkout.base()));
        }
        Ok(report)
    })
    .await?;
    let mut report = match result {
        JobSubmission::Accepted(snap) => {
            let mut report = super::jobs::snapshot_report(&snap);
            if snap.output.is_empty() {
                report.text.push_str(&header);
            }
            report
        }
        JobSubmission::Completed { job_id, mut output } => {
            output.facts.insert("job_id".into(), json!(job_id));
            output
        }
        JobSubmission::Failed { job_id, error } => {
            let mut report = Report::failed_job(&job_id, error);
            report.text = format!("{header}\n{}", report.text);
            report
        }
    };
    report.facts.insert("agent_id".into(), json!(id));
    report.facts.insert("workspace".into(), json!(workspace));
    if let Some(wt) = worktree_id {
        report.facts.insert("worktree_id".into(), json!(wt));
    }
    if let Some(summary) = git {
        report.facts.insert("git_before".into(), summary);
    }
    Ok(report)
}

async fn git_summary(engine: &Mount) -> Value {
    if require_repo(engine.workspaces.projects.mount_root()).is_err() {
        return json!({"status":"not_repository"});
    }
    summarize(async {
        git(
            &mcptun_runtime::process::build_sanitized_path(),
            engine.workspaces.projects.mount_root(),
            &[
                "status",
                "--porcelain=v2",
                "--branch",
                "-z",
                "--untracked-files=normal",
            ],
        )
        .await
        .map_err(crate::workspace::tool_error)
    })
    .await
}

async fn summarize(status: impl Future<Output = Result<String, ToolError>>) -> Value {
    match tokio::time::timeout(Duration::from_millis(500), status).await {
        Ok(Ok(output)) => count_changes(&output),
        Err(_) => json!({"status":"timeout"}),
        Ok(Err(ToolError::InvalidInput(_))) => json!({"status":"unavailable","truncated":true}),
        Ok(Err(_)) => json!({"status":"unavailable"}),
    }
}

fn count_changes(output: &str) -> Value {
    const MAX_PATHS: usize = 500;
    let mut head = None;
    let (mut staged, mut unstaged, mut untracked) = (0usize, 0usize, 0usize);
    let mut paths = 0;
    let mut records = output.split_terminator('\0');
    while let Some(record) = records.next() {
        if record.starts_with('#') {
            if let Some(oid) = record.strip_prefix("# branch.oid ") {
                head = Some(oid);
            }
            continue;
        }
        paths += 1;
        if paths > MAX_PATHS {
            break;
        }
        match record.as_bytes() {
            [b'?', b' ', ..] => untracked += 1,
            [kind @ (b'1' | b'2'), b' ', x, y, b' ', ..] => {
                staged += usize::from(*x != b'.');
                unstaged += usize::from(*y != b'.');
                // A rename or copy has a second NUL-delimited field for the old path.
                if *kind == b'2' && records.next().is_none() {
                    return json!({"status":"unavailable"});
                }
            }
            // Unmerged entries cannot be represented by these three counts.
            _ => return json!({"status":"unavailable"}),
        }
    }
    json!({
        "status":"ok", "head":head, "staged":staged, "unstaged":unstaged,
        "untracked":untracked, "truncated":paths > MAX_PATHS
    })
}

#[cfg(test)]
mod tests;
