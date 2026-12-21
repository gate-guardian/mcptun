//! Manual in-root checkouts and mount-owned subagent deliveries.

mod delivery;
pub(crate) mod managed;
mod snapshot;

use std::sync::Arc;

use mcptun_protocol::Capabilities;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::WorkspaceEngine;
use crate::error::ToolError;
use crate::registry::{
    JobVerification, ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry,
};
use crate::runtime::context::ExecutionContext;
use crate::runtime::receipts;
use crate::runtime::report::Report;
use crate::workspace::WorkspaceRoot;
use crate::workspace::repository::{git, git_cmd, records, require_repo};

/// `worktrees` action union.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum WorktreesArgs {
    /// List linked worktrees (path, head, branch).
    List,
    /// Freeze a review. Truncated previews include a complete diff artifact.
    Diff { worktree_id: String },
    /// Publish only these reviewed files into the parent workspace.
    Apply {
        change_id: String,
        paths: Vec<String>,
        request_key: Option<String>,
    },
    /// Close the agent first. Set discard only to explicitly abandon remaining changes.
    Remove {
        worktree_id: String,
        #[serde(default)]
        discard: bool,
        request_key: Option<String>,
    },
    /// Create `to` as a new worktree inside the workspace. `ref` picks the start revision (default HEAD); `new_branch` creates a branch for it.
    Create {
        /// Workspace-relative destination directory (must not exist yet).
        to: String,
        #[serde(rename = "ref", default)]
        rev: Option<String>,
        #[serde(default)]
        new_branch: Option<String>,
        /// Optional idempotency key for safe retry without creating duplicate worktrees.
        #[serde(default)]
        request_key: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorktreeEntry {
    pub path: String,
    pub head: Option<String>,
    pub branch: Option<String>,
    pub detached: bool,
    pub bare: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WorktreesOutput {
    List {
        worktrees: Vec<WorktreeEntry>,
        managed: Vec<String>,
    },
    Managed(Value),
    Created {
        created: String,
        branch: Option<String>,
        rev: String,
    },
}

fn description(caps: &Capabilities) -> String {
    if caps.edit {
        "Git worktree management: \"list\" linked worktrees; \"create\" adds one rooted inside the workspace. For subagent worktree_id use diff, apply(change_id,paths), then remove after close. Removing dirty worktrees requires discard=true."
            .into()
    } else {
        "Git worktree management: \"list\" linked worktrees (\"create\" disabled without --allow-edit)."
            .into()
    }
}

fn annotations(caps: &Capabilities) -> Value {
    json!({
        "readOnlyHint": !caps.edit,
        "destructiveHint": caps.edit,
        "idempotentHint": !caps.edit
    })
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    let entry = registry.register_async_ctx(
        ToolMeta {
            name: "worktrees",
            capability: ToolCapability::Mutate,
            allow_in_job: true,
            description: ToolDescription::Dynamic(description),
            annotations: ToolAnnotations::Dynamic(annotations),
        },
        execute_with_ctx,
        Report::clone,
        |_| {
            (
                JobVerification::BeforeDispatch,
                crate::AdmissionClass::Execute,
            )
        },
    );
    // A worktree add updates both the checkout and repository metadata.
    entry.finish_on_cancel = true;
}

fn report(out: WorktreesOutput) -> Report {
    let mut report = Report::from(render(&out));
    match out {
        WorktreesOutput::Managed(Value::Object(fields)) => report.facts = fields,
        WorktreesOutput::List { managed, .. } => {
            report.facts.insert("worktree_ids".into(), json!(managed));
        }
        _ => {}
    }
    report
}

async fn execute_with_ctx(
    engine: Arc<WorkspaceEngine>,
    args: WorktreesArgs,
    ctx: ExecutionContext,
) -> Result<Report, ToolError> {
    let (action, request_key, params) = match &args {
        WorktreesArgs::List | WorktreesArgs::Diff { .. } => {
            return execute(engine, args).await.map(report);
        }
        WorktreesArgs::Create {
            to,
            rev,
            new_branch,
            request_key,
        } => (
            "create",
            request_key,
            json!({
                "to":to, "ref":rev.as_deref().unwrap_or("HEAD"),"new_branch":new_branch
            }),
        ),
        WorktreesArgs::Apply {
            change_id,
            paths,
            request_key,
        } => (
            "apply",
            request_key,
            json!({"change_id":change_id,"paths":paths}),
        ),
        WorktreesArgs::Remove {
            worktree_id,
            discard,
            request_key,
        } => (
            "remove",
            request_key,
            json!({"worktree_id":worktree_id,"discard":discard}),
        ),
    };
    if ctx.in_job() && request_key.is_some() {
        return Err(ToolError::InvalidInput(
            "request_key is only supported on top-level calls".into(),
        ));
    }
    engine.check_root_live()?;
    if !engine.capabilities().edit && action != "apply" {
        return Err(ToolError::PermissionDenied(
            "creating or removing worktrees requires edit".into(),
        ));
    }
    let receipt = if let Some(raw_key) = request_key {
        let key = receipts::validate_request_key(raw_key)?;
        let digest = receipts::canonical_digest("worktrees", Some(action), &params)?;
        Some(
            receipts::begin_or_wait(&engine.receipts, &key, "worktrees", Some(action), &digest)
                .await?,
        )
    } else {
        None
    };
    let worker = Arc::clone(&engine);
    receipts::run_direct(&engine, ctx, receipt, async move {
        execute(worker, args).await.map(report)
    })
    .await
}

pub(crate) async fn execute(
    engine: Arc<WorkspaceEngine>,
    args: WorktreesArgs,
) -> Result<WorktreesOutput, ToolError> {
    let root = &engine.root;
    require_repo(root)?;
    match args {
        WorktreesArgs::List => list(&engine).await,
        WorktreesArgs::Diff { worktree_id } => delivery::diff(engine, worktree_id)
            .await
            .map(WorktreesOutput::Managed),
        WorktreesArgs::Apply {
            change_id, paths, ..
        } => delivery::apply(engine, change_id, paths)
            .await
            .map(WorktreesOutput::Managed),
        WorktreesArgs::Remove {
            worktree_id,
            discard,
            ..
        } => delivery::remove(&engine, worktree_id, discard)
            .await
            .map(WorktreesOutput::Managed),
        WorktreesArgs::Create {
            to,
            rev,
            new_branch,
            ..
        } => create(root, &engine.capabilities(), &to, rev, new_branch).await,
    }
}

pub(crate) fn render(out: &WorktreesOutput) -> String {
    match out {
        WorktreesOutput::Managed(result) => result.to_string(),
        WorktreesOutput::List { worktrees, managed } => {
            let mut text = String::from("# worktrees\n");
            for w in worktrees {
                text.push_str(&format!(
                    "{}{}{}{}{}\n",
                    w.path,
                    w.head
                        .as_deref()
                        .map(|oid| format!(" {}", oid.chars().take(12).collect::<String>()))
                        .unwrap_or_default(),
                    w.branch
                        .as_deref()
                        .map(|b| format!(" [{b}]"))
                        .unwrap_or_default(),
                    if w.detached { " (detached)" } else { "" },
                    if w.bare { " (bare)" } else { "" }
                ));
            }
            for id in managed {
                text.push_str(&format!("worktree_id={id} (managed)\n"));
            }
            text
        }
        WorktreesOutput::Created {
            created,
            branch,
            rev,
        } => {
            let mut text = format!("# worktree created\n{created} ref={rev}");
            if let Some(branch) = branch {
                text.push_str(&format!(" branch={branch}"));
            }
            text
        }
    }
}

async fn list(engine: &WorkspaceEngine) -> Result<WorktreesOutput, ToolError> {
    let root = &engine.root;
    let stdout = git(root, &["worktree", "list", "--porcelain", "-z"]).await?;
    let mut trees = Vec::new();
    let mut cur: Option<WorktreeEntry> = None;
    for line in stdout.split_terminator('\0') {
        if line.is_empty() {
            if let Some(entry) = cur.take() {
                trees.push(entry);
            }
            continue;
        }
        let entry = cur.get_or_insert_with(|| WorktreeEntry {
            path: String::new(),
            head: None,
            branch: None,
            detached: false,
            bare: false,
        });
        if let Some(v) = line.strip_prefix("worktree ") {
            entry.path = v.to_string();
        } else if let Some(v) = line.strip_prefix("HEAD ") {
            entry.head = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("branch ") {
            entry.branch = Some(v.strip_prefix("refs/heads/").unwrap_or(v).to_string());
        } else if line == "detached" {
            entry.detached = true;
        } else if line == "bare" {
            entry.bare = true;
        }
    }
    if let Some(entry) = cur {
        trees.push(entry);
    }
    trees.retain(|t| std::path::Path::new(&t.path).starts_with(root.root()));
    Ok(WorktreesOutput::List {
        worktrees: trees,
        managed: engine.worktrees.ids(engine)?,
    })
}

fn validate_rev(rev: &str) -> Result<(), ToolError> {
    let safe = !rev.is_empty()
        && !rev.starts_with('-')
        && rev.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '.' | '_' | '/' | '-' | '~' | '^' | '@' | '{' | '}')
        });
    if safe {
        Ok(())
    } else {
        Err(ToolError::InvalidInput(format!(
            "ref '{rev}' is not a safe revision expression"
        )))
    }
}

async fn create(
    root: &WorkspaceRoot,
    caps: &Capabilities,
    to: &str,
    rev: Option<String>,
    new_branch: Option<String>,
) -> Result<WorktreesOutput, ToolError> {
    if !caps.edit {
        return Err(ToolError::PermissionDenied(
            "worktree creation needs the edit capability (workspace is read-only)".into(),
        ));
    }
    // Destination must be a fresh path inside the workspace boundary.
    let root_path = root.root();
    let target = root.resolve_for_write(to)?;
    if target.existing_meta.is_some() {
        return Err(ToolError::Conflict(format!(
            "destination '{to}' already exists; pick an unused path"
        )));
    }
    let dest = target.target_path;
    if dest
        .ancestors()
        .any(|a| a != root_path && a.starts_with(root_path) && a.join(".git").exists())
    {
        return Err(ToolError::Conflict(format!(
            "destination '{to}' nests inside an existing worktree/repo"
        )));
    }
    if let Some(b) = &new_branch
        && (b.starts_with('-') || b.is_empty())
    {
        return Err(ToolError::InvalidInput("invalid branch name".into()));
    }
    if let Some(r) = &rev {
        validate_rev(r)?;
    }

    let mut cmd = git_cmd(root)?;
    cmd.args(["worktree", "add"]);
    if let Some(b) = &new_branch {
        cmd.args(["-b", b]);
    }
    cmd.arg("--")
        .arg(dest.strip_prefix(root_path).expect("validated destination"));
    if let Some(r) = &rev {
        cmd.arg(r);
    }
    records(&mut cmd, "worktree add").await?;
    Ok(WorktreesOutput::Created {
        created: dest.display().to_string(),
        branch: new_branch,
        rev: rev.unwrap_or_else(|| "HEAD".into()),
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::Command;

    use mcptun_protocol::Capabilities;

    use super::{WorktreesArgs, WorktreesOutput, execute, render};
    use crate::WorkspaceEngine;
    use crate::error::ToolError;

    use crate::test_support::TempDir;

    #[tokio::test]
    async fn worktrees_list_create_capability_and_render() {
        use std::sync::Arc;
        let ws = TempDir::new("wt");
        Command::new("git")
            .args(["init", "-b", "main"])
            .current_dir(&ws.0)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        for args in [
            vec!["config", "user.email", "t@t"],
            vec!["config", "user.name", "t"],
            vec!["config", "commit.gpgsign", "false"],
        ] {
            Command::new("git")
                .args(&args)
                .current_dir(&ws.0)
                .output()
                .unwrap();
        }
        fs::write(ws.0.join("a.txt"), "hi\n").unwrap();
        Command::new("git")
            .args(["add", "a.txt"])
            .current_dir(&ws.0)
            .output()
            .unwrap();
        Command::new("git")
            .args(["commit", "-m", "init"])
            .current_dir(&ws.0)
            .output()
            .unwrap();

        let rw = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_edit_exec()).unwrap());
        let l1 = execute(rw.clone(), WorktreesArgs::List).await.unwrap();
        assert!(matches!(&l1, WorktreesOutput::List { worktrees, .. } if worktrees.len() == 1));
        assert!(render(&l1).contains("[main]"));

        let created = execute(
            rw.clone(),
            WorktreesArgs::Create {
                to: "wt-one".into(),
                rev: None,
                new_branch: Some("wt-branch".into()),
                request_key: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            &created,
            WorktreesOutput::Created {
                branch: Some(b),
                ..
            } if b == "wt-branch"
        ));
        assert!(render(&created).starts_with("# worktree created\n"));

        let l2 = execute(rw, WorktreesArgs::List).await.unwrap();
        assert!(matches!(&l2, WorktreesOutput::List { worktrees, .. } if worktrees.len() == 2));

        let ro = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();
        let denied = execute(
            Arc::new(ro),
            WorktreesArgs::Create {
                to: "wt-two".into(),
                rev: None,
                new_branch: None,
                request_key: None,
            },
        )
        .await;
        assert!(matches!(denied, Err(ToolError::PermissionDenied(_))));
    }
}
