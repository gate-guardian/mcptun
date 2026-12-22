//! Managed checkouts and reviewed delivery.

use mcptun_workspace::worktree::{delivery, managed};

use std::sync::Arc;

use mcptun_protocol::Capabilities;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Mount;
use crate::error::ToolError;
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};
use mcptun_runtime::context::ExecutionContext;
use mcptun_runtime::receipts;
use mcptun_runtime::report::Report;

use mcptun_workspace::repository::{git, require_repo};

/// `worktrees` action union.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum WorktreesArgs {
    /// Omit path to list managed copies across projects.
    List {
        /// Project directory for Git worktrees. Omit for all managed copies.
        path: Option<String>,
    },
    /// Default ref is HEAD.
    Checkout {
        /// Project directory to check out.
        path: String,
        /// Starting Git revision (branch, tag or commit). Defaults to HEAD.
        #[serde(rename = "ref")]
        rev: Option<String>,
        /// Unique retry key for this operation.
        request_key: Option<String>,
    },
    /// Freeze a review. Truncated previews include a complete diff output.
    Diff {
        /// Managed copy ID from checkout or list.
        worktree_id: String,
    },
    /// Publish only these reviewed files into the parent workspace.
    Apply {
        /// Frozen review ID returned by diff.
        change_id: String,
        /// Reviewed paths selected for delivery, exactly as returned by diff.
        paths: Vec<String>,
        /// Unique retry key for this operation.
        request_key: Option<String>,
    },
    /// Close the agent first.
    Remove {
        /// Managed copy ID from checkout or list.
        worktree_id: String,
        /// Explicitly discard undelivered changes when removing this copy.
        #[serde(default)]
        discard: bool,
        /// Unique retry key for this operation.
        request_key: Option<String>,
    },
}

fn description(caps: &Capabilities) -> String {
    if caps.edit {
        "List managed copies, or pass path to list Git worktrees for a project. Use checkout(path) for a managed .worktrees/<id> copy. For a worktree_id use diff, apply(change_id,paths), then remove after close. Removing dirty worktrees requires discard=true."
            .into()
    } else {
        "List managed copies or pass path for linked worktrees. Apply reviewed deletions only."
            .into()
    }
}

fn annotations(caps: &Capabilities) -> Value {
    json!({
        "readOnlyHint": !(caps.edit || caps.delete),
        "destructiveHint": caps.edit || caps.delete,
        "idempotentHint": !(caps.edit || caps.delete)
    })
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    let caps = registry.capabilities();
    registry.register_async_ctx(
        ToolMeta {
            name: "worktrees",
            capability: ToolCapability::Mutate,
            description: ToolDescription::Dynamic(description),
            annotations: ToolAnnotations::Dynamic(annotations),
        },
        execute_with_ctx,
        &[
            ("list", true, crate::AdmissionClass::Execute),
            (
                "apply",
                caps.edit || caps.delete,
                crate::AdmissionClass::Execute,
            ),
            ("checkout", caps.edit, crate::AdmissionClass::Execute),
            ("remove", caps.edit, crate::AdmissionClass::Execute),
            ("diff", caps.read, crate::AdmissionClass::Execute),
        ],
    );
}

fn managed_report(value: Value) -> Report {
    let mut report = Report::from(value.to_string());
    if let Value::Object(fields) = value {
        report.facts = fields;
    }
    report
}

async fn execute_with_ctx(
    engine: Arc<Mount>,
    args: WorktreesArgs,
    ctx: ExecutionContext,
) -> Result<Report, ToolError> {
    let (action, request_key, params) = match &args {
        WorktreesArgs::Checkout {
            path,
            rev,
            request_key,
        } => (
            "checkout",
            request_key,
            json!({"path":path,"ref":rev.as_deref().unwrap_or("HEAD")}),
        ),
        WorktreesArgs::List { .. } | WorktreesArgs::Diff { .. } => {
            return execute(engine, args).await;
        }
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
            receipts::begin_or_wait(
                &engine.tasks.receipts,
                &key,
                "worktrees",
                Some(action),
                &digest,
            )
            .await?,
        )
    } else {
        None
    };
    let worker = Arc::clone(&engine);
    crate::receipts::run_direct(
        &engine,
        ctx,
        receipt,
        async move { execute(worker, args).await },
    )
    .await
}

async fn execute(engine: Arc<Mount>, args: WorktreesArgs) -> Result<Report, ToolError> {
    match args {
        WorktreesArgs::List { path } => {
            let Some(path) = path else {
                return managed_list(&engine, None, String::from("# worktrees\n"));
            };
            let (ws, _) = engine.target(&path)?;
            require_repo(&ws.root).map_err(crate::workspace::tool_error)?;
            list(&engine, &ws).await
        }
        WorktreesArgs::Checkout { path, rev, .. } => {
            let (ws, local) = engine.target(&path)?;
            if local != "." || ws.prefix.starts_with(".worktrees/") {
                return Err(ToolError::InvalidInput(
                    "select the main project root".into(),
                ));
            }
            let id = format!("wt_{}", uuid::Uuid::new_v4().simple());
            let start =
                managed::Start::new(None, rev, None).map_err(crate::workspace::tool_error)?;
            engine
                .workspaces
                .worktrees
                .create(engine.as_ref(), &id, &start, &ws.prefix)
                .await
                .map_err(crate::workspace::tool_error)?;
            Ok(managed_report(
                json!({"worktree_id":id,"path":format!(".worktrees/{id}")}),
            ))
        }
        WorktreesArgs::Diff { worktree_id } => {
            let outputs = Arc::clone(&engine.tasks.outputs);
            delivery::diff(
                engine,
                worktree_id,
                mcptun_runtime::output::MAX_OUTPUT_BYTES,
                move |bytes| {
                    let output = outputs
                        .put("changes.diff", "text/plain", bytes)
                        .map_err(crate::workspace::workspace_error)?;
                    Ok(json!(output))
                },
            )
            .await
            .map(|(value, preview)| {
                let mut report = Report::from(format!(
                    "# worktree {} review {} ({} files)\n",
                    value["worktree_id"].as_str().unwrap(),
                    value["change_id"].as_str().unwrap(),
                    value["files"].as_array().unwrap().len()
                ));
                if let Value::Object(fields) = value {
                    report.facts = fields;
                }
                report.text.push_str(&preview);
                if let Some(id) = report
                    .facts
                    .get("outputs")
                    .and_then(|a| a[0]["path"].as_str())
                {
                    report
                        .text
                        .push_str(&format!("\nFull diff: read_files path={id}"));
                }
                report
            })
            .map_err(crate::workspace::tool_error)
        }
        WorktreesArgs::Apply {
            change_id, paths, ..
        } => delivery::apply(engine, change_id, paths)
            .await
            .map(managed_report)
            .map_err(crate::workspace::tool_error),
        WorktreesArgs::Remove {
            worktree_id,
            discard,
            ..
        } => {
            if engine.capabilities().edit {
                engine.adapters.agents.reap();
                engine
                    .execution
                    .resources
                    .release_idle(&format!(".worktrees/{worktree_id}"));
            }
            delivery::remove(engine.as_ref(), worktree_id, discard)
                .await
                .map(managed_report)
                .map_err(crate::workspace::tool_error)
        }
    }
}

async fn list(
    engine: &Mount,
    ws: &crate::execution::resources::Workspace,
) -> Result<Report, ToolError> {
    let root = &ws.root;
    let stdout = git(
        &mcptun_runtime::process::build_sanitized_path(),
        root,
        &["worktree", "list", "--porcelain", "-z"],
    )
    .await
    .map_err(crate::workspace::tool_error)?;
    use std::fmt::Write;
    let mut text = String::from("# worktrees\n");
    for record in stdout.split("\0\0") {
        let mut fields = record.split('\0');
        let Some(path) = fields
            .next()
            .and_then(|field| field.strip_prefix("worktree "))
        else {
            continue;
        };
        let path = std::path::Path::new(path);
        if !path.starts_with(root.root()) {
            continue;
        }
        text.push_str(&ws.display(path));
        for field in fields {
            if let Some(head) = field.strip_prefix("HEAD ") {
                write!(text, " {head:.12}").unwrap();
            } else if let Some(branch) = field.strip_prefix("branch ") {
                write!(
                    text,
                    " [{}]",
                    branch.strip_prefix("refs/heads/").unwrap_or(branch)
                )
                .unwrap();
            } else if matches!(field, "detached" | "bare") {
                write!(text, " ({field})").unwrap();
            }
        }
        text.push('\n');
    }
    managed_list(engine, Some(&ws.prefix), text)
}

fn managed_list(
    engine: &Mount,
    project: Option<&str>,
    mut text: String,
) -> Result<Report, ToolError> {
    use std::fmt::Write;
    let mut managed = engine
        .workspaces
        .worktrees
        .ids(engine)
        .map_err(crate::workspace::tool_error)?;
    if let Some(project) = project {
        managed.retain(|id| {
            engine
                .workspaces
                .worktrees
                .open(engine, id, false)
                .is_ok_and(|tree| tree.project() == project)
        });
    }
    for id in &managed {
        writeln!(text, "worktree_id={id} (managed)").unwrap();
    }
    let mut report = Report::from(text);
    report.facts.insert("worktree_ids".into(), json!(managed));
    Ok(report)
}
