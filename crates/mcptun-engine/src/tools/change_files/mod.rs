//! One batch, one preflight snapshot per file, one publication journal.

use mcptun_workspace::changes::{ChangeSet, Delete, Edit, Move, Write, preflight};
mod report;

use std::sync::Arc;

use mcptun_protocol::Capabilities;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};
use crate::{Mount, ToolError};
use mcptun_runtime::context::ExecutionContext;
use mcptun_runtime::receipts;
use mcptun_runtime::report::Report;
use mcptun_workspace::publication::{self, MAX_CHANGES};

impl Args {
    fn changes(self) -> ChangeSet {
        ChangeSet {
            writes: self.writes,
            edits: self.edits,
            moves: self.moves,
            deletes: self.deletes,
        }
    }
}

#[derive(Clone, Copy, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum DiffMode {
    Summary,
    Full,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Args {
    #[serde(default)]
    #[schemars(length(max = 50))]
    writes: Vec<Write>,
    #[serde(default)]
    #[schemars(length(max = 50))]
    edits: Vec<Edit>,
    #[serde(default)]
    #[schemars(length(max = 50))]
    moves: Vec<Move>,
    #[serde(default)]
    #[schemars(length(max = 50))]
    deletes: Vec<Delete>,
    #[serde(default)]
    dry_run: bool,
    /// Defaults to full for dry runs and summary for commits. Full diffs require read.
    diff_mode: Option<DiffMode>,
    /// Top-level retries only. Reuse the same unique key and arguments.
    #[serde(skip_serializing)]
    request_key: Option<String>,
}

fn description(caps: &Capabilities) -> String {
    let operations = match (caps.edit, caps.delete) {
        (true, true) => "Create, overwrite, edit, move, or delete",
        (true, false) => "Create, overwrite, edit, or move",
        _ => "Delete",
    };
    let preview = if caps.read {
        "preview the diff"
    } else {
        "validate without writing (diff requires read)"
    };
    let guidance = if caps.edit {
        " Use short, unique original text. Group related changes and split large independent edits."
    } else {
        ""
    };
    format!(
        "{operations} files in a batch. All changes are checked before writing.{guidance} Use dry_run to {preview}."
    )
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    let caps = registry.capabilities();
    let entry = registry.register_async_ctx(
        ToolMeta {
            name: "change_files",
            capability: ToolCapability::Mutate,
            description: ToolDescription::Dynamic(description),
            annotations: ToolAnnotations::Static(|| {
                json!({
                    "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false
                })
            }),
        },
        execute,
        &[],
    );
    entry.restrict_fields(&[
        ("writes", caps.edit),
        ("edits", caps.edit),
        ("moves", caps.edit),
        ("deletes", caps.delete),
    ]);
}

async fn execute(
    engine: Arc<Mount>,
    mut args: Args,
    ctx: ExecutionContext,
) -> Result<Report, ToolError> {
    let caps = engine.capabilities();
    let edits = args.writes.len() + args.edits.len() + args.moves.len();
    if edits > 0 && !caps.edit {
        return Err(ToolError::PermissionDenied(
            "writes, edits and moves require edit".into(),
        ));
    }
    if !args.deletes.is_empty() && !caps.delete {
        return Err(ToolError::PermissionDenied("deletes require delete".into()));
    }
    if !(1..=MAX_CHANGES).contains(&(edits + args.deletes.len())) {
        return Err(ToolError::InvalidInput(
            "supply 1 to 50 changes across all groups".into(),
        ));
    }
    engine.check_root_live()?;
    let receipt = if let Some(raw) = &args.request_key {
        let key = receipts::validate_request_key(raw)?;
        let digest = receipts::canonical_digest("change_files", None, &args)?;
        Some(
            receipts::begin_or_wait(&engine.tasks.receipts, &key, "change_files", None, &digest)
                .await?,
        )
    } else {
        None
    };
    let worker = Arc::clone(&engine);
    crate::receipts::run_direct(&engine, ctx, receipt, async move {
        tokio::task::spawn_blocking(move || {
            worker.check_root_live()?;
            let mut selected = None;
            let mut route =
                |path: &mut String, group: &str, index: usize| -> Result<(), ToolError> {
                    let (ws, relative) = worker.target(path)?;
                    let first = selected.get_or_insert_with(|| Arc::clone(&ws));
                    if !Arc::ptr_eq(first, &ws) {
                        return Err(ToolError::InvalidInput(format!(
                            "{group}[{index}] crosses workspaces; split changes by workspace"
                        )));
                    }
                    *path = relative;
                    Ok(())
                };
            for (i, v) in args.writes.iter_mut().enumerate() {
                route(&mut v.path, "writes", i)?;
            }
            for (i, v) in args.edits.iter_mut().enumerate() {
                route(&mut v.path, "edits", i)?;
            }
            for (i, v) in args.moves.iter_mut().enumerate() {
                route(&mut v.from, "moves", i)?;
                route(&mut v.to, "moves", i)?;
            }
            for (i, v) in args.deletes.iter_mut().enumerate() {
                route(&mut v.path, "deletes", i)?;
            }
            let ws = selected.expect("nonempty batch");
            let lock = ws
                .root
                .publication_lock()
                .map_err(crate::workspace::tool_error)?;
            let _guard = lock
                .lock()
                .map_err(|_| ToolError::Internal("publication lock poisoned".into()))?;
            ws.verify().map_err(crate::workspace::tool_error)?;
            let dry_run = args.dry_run;
            let diff_mode = args.diff_mode;
            let mut plan = match preflight::prepare(
                &ws.root,
                &args.changes(),
                caps.read.then_some(ws.prefix.as_str()),
            )
            .map_err(crate::workspace::tool_error)?
            {
                Ok(plan) => plan,
                Err(errors) => return Ok(report::diagnostics(errors)),
            };
            if !ws.prefix.is_empty() {
                for file in &mut plan.files {
                    file.path = format!("{}/{}", ws.prefix, file.path);
                    if let Some((_, to)) = &mut file.moved {
                        *to = format!("{}/{to}", ws.prefix);
                    }
                }
            }
            let full = match diff_mode {
                Some(DiffMode::Full) => true,
                Some(DiffMode::Summary) => false,
                None => dry_run,
            };
            let preview = report::Preview::build(&plan, caps.read, full, &worker.tasks.outputs)?;
            if !dry_run
                && let Err(failure) = publication::commit(&ws.root, &plan.changes, |_| {
                    worker
                        .check_root_live()
                        .map_err(crate::workspace::workspace_error)?;
                    ws.verify()
                })
            {
                preview.discard(&worker.tasks.outputs);
                return Ok(report::failure(&plan, failure));
            }
            Ok(preview.report(&plan, dry_run))
        })
        .await
        .map_err(|e| ToolError::Internal(format!("change_files worker failed: {e}")))?
    })
    .await
}

#[cfg(test)]
mod tests;
