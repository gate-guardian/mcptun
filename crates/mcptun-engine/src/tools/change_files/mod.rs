//! One batch, one preflight snapshot per file, one publication journal.

mod preflight;
mod replace;
mod report;

use std::num::NonZeroUsize;
use std::sync::Arc;

use mcptun_protocol::Capabilities;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::FileVersion;
use super::publication::{self, MAX_CHANGES};
use crate::registry::{
    JobVerification, ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry,
};
use crate::runtime::context::ExecutionContext;
use crate::runtime::receipts;
use crate::runtime::report::Report;
use crate::{AdmissionClass, ToolError, WorkspaceEngine};

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Write {
    path: String,
    content: String,
    /// Omit to create. To overwrite, pass the version from read_files.
    version: Option<FileVersion>,
}

fn one() -> NonZeroUsize {
    NonZeroUsize::MIN
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Replacement {
    /// Exact text in the original file. Include enough context for a unique match.
    #[schemars(length(min = 1))]
    old_string: String,
    new_string: String,
    /// Require exactly this many matches and replace them all.
    #[serde(default = "one")]
    expected_count: NonZeroUsize,
    /// Inclusive [first, last] line numbers in the original. Requires version.
    line_range: Option<[NonZeroUsize; 2]>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Edit {
    path: String,
    version: Option<FileVersion>,
    /// Non-overlapping replacements, all matched before any substitution.
    #[schemars(length(min = 1, max = 50))]
    replacements: Vec<Replacement>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Move {
    /// File or directory. To edit and move, use the original path in both groups.
    from: String,
    /// Must not exist.
    to: String,
    /// Optional for a file. When editing too, must match the edit version if both are set.
    version: Option<FileVersion>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Delete {
    path: String,
    /// Required file version from read_files.
    version: FileVersion,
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
    format!(
        "{operations} files in one batch (1-50 operations). All changes are validated before writing. Use dry_run to {preview}."
    )
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    let caps = registry.capabilities();
    let entry = registry.register_async_ctx(
        ToolMeta {
            name: "change_files",
            capability: ToolCapability::Mutate,
            allow_in_job: true,
            description: ToolDescription::Dynamic(description),
            annotations: ToolAnnotations::Static(|| {
                json!({
                    "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false
                })
            }),
        },
        execute,
        Report::clone,
        |_| (JobVerification::BeforeDispatch, AdmissionClass::Execute),
    );
    entry.finish_on_cancel = true;
    let schema = entry.input_schema_mut();
    let fields = schema["properties"].as_object_mut().unwrap();
    if !caps.edit {
        for name in ["writes", "edits", "moves"] {
            fields.remove(name);
        }
    }
    if !caps.delete {
        fields.remove("deletes");
    }
}

async fn execute(
    engine: Arc<WorkspaceEngine>,
    args: Args,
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
        if ctx.in_job() {
            return Err(ToolError::InvalidInput(
                "request_key is only supported on top-level calls".into(),
            ));
        }
        let key = receipts::validate_request_key(raw)?;
        let digest = receipts::canonical_digest("change_files", None, &args)?;
        Some(receipts::begin_or_wait(&engine.receipts, &key, "change_files", None, &digest).await?)
    } else {
        None
    };
    let worker = Arc::clone(&engine);
    receipts::run_direct(&engine, ctx, receipt, async move {
        tokio::task::spawn_blocking(move || {
            let _lock = worker
                .edit_lock
                .lock()
                .map_err(|_| ToolError::Internal("file publication lock poisoned".into()))?;
            worker.check_root_live()?;
            let plan = match preflight::prepare(&worker.root, &args)? {
                Ok(plan) => plan,
                Err(errors) => return Ok(errors.report()),
            };
            let full = match args.diff_mode {
                Some(DiffMode::Full) => true,
                Some(DiffMode::Summary) => false,
                None => args.dry_run,
            };
            let preview = report::Preview::build(&plan, caps.read, full, &worker.artifacts)?;
            if !args.dry_run
                && let Err(failure) =
                    publication::commit(&worker.root, &plan.changes, |_| worker.check_root_live())
            {
                preview.discard(&worker.artifacts);
                return Ok(report::failure(&plan, failure));
            }
            Ok(preview.report(&plan, args.dry_run))
        })
        .await
        .map_err(|e| ToolError::Internal(format!("change_files worker failed: {e}")))?
    })
    .await
}

#[cfg(test)]
mod tests;
