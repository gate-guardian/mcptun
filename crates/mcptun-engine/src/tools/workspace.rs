use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};
use crate::{Mount, ToolError};
use mcptun_runtime::report::Report;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Args {
    /// Inspect a project or managed worktree. Omit to list projects or inspect a single mount.
    path: Option<String>,
    /// Collection pagination only. Pass next unchanged.
    after: Option<String>,
}

pub(super) fn register(registry: &mut ToolRegistry) {
    registry.register_sync(
        ToolMeta {
            name: "workspace",
            capability: ToolCapability::Read,
            description: ToolDescription::Static(
                "List approved project paths or inspect a project. Use returned paths for file tools and cwd. Commands and changes target one workspace.",
            ),
            annotations: ToolAnnotations::Static(|| json!({
                "readOnlyHint":true, "destructiveHint":false, "idempotentHint":true
            })),
        },
        execute,
    );
}

fn execute(mount: &Mount, args: Args) -> Result<Report, ToolError> {
    let value = match (args.path, args.after) {
        (Some(_), Some(_)) => {
            return Err(ToolError::InvalidInput(
                "after is only valid without path".into(),
            ));
        }
        (None, after) if mount.workspaces.projects.is_collection() => {
            let names = mount.project_names().unwrap_or_else(|| vec!["."]);
            let start = if let Some(after) = after {
                let (generation, key) = after
                    .split_once(':')
                    .ok_or_else(|| ToolError::InvalidInput("pass next unchanged".into()))?;
                if generation != mount.scope_id() {
                    return Err(ToolError::Conflict(
                        "mount changed; repeat workspace without after".into(),
                    ));
                }
                names
                    .binary_search(&key)
                    .map_err(|_| ToolError::InvalidInput("invalid project cursor".into()))?
                    + 1
            } else {
                0
            };
            let end = (start + 32).min(names.len());
            let page = &names[start..end];
            let mut result = json!({"projects":page,"total":names.len()});
            if mount.workspaces.projects.is_collection() {
                let unavailable: Vec<_> = page
                    .iter()
                    .filter(|name| mount.workspaces.projects.project_root(name).is_err())
                    .collect();
                if !unavailable.is_empty() {
                    result["unavailable"] = json!(unavailable);
                }
            }
            if end < names.len() {
                result["next"] = json!({"after":format!("{}:{}",mount.scope_id(),names[end-1])});
            }
            result
        }
        (None, Some(_)) => {
            return Err(ToolError::InvalidInput(
                "after requires a collection".into(),
            ));
        }
        (path, None) => {
            let path = path.unwrap_or_else(|| ".".into());
            let (ws, _) = mount.target(&path)?;
            let exists = |name: &str| ws.root.metadata(&ws.root.root().join(name)).is_ok();
            let environment = crate::execution::environment::Environment::resolve(&ws)
                .map(|e| e.status())
                .unwrap_or_else(|err| {
                    json!({
                        "status":"unavailable", "reason":err.to_string()
                    })
                });
            let head = ws.root.read_text(&ws.root.root().join(".git/HEAD"), 1024);
            let branch = head
                .as_deref()
                .and_then(|s| s.trim().strip_prefix("ref: refs/heads/"));
            json!({
                "branch":branch,
                "path":ws.display(ws.root.root()),
                "git":exists(".git"),
                "flake":exists("flake.nix"),
                "locked":exists("flake.lock"),
                "instructions":exists("AGENTS.md").then(||ws.display(&ws.root.root().join("AGENTS.md"))),
                "environment":environment,
                "capabilities":mount.capabilities()
            })
        }
    };
    let mut report = Report::from(value.to_string());
    report.facts = value.as_object().unwrap().clone();
    Ok(report)
}
