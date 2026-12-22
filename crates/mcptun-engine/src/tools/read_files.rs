use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};
use crate::{Mount, ToolError};
use mcptun_runtime::report::Report;
use mcptun_workspace::read_files::{ReadFileItemOutput, ReadFilesArgs, ReadFilesOutput};
use serde_json::json;
pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_sync(
        ToolMeta {
            name: "read_files",
            capability: ToolCapability::Read,
            description: ToolDescription::Static(
                "Read numbered UTF-8 lines from 1-20 files sharing max_bytes. Use ranges like [[1,5],[20,30]] or tail_lines for the end. Omit both for the whole file. Pass each next object directly in files to resume. Use version for change_files.",
            ),
            annotations: ToolAnnotations::Static(|| {
                json!({ "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true })
            }),
        },
        |mount,args| execute(mount,args).map(|out| report(&out)),
    );
}

fn execute(engine: &Mount, args: ReadFilesArgs) -> Result<ReadFilesOutput, ToolError> {
    mcptun_workspace::read_files::execute(|path| engine.resolve_handle(path), args)
        .map_err(crate::workspace::tool_error)
}
fn render_item(prefix: &str, item: &ReadFileItemOutput) -> String {
    match item {
        ReadFileItemOutput::Unchanged { path, version } => {
            format!("{prefix} {path} (unchanged, version: {version})")
        }
        ReadFileItemOutput::Skipped { next } => {
            format!(
                "{prefix} {} [skipped: budget exhausted]\nnext: {}",
                next.path,
                json!(next)
            )
        }
        ReadFileItemOutput::Conflict {
            path,
            current_version,
            ..
        } => {
            format!("{prefix} {path} [conflict: file changed, current version: {current_version}]")
        }
        ReadFileItemOutput::Error { path, error } => {
            format!("{prefix} {path} [error: {error}]")
        }
        ReadFileItemOutput::Ok {
            path,
            version,
            total_lines,
            ranges,
            next,
            content,
        } => {
            let lines = if ranges.is_empty() {
                "none".to_owned()
            } else {
                ranges
                    .iter()
                    .map(|[first, last]| format!("{first}-{last}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let mut header =
                format!("{prefix} {path} (lines {lines}/{total_lines}, version: {version}");
            if let Some(next) = next {
                header.push_str(&format!(", truncated)\nnext: {}", json!(next)));
            } else {
                header.push(')');
            }
            // Separators are presentation only. Cursors and byte grants cover numbered lines.
            let mut lines = content.lines();
            for (i, [first, last]) in ranges.iter().enumerate() {
                if i > 0 {
                    header.push_str("\n--");
                }
                for line in lines.by_ref().take(last - first + 1) {
                    header.push('\n');
                    header.push_str(line);
                }
            }
            header
        }
    }
}

fn report(out: &ReadFilesOutput) -> Report {
    let mut report = Report::from(render(out));
    let files: Vec<_> = out
        .files
        .iter()
        .map(|item| match item {
            ReadFileItemOutput::Ok {
                path,
                version,
                ranges,
                next,
                total_lines,
                ..
            } => {
                let mut file = json!({
                    "path":path, "status":"ok", "version":version,
                    "ranges":ranges, "total_lines":total_lines
                });
                if let Some(next) = next {
                    file["next"] = json!(next);
                }
                file
            }
            ReadFileItemOutput::Unchanged { path, version } => {
                json!({"path":path,"status":"unchanged","version":version})
            }
            ReadFileItemOutput::Conflict {
                path,
                current_version,
                ..
            } => json!({"path":path,"status":"conflict","current_version":current_version}),
            ReadFileItemOutput::Skipped { next } => {
                json!({"path":next.path,"status":"skipped","version":next.version,"next":next})
            }
            ReadFileItemOutput::Error { path, .. } => json!({"path":path,"status":"error"}),
        })
        .collect();
    report.facts.insert("files".into(), files.into());
    report
}

pub(crate) fn render(out: &ReadFilesOutput) -> String {
    if out.files.len() == 1 {
        return render_item("#", &out.files[0]);
    }
    let trunc = if out.truncated { ", truncated" } else { "" };
    let mut text = format!(
        "# read_files ({} files, {}/{} bytes{trunc})",
        out.files.len(),
        out.total_bytes,
        out.budget_bytes
    );
    for item in &out.files {
        text.push('\n');
        text.push_str(&render_item("##", item));
    }
    text
}

#[cfg(test)]
mod tests;
