use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};
use crate::{Mount, ToolError};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use mcptun_protocol::ContentBlock;
use mcptun_runtime::output::OutputChunk;
use mcptun_runtime::report::Report;
use mcptun_workspace::read_files::{ReadFileItemOutput, ReadFilesArgs, ReadFilesOutput};
use serde_json::json;
pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_sync(
        ToolMeta {
            name: "read_files",
            capability: ToolCapability::Mount,
            description: ToolDescription::Static(if registry.capabilities().read {
                "Read numbered UTF-8 lines from 1-20 files or mcptun://output/ URIs sharing max_bytes. Use ranges like [[1,5],[20,30]] or tail_lines for the end. Omit both for the whole file. Pass each next object directly in files to resume. Use version for change_files. For exact output bytes pass one URI with offset=0, then next_offset."
            } else { "Read only explicit mcptun://output/ URIs from this mount. Use ranges or tail_lines for text, offset=0 for bytes, thumbnail=true for image previews." }),
            annotations: ToolAnnotations::Static(|| {
                json!({ "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true })
            }),
        },
        read,
    );
}

fn read(engine: &Mount, args: ReadFilesArgs) -> Result<Report, ToolError> {
    super::authorize_sources(engine, args.files.iter().map(|f| f.path.as_str()))?;
    if let [file] = args.files.as_slice()
        && file.path.starts_with(mcptun_workspace::OUTPUT_PREFIX)
        && (file.offset.is_some() || file.thumbnail || !engine.tasks.outputs.is_text(&file.path)?)
    {
        if !file.ranges.is_empty()
            || file.tail_lines.is_some()
            || file.version.is_some()
            || file.known_version.is_some()
            || (file.thumbnail && file.offset.is_some())
        {
            return Err(ToolError::InvalidInput(
                "use either numbered text, offset or thumbnail without other selectors".into(),
            ));
        }
        let limit = file.max_bytes.into_iter().chain(args.max_bytes).min();
        let chunk = engine.tasks.outputs.read(
            &file.path,
            file.offset.unwrap_or(0),
            limit,
            file.thumbnail,
        )?;
        return Ok(output_report(&chunk));
    }
    execute(engine, args).map(|out| report(&out))
}

fn execute(engine: &Mount, args: ReadFilesArgs) -> Result<ReadFilesOutput, ToolError> {
    mcptun_workspace::read_files::execute(
        |path| engine.resolve_handle(path),
        |item| {
            let mut reader = engine
                .tasks
                .outputs
                .open_text(&item.path)
                .map_err(crate::workspace::workspace_error)?;
            let total_lines = reader.total_lines();
            let first = item.tail_lines.map_or(item.ranges[0][0], |tail| {
                total_lines.saturating_sub(tail.get()) + 1
            });
            Ok(mcptun_workspace::read_files::IndexedText {
                skipped_lines: reader.seek_near_line(first),
                version: mcptun_workspace::FileVersion::from_hex(&reader.meta().sha256),
                total_lines,
                reader,
            })
        },
        args,
    )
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

fn output_report(chunk: &OutputChunk) -> Report {
    let meta = &chunk.output;
    let count = chunk.bytes.len();
    let next = if chunk.preview {
        0
    } else {
        chunk.offset + count
    };
    let complete = !chunk.preview && next == meta.length;
    let mut report = Report::from(format!(
        "path={} length={} sha256={} offset={} bytes={} next_offset={} complete={} thumbnail={}",
        meta.path, meta.length, meta.sha256, chunk.offset, count, next, complete, chunk.preview
    ));
    report.facts = json!({
        "output": meta, "offset": chunk.offset, "bytes": count,
        "next_offset": next, "complete": complete, "thumbnail": chunk.preview
    })
    .as_object()
    .unwrap()
    .clone();
    if chunk.text {
        report.facts.insert("encoding".into(), json!("utf8"));
        report.attachments.push(ContentBlock::Text {
            text: std::str::from_utf8(&chunk.bytes)
                .expect("validated text page")
                .to_owned(),
        });
        return report;
    }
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
