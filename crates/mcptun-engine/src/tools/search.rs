use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};
use crate::{Mount, ToolError};
use mcptun_runtime::report::Report;
use mcptun_workspace::search::{SearchArgs, SearchFormat, SearchOutput};
use serde_json::json;
pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_sync(
        ToolMeta {
            name: "search",
            capability: ToolCapability::Read,
            description: ToolDescription::Static(
                "Search for any of 1-32 literal strings by default. Set mode=\"regex\" for regular expressions. Return lines with optional context (text), paths (files), or matching line counts per file (count). Pattern counts cover returned results only. Check skipped and truncated before concluding a pattern is absent.",
            ),
            annotations: ToolAnnotations::Static(|| {
                json!({ "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true })
            }),
        },
        |mount,args| execute(mount,args).map(|out| report(&out)),
    );
}

fn execute(engine: &Mount, args: SearchArgs) -> Result<SearchOutput, ToolError> {
    mcptun_workspace::search::execute(
        |path| engine.resolve_handle(path),
        |path| {
            let scope = super::discovery::WalkScope::new(engine, path)
                .map_err(crate::workspace::workspace_error)?;
            Ok((scope.start, scope.paths))
        },
        &args,
    )
    .map_err(crate::workspace::tool_error)
}
pub(crate) fn render(out: &SearchOutput) -> String {
    let trunc = if out.truncated { ", truncated" } else { "" };
    let n = out.results;
    let searched = out.files_searched;
    let mut text = match out.output {
        SearchFormat::Files => format!("# search ({n} files matched, {searched} searched{trunc})"),
        SearchFormat::Count => format!("# search/count ({n} files, {searched} searched{trunc})"),
        SearchFormat::Text => format!("# search ({n} matches, {searched} files searched{trunc})"),
    };
    out.skipped.render(&mut text);
    if out.pattern_counts.len() > 1 {
        text.push_str(&format!(
            "\n# shown {} by pattern: {}",
            out.unit(),
            json!(out.pattern_counts)
        ));
    }
    text.push_str(&out.body);
    text
}

fn report(out: &SearchOutput) -> Report {
    let mut report = Report::from(render(out));
    report
        .facts
        .insert("truncated".into(), json!(out.truncated));
    if !out.skipped.is_empty() {
        report.facts.insert("skipped".into(), json!(out.skipped));
    }
    if out.pattern_counts.len() > 1 {
        report
            .facts
            .insert("pattern_counts".into(), json!(out.pattern_counts));
        report
            .facts
            .insert("pattern_unit".into(), json!(out.unit()));
    }
    report
}

#[cfg(test)]
mod tests;
