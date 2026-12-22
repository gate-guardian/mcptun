use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};
use crate::{Mount, ToolError};
use mcptun_runtime::report::Report;
use mcptun_workspace::search::{SearchArgs, SearchFormat, SearchOutput};
use serde_json::json;
pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_sync(
        ToolMeta {
            name: "search",
            capability: ToolCapability::Mount,
            description: ToolDescription::Static(if registry.capabilities().read {
                "Search files or explicit mcptun://output/ text URIs for any of 1-32 literal strings by default. Set mode=\"regex\" for regular expressions. Return lines with optional context (text), paths (files), or matching line counts per file (count). Pages share space across patterns. Pass next unchanged to continue. Pattern counts cover returned results only. Check skipped and truncated before concluding a pattern is absent."
            } else { "Search text outputs only. Pass explicit mcptun://output/ URIs in paths and 1-32 patterns." }),
            annotations: ToolAnnotations::Static(|| {
                json!({ "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true })
            }),
        },
        search,
    );
}

fn search(mount: &Mount, mut args: SearchArgs) -> Result<Report, ToolError> {
    let out = execute(mount, &args)?;
    let mut result = report(&out);
    if let Some(token) = out.next_after {
        args.after = Some(token.clone());
        let next = super::discovery::NextPage::new(&args);
        if result.text.len() + next.len() <= mcptun_workspace::discovery::MAX_OUTPUT_BYTES {
            next.append_to(&mut result);
        } else {
            result.text.push_str(&format!("\nafter: {token}"));
            result.facts.insert("after".into(), json!(token));
        }
    }
    Ok(result)
}

fn execute(engine: &Mount, args: &SearchArgs) -> Result<SearchOutput, ToolError> {
    super::authorize_sources(engine, args.paths.iter().map(String::as_str))?;
    mcptun_workspace::search::execute(
        |path| engine.resolve_handle(path),
        |path| {
            let scope = super::discovery::WalkScope::new(engine, path)
                .map_err(crate::workspace::workspace_error)?;
            Ok((scope.start, scope.paths))
        },
        |path| {
            engine
                .tasks
                .outputs
                .open_text(path)
                .map_err(crate::workspace::workspace_error)
        },
        args,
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
