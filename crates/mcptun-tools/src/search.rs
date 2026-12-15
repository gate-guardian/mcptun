use std::fs;
use std::io;

use grep_regex::RegexMatcherBuilder;
use grep_searcher::sinks::UTF8;
use grep_searcher::{
    BinaryDetection, Searcher, SearcherBuilder, Sink, SinkContext, SinkContextKind, SinkMatch,
};
use ignore::WalkBuilder;
use ignore::overrides::OverrideBuilder;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::boundary::{ToolError, WorkspaceRoot, ensure_regular_file};

const DEFAULT_MAX_RESULTS: usize = 50;
const HARD_MAX_RESULTS: usize = 200;
const MAX_CONTEXT_LINES: usize = 10;
const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_LINE_CHARS: usize = 400;
const MAX_FILE_SEARCH_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct SearchArgs {
    query: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    glob: Option<String>,
    #[serde(default = "default_true")]
    case_sensitive: bool,
    #[serde(default)]
    max_results: Option<usize>,
    #[serde(default)]
    context_lines: Option<usize>,
    #[serde(default)]
    files_only: bool,
}

const fn default_true() -> bool {
    true
}

pub fn search(root: &WorkspaceRoot, args: Value) -> Result<Value, ToolError> {
    let parsed: SearchArgs = serde_json::from_value(args)
        .map_err(|e| ToolError::InvalidInput(format!("invalid search arguments: {e}")))?;
    if parsed.query.is_empty() {
        return Err(ToolError::InvalidInput("query must not be empty".into()));
    }

    let max_results = parsed
        .max_results
        .unwrap_or(DEFAULT_MAX_RESULTS)
        .clamp(1, HARD_MAX_RESULTS);
    let context_lines = parsed.context_lines.unwrap_or(0).min(MAX_CONTEXT_LINES);

    let search_target = match parsed.path.as_deref() {
        Some(p) => root.resolve_existing(p)?,
        None => root.root().to_path_buf(),
    };

    let matcher = RegexMatcherBuilder::new()
        .case_insensitive(!parsed.case_sensitive)
        .build(&parsed.query)
        .or_else(|_| {
            RegexMatcherBuilder::new()
                .case_insensitive(!parsed.case_sensitive)
                .fixed_strings(true)
                .build(&parsed.query)
        })
        .map_err(|e| ToolError::InvalidInput(format!("invalid search query: {e}")))?;

    let mut walker_builder = WalkBuilder::new(&search_target);
    walker_builder
        .follow_links(false)
        .hidden(false)
        .require_git(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .sort_by_file_name(|a, b| a.cmp(b))
        .filter_entry(|entry| entry.file_name() != ".git");

    if let Some(glob_pat) = parsed.glob.as_deref()
        && !glob_pat.is_empty()
    {
        let mut overrides = OverrideBuilder::new(&search_target);
        overrides
            .add(glob_pat)
            .map_err(|e| ToolError::InvalidInput(format!("invalid glob '{glob_pat}': {e}")))?;
        let built = overrides
            .build()
            .map_err(|e| ToolError::InvalidInput(format!("invalid glob '{glob_pat}': {e}")))?;
        walker_builder.overrides(built);
    }

    let mut searcher = SearcherBuilder::new()
        .binary_detection(BinaryDetection::quit(b'\x00'))
        .line_number(true)
        .before_context(if parsed.files_only { 0 } else { context_lines })
        .after_context(if parsed.files_only { 0 } else { context_lines })
        .build();

    let mut matches = Vec::new();
    let mut files = Vec::new();
    let mut match_count = 0usize;
    let mut output_bytes = 0usize;
    let mut truncated = false;
    let mut files_searched = 0usize;

    for dent_res in walker_builder.build() {
        let dent = match dent_res {
            Ok(d) => d,
            Err(_) => continue,
        };
        let Some(ft) = dent.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let path = dent.path();
        let Ok(canonical) = fs::canonicalize(path) else {
            continue;
        };
        if !canonical.starts_with(root.root()) {
            continue;
        }
        let Ok(meta) = ensure_regular_file(&canonical) else {
            continue;
        };
        if meta.len() > MAX_FILE_SEARCH_BYTES {
            continue;
        }

        files_searched += 1;
        let rel_display = root.display_rel(&canonical);

        if parsed.files_only {
            let _ = searcher.search_path(
                &matcher,
                &canonical,
                UTF8(|_, _| {
                    if files.len() >= max_results || output_bytes >= MAX_OUTPUT_BYTES {
                        truncated = true;
                        return Ok(false);
                    }
                    let approx_len = rel_display.len() + 4;
                    if !files.is_empty() && output_bytes + approx_len > MAX_OUTPUT_BYTES {
                        truncated = true;
                        return Ok(false);
                    }
                    output_bytes += approx_len;
                    files.push(rel_display.clone());
                    Ok(false)
                }),
            );
        } else {
            let mut sink = ContextSink {
                rel_display: &rel_display,
                max_results,
                with_context: context_lines > 0,
                matches: &mut matches,
                match_count: &mut match_count,
                output_bytes: &mut output_bytes,
                truncated: &mut truncated,
                file_emitted: false,
                pending_break: false,
            };
            let _ = searcher.search_path(&matcher, &canonical, &mut sink);
        }

        if truncated {
            break;
        }
    }

    if parsed.files_only {
        Ok(json!({
            "files_only": true,
            "files": files,
            "truncated": truncated,
            "files_searched": files_searched,
        }))
    } else {
        Ok(json!({
            "matches": matches,
            "match_count": match_count,
            "truncated": truncated,
            "files_searched": files_searched,
        }))
    }
}

struct ContextSink<'a> {
    rel_display: &'a str,
    max_results: usize,
    with_context: bool,
    matches: &'a mut Vec<Value>,
    match_count: &'a mut usize,
    output_bytes: &'a mut usize,
    truncated: &'a mut bool,
    file_emitted: bool,
    pending_break: bool,
}

impl<'a> ContextSink<'a> {
    fn push_line(&mut self, line_num: u64, raw_line: &str, is_context: bool) -> bool {
        let trimmed = raw_line.trim_end_matches(['\r', '\n']);
        let clipped: String = trimmed.chars().take(MAX_LINE_CHARS).collect();
        let approx_len = self.rel_display.len() + clipped.len() + 32;
        if !self.matches.is_empty() && *self.output_bytes + approx_len > MAX_OUTPUT_BYTES {
            *self.truncated = true;
            return false;
        }
        *self.output_bytes += approx_len;

        let mut entry = if self.with_context {
            json!({
                "path": self.rel_display,
                "line": line_num,
                "text": clipped,
                "kind": if is_context { "context" } else { "match" },
            })
        } else {
            json!({
                "path": self.rel_display,
                "line": line_num,
                "text": clipped,
            })
        };

        if self.pending_break {
            if let Some(obj) = entry.as_object_mut() {
                obj.insert("break".to_string(), Value::Bool(true));
            }
            self.pending_break = false;
        }

        self.matches.push(entry);
        self.file_emitted = true;
        true
    }
}

impl Sink for ContextSink<'_> {
    type Error = io::Error;

    fn matched(&mut self, _searcher: &Searcher, mat: &SinkMatch<'_>) -> Result<bool, io::Error> {
        if *self.match_count >= self.max_results || *self.output_bytes >= MAX_OUTPUT_BYTES {
            *self.truncated = true;
            return Ok(false);
        }

        let start_line = mat.line_number().unwrap_or(1);
        let text = String::from_utf8_lossy(mat.bytes());
        let mut offset = 0u64;
        for line in text.split_inclusive('\n') {
            if *self.match_count >= self.max_results || *self.output_bytes >= MAX_OUTPUT_BYTES {
                *self.truncated = true;
                return Ok(false);
            }
            if !self.push_line(start_line + offset, line, false) {
                return Ok(false);
            }
            *self.match_count += 1;
            offset += 1;
        }
        if offset == 0 {
            if !self.push_line(start_line, &text, false) {
                return Ok(false);
            }
            *self.match_count += 1;
        }

        Ok(true)
    }

    fn context(&mut self, _searcher: &Searcher, ctx: &SinkContext<'_>) -> Result<bool, io::Error> {
        if *ctx.kind() == SinkContextKind::Before && *self.match_count >= self.max_results {
            // Do not emit before-context for an un-emitted match beyond max_results
            return Ok(true);
        }
        if *self.output_bytes >= MAX_OUTPUT_BYTES {
            *self.truncated = true;
            return Ok(false);
        }
        let line_num = ctx.line_number().unwrap_or(1);
        let text = String::from_utf8_lossy(ctx.bytes());
        Ok(self.push_line(line_num, &text, true))
    }

    fn context_break(&mut self, _searcher: &Searcher) -> Result<bool, io::Error> {
        if self.file_emitted {
            self.pending_break = true;
        }
        Ok(true)
    }
}
