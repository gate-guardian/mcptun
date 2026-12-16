use std::fs;
use std::io;

use grep_regex::RegexMatcherBuilder;
use grep_searcher::sinks::UTF8;
use grep_searcher::{
    BinaryDetection, Searcher, SearcherBuilder, Sink, SinkContext, SinkContextKind, SinkMatch,
};
use ignore::WalkBuilder;
use ignore::overrides::OverrideBuilder;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::WorkspaceEngine;
use crate::boundary::{WorkspaceRoot, ensure_regular_file};
use crate::error::ToolError;
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};

const DEFAULT_MAX_RESULTS: usize = 50;
const HARD_MAX_RESULTS: usize = 200;
const MAX_CONTEXT_LINES: usize = 10;
const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_LINE_CHARS: usize = 400;
const MAX_FILE_SEARCH_BYTES: u64 = 4 * 1024 * 1024;

const fn default_true() -> bool {
    true
}

/// What a `search` call returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum SearchAction {
    /// Matching lines with `path`/`line`/`text` (optional context_lines).
    Text,
    /// Matching file paths only.
    Files,
    /// Per-file match counts (`{path, matches}`).
    Count,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct SearchArgs {
    /// Result mode: "text" (default), "files", or "count".
    #[serde(default)]
    pub action: Option<SearchAction>,
    /// Regex pattern (falls back to literal match when not valid regex).
    pub pattern: String,
    /// Relative scope dir/file.
    #[serde(default)]
    pub path: Option<String>,
    /// Filename glob (e.g. '*.rs').
    #[serde(default)]
    pub glob: Option<String>,
    /// Default true.
    #[serde(default = "default_true")]
    pub case_sensitive: bool,
    /// Default 50.
    #[serde(default)]
    #[schemars(range(min = 1, max = 200))]
    pub max_results: Option<usize>,
    /// Lines before/after each match (default 0; only valid for action="text").
    #[serde(default)]
    #[schemars(range(min = 0, max = 10))]
    pub context_lines: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SearchLineKind {
    Match,
    Context,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SearchMatchLine {
    pub path: String,
    pub line: u64,
    pub text: String,
    pub kind: SearchLineKind,
    pub is_break: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileMatchCount {
    pub path: String,
    pub matches: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SearchOutput {
    Text {
        matches: Vec<SearchMatchLine>,
        match_count: usize,
        truncated: bool,
        files_searched: usize,
    },
    Files {
        files: Vec<String>,
        truncated: bool,
        files_searched: usize,
    },
    Count {
        counts: Vec<FileMatchCount>,
        truncated: bool,
        files_searched: usize,
    },
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_sync(
        ToolMeta {
            name: "search",
            capability: ToolCapability::Read,
            allow_in_job: true,
            description: ToolDescription::Static(
                "Search regex/text in workspace (respects .gitignore). action=\"text\" returns matching lines (context_lines applies), \"files\" returns matching paths, \"count\" returns per-file match counts.",
            ),
            annotations: ToolAnnotations::Static(|| {
                json!({ "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true })
            }),
        },
        execute,
        render,
    );
}

pub(crate) fn execute(
    engine: &WorkspaceEngine,
    args: SearchArgs,
) -> Result<SearchOutput, ToolError> {
    search(&engine.root, args)
}

pub(crate) fn search(root: &WorkspaceRoot, args: SearchArgs) -> Result<SearchOutput, ToolError> {
    if args.pattern.is_empty() {
        return Err(ToolError::InvalidInput("pattern must not be empty".into()));
    }

    let action = args.action.unwrap_or(SearchAction::Text);
    if action != SearchAction::Text && args.context_lines.is_some() {
        return Err(ToolError::InvalidInput(
            "context_lines only applies to action=\"text\"".into(),
        ));
    }

    let max_results = args
        .max_results
        .unwrap_or(DEFAULT_MAX_RESULTS)
        .clamp(1, HARD_MAX_RESULTS);
    let context_lines = args.context_lines.unwrap_or(0).min(MAX_CONTEXT_LINES);

    let search_target = match args.path.as_deref() {
        Some(p) => root.resolve_existing(p)?,
        None => root.root().to_path_buf(),
    };

    let matcher = RegexMatcherBuilder::new()
        .case_insensitive(!args.case_sensitive)
        .build(&args.pattern)
        .or_else(|_| {
            RegexMatcherBuilder::new()
                .case_insensitive(!args.case_sensitive)
                .fixed_strings(true)
                .build(&args.pattern)
        })
        .map_err(|e| ToolError::InvalidInput(format!("invalid search pattern: {e}")))?;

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

    if let Some(glob_pat) = args.glob.as_deref()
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
        .before_context(if action == SearchAction::Text {
            context_lines
        } else {
            0
        })
        .after_context(if action == SearchAction::Text {
            context_lines
        } else {
            0
        })
        .build();

    let mut matches = Vec::new();
    let mut files = Vec::new();
    let mut counts = Vec::new();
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

        match action {
            SearchAction::Files => {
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
            }
            SearchAction::Count => {
                let mut file_matches = 0u64;
                let _ = searcher.search_path(
                    &matcher,
                    &canonical,
                    UTF8(|_, _| {
                        file_matches += 1;
                        Ok(true)
                    }),
                );
                if file_matches > 0 {
                    if counts.len() >= max_results || output_bytes >= MAX_OUTPUT_BYTES {
                        truncated = true;
                        break;
                    }
                    let approx_len = rel_display.len() + 16;
                    if !counts.is_empty() && output_bytes + approx_len > MAX_OUTPUT_BYTES {
                        truncated = true;
                        break;
                    }
                    output_bytes += approx_len;
                    counts.push(FileMatchCount {
                        path: rel_display,
                        matches: file_matches,
                    });
                }
            }
            SearchAction::Text => {
                let mut sink = ContextSink {
                    rel_display: &rel_display,
                    max_results,
                    matches: &mut matches,
                    match_count: &mut match_count,
                    output_bytes: &mut output_bytes,
                    truncated: &mut truncated,
                    file_emitted: false,
                    pending_break: false,
                };
                let _ = searcher.search_path(&matcher, &canonical, &mut sink);
            }
        }

        if truncated {
            break;
        }
    }

    match action {
        SearchAction::Files => Ok(SearchOutput::Files {
            files,
            truncated,
            files_searched,
        }),
        SearchAction::Count => Ok(SearchOutput::Count {
            counts,
            truncated,
            files_searched,
        }),
        SearchAction::Text => Ok(SearchOutput::Text {
            matches,
            match_count,
            truncated,
            files_searched,
        }),
    }
}

pub(crate) fn render(out: &SearchOutput) -> String {
    match out {
        SearchOutput::Files {
            files,
            truncated,
            files_searched,
        } => {
            let trunc = if *truncated { ", truncated" } else { "" };
            let mut text = format!(
                "# search ({} files matched, {files_searched} searched{trunc})",
                files.len()
            );
            for f in files {
                text.push('\n');
                text.push_str(f);
            }
            text
        }
        SearchOutput::Count {
            counts,
            truncated,
            files_searched,
        } => {
            let trunc = if *truncated { ", truncated" } else { "" };
            let mut text = format!(
                "# search/count ({} files, {files_searched} searched{trunc})",
                counts.len()
            );
            for c in counts {
                text.push_str(&format!("\n{}: {}", c.path, c.matches));
            }
            text
        }
        SearchOutput::Text {
            matches,
            match_count,
            truncated,
            files_searched,
        } => {
            let trunc = if *truncated { ", truncated" } else { "" };
            let mut text =
                format!("# search ({match_count} matches, {files_searched} files searched{trunc})");
            for entry in matches {
                if entry.is_break {
                    text.push_str("\n--");
                }
                match entry.kind {
                    SearchLineKind::Context => {
                        text.push_str(&format!("\n{}-{}- {}", entry.path, entry.line, entry.text));
                    }
                    SearchLineKind::Match => {
                        text.push_str(&format!("\n{}:{}: {}", entry.path, entry.line, entry.text));
                    }
                }
            }
            text
        }
    }
}

struct ContextSink<'a> {
    rel_display: &'a str,
    max_results: usize,
    matches: &'a mut Vec<SearchMatchLine>,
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

        let is_break = self.pending_break;
        self.pending_break = false;

        self.matches.push(SearchMatchLine {
            path: self.rel_display.to_string(),
            line: line_num,
            text: clipped,
            kind: if is_context {
                SearchLineKind::Context
            } else {
                SearchLineKind::Match
            },
            is_break,
        });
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use mcptun_protocol::Capabilities;
    use uuid::Uuid;

    use super::{
        FileMatchCount, SearchAction, SearchArgs, SearchLineKind, SearchMatchLine, SearchOutput,
        execute, render,
    };
    use crate::WorkspaceEngine;
    use crate::error::ToolError;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-sr-{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn search_modes_context_gitignore_and_renders() {
        let ws = TempDir::new("ctx");
        fs::write(ws.0.join(".gitignore"), "ignored.log\n").unwrap();
        fs::write(ws.0.join("ignored.log"), "hit_ignored\n").unwrap();
        fs::write(ws.0.join("binary.bin"), b"\x00\x01hit_bin\x02").unwrap();
        fs::write(
            ws.0.join("alpha.rs"),
            "line1\nhit_one\nline3\nline4\nline5\nline6\nhit_two\nline8\n",
        )
        .unwrap();
        fs::write(ws.0.join("beta.rs"), "nothing\nhit_three\ntail\n").unwrap();

        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();

        let ctx_res = execute(
            &engine,
            SearchArgs {
                action: None,
                pattern: "hit_".into(),
                path: Some("alpha.rs".into()),
                glob: None,
                case_sensitive: true,
                max_results: None,
                context_lines: Some(1),
            },
        )
        .unwrap();
        match ctx_res {
            SearchOutput::Text {
                matches,
                match_count,
                ..
            } => {
                assert_eq!(match_count, 2);
                assert_eq!(matches.len(), 6);
                assert_eq!(matches[0].line, 1);
                assert_eq!(matches[0].kind, SearchLineKind::Context);
                assert_eq!(matches[1].line, 2);
                assert_eq!(matches[1].kind, SearchLineKind::Match);
                assert_eq!(matches[2].line, 3);
                assert_eq!(matches[2].kind, SearchLineKind::Context);
                assert_eq!(matches[3].line, 6);
                assert_eq!(matches[3].kind, SearchLineKind::Context);
                assert!(matches[3].is_break);
                assert_eq!(matches[4].line, 7);
                assert_eq!(matches[4].kind, SearchLineKind::Match);
            }
            other => panic!("expected Text, got {other:?}"),
        }

        let files_res = execute(
            &engine,
            SearchArgs {
                action: Some(SearchAction::Files),
                pattern: "hit_".into(),
                path: None,
                glob: None,
                case_sensitive: true,
                max_results: None,
                context_lines: None,
            },
        )
        .unwrap();
        assert_eq!(
            files_res,
            SearchOutput::Files {
                files: vec!["alpha.rs".into(), "beta.rs".into()],
                truncated: false,
                files_searched: 4,
            }
        );

        let count_res = execute(
            &engine,
            SearchArgs {
                action: Some(SearchAction::Count),
                pattern: "hit_".into(),
                path: None,
                glob: None,
                case_sensitive: true,
                max_results: None,
                context_lines: None,
            },
        )
        .unwrap();
        assert_eq!(
            count_res,
            SearchOutput::Count {
                counts: vec![
                    FileMatchCount {
                        path: "alpha.rs".into(),
                        matches: 2,
                    },
                    FileMatchCount {
                        path: "beta.rs".into(),
                        matches: 1,
                    },
                ],
                truncated: false,
                files_searched: 4,
            }
        );

        let misuse = execute(
            &engine,
            SearchArgs {
                action: Some(SearchAction::Files),
                pattern: "hit_".into(),
                path: None,
                glob: None,
                case_sensitive: true,
                max_results: None,
                context_lines: Some(1),
            },
        );
        assert!(matches!(misuse, Err(ToolError::InvalidInput(_))));

        assert_eq!(
            render(&SearchOutput::Text {
                matches: vec![
                    SearchMatchLine {
                        path: "a.rs".into(),
                        line: 1,
                        text: "before".into(),
                        kind: SearchLineKind::Context,
                        is_break: false,
                    },
                    SearchMatchLine {
                        path: "a.rs".into(),
                        line: 2,
                        text: "hit".into(),
                        kind: SearchLineKind::Match,
                        is_break: false,
                    },
                    SearchMatchLine {
                        path: "a.rs".into(),
                        line: 8,
                        text: "hit2".into(),
                        kind: SearchLineKind::Match,
                        is_break: true,
                    },
                ],
                match_count: 2,
                truncated: false,
                files_searched: 1,
            }),
            "# search (2 matches, 1 files searched)\na.rs-1- before\na.rs:2: hit\n--\na.rs:8: hit2"
        );
        assert_eq!(
            render(&SearchOutput::Files {
                files: vec!["a.rs".into(), "b.rs".into()],
                truncated: false,
                files_searched: 4,
            }),
            "# search (2 files matched, 4 searched)\na.rs\nb.rs"
        );
        assert_eq!(
            render(&SearchOutput::Count {
                counts: vec![
                    FileMatchCount {
                        path: "a.rs".into(),
                        matches: 3,
                    },
                    FileMatchCount {
                        path: "b.rs".into(),
                        matches: 1,
                    },
                ],
                truncated: false,
                files_searched: 4,
            }),
            "# search/count (2 files, 4 searched)\na.rs: 3\nb.rs: 1"
        );
    }
}
