use std::io;

use super::discovery::Globs;
use grep_matcher::{Match, Matcher, NoCaptures, NoError};
use grep_searcher::sinks::Bytes;
use grep_searcher::{Searcher, SearcherBuilder, Sink, SinkContext, SinkContextKind, SinkMatch};
use regex_automata::{Input, MatchKind, PatternID, PatternSet, meta::Regex};
use regex_syntax::{ParserBuilder, hir::Hir};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, de};
pub fn default_paths() -> Vec<String> {
    vec![".".into()]
}
const MAX_GLOBS: usize = 32;
pub fn deserialize_globs<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let globs = Vec::<String>::deserialize(d)?;
    if !(1..=MAX_GLOBS).contains(&globs.len()) {
        return Err(de::Error::custom(format!(
            "provide 1-{MAX_GLOBS} patterns or omit the globs field"
        )));
    }
    Ok(globs)
}
use serde_json::json;

use self::coverage::{Skipped, read_candidate};
use super::discovery::{COVERAGE_HEADER_BYTES, MAX_OUTPUT_BYTES, workspace_walk};
use crate::error::WorkspaceError;

mod coverage;

const MAX_PATTERNS: usize = 32;
const DEFAULT_MAX_RESULTS: usize = 50;
const HARD_MAX_RESULTS: usize = 200;
const MAX_CONTEXT_LINES: usize = 10;
const MAX_LINE_CHARS: usize = 400;
pub const MAX_FILE_SEARCH_BYTES: u64 = 4 * 1024 * 1024;

const fn default_true() -> bool {
    true
}

/// What a `search` call returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum SearchFormat {
    #[default]
    Text,
    Files,
    Count,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum SearchMode {
    #[default]
    Literal,
    Regex,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchArgs {
    /// Result mode: "text" (default, matching lines with optional context_lines), "files" (matching paths with pattern indices), or "count" (distinct matching lines per file).
    #[serde(default)]
    pub output: SearchFormat,
    /// Match any pattern. Multi-pattern results use zero-based input indices.
    #[schemars(length(min = 1, max = 32), inner(length(min = 1)))]
    pub patterns: Vec<String>,
    /// Apply one mode to all patterns. Invalid regexes reject the entire batch.
    #[serde(default)]
    pub mode: SearchMode,
    /// Start at 1-20 files or directories. Defaults to the root.
    #[serde(default = "default_paths")]
    #[schemars(length(min = 1, max = 20), inner(length(min = 1)))]
    pub paths: Vec<String>,
    /// Match any glob relative to each root. Leading ! excludes across the batch.
    #[serde(default, skip_serializing, deserialize_with = "deserialize_globs")]
    #[schemars(length(min = 1, max = 32), inner(length(min = 1)))]
    pub globs: Vec<String>,
    /// Default true.
    #[serde(default = "default_true")]
    pub case_sensitive: bool,
    /// Shared limit on matching lines (text) or files (files/count). Default 50.
    #[serde(default)]
    #[schemars(range(min = 1, max = 200))]
    pub limit: Option<usize>,
    /// Lines before/after each match (default 0; only valid for output="text").
    #[serde(default)]
    #[schemars(range(min = 0, max = 10))]
    pub context_lines: Option<usize>,
}

#[derive(Debug)]
pub struct SearchOutput {
    pub output: SearchFormat,
    pub files_searched: usize,
    pub results: usize,
    pub truncated: bool,
    pub skipped: Skipped,
    pub pattern_counts: Vec<u64>,
    pub body: String,
}

impl SearchOutput {
    pub fn unit(&self) -> &'static str {
        match self.output {
            SearchFormat::Files => "files",
            SearchFormat::Text | SearchFormat::Count => "lines",
        }
    }

    fn push_row(&mut self, row: &str) -> bool {
        // Reserve the header and at most 20 digits and a separator per u64 count.
        let header = 128 + 21 * self.pattern_counts.len() + COVERAGE_HEADER_BYTES;
        if header + self.body.len() + row.len() > MAX_OUTPUT_BYTES {
            self.truncated = true;
            return false;
        }
        self.body.push_str(row);
        true
    }

    fn record_hits(&mut self, hits: &PatternSet) {
        self.results += 1;
        for id in hits.iter() {
            self.pattern_counts[id.as_usize()] += 1;
        }
    }
}

fn indices(hits: &PatternSet) -> String {
    if hits.capacity() == 1 {
        return String::new();
    }
    let ids: Vec<_> = hits.iter().map(|id| id.as_usize()).collect();
    format!(" {}", json!(ids))
}

struct SearchPatterns(Regex);

impl SearchPatterns {
    fn compile(
        patterns: &[String],
        mode: SearchMode,
        case_sensitive: bool,
    ) -> Result<Self, WorkspaceError> {
        if !(1..=MAX_PATTERNS).contains(&patterns.len()) {
            return Err(WorkspaceError::InvalidInput(format!(
                "patterns must contain 1-{MAX_PATTERNS} strings"
            )));
        }
        let mut parser = ParserBuilder::new();
        parser.utf8(false).case_insensitive(!case_sensitive);
        let mut expressions = Vec::with_capacity(patterns.len());
        for (index, pattern) in patterns.iter().enumerate() {
            if pattern.is_empty() {
                return Err(WorkspaceError::InvalidInput(format!(
                    "patterns[{index}] must not be empty"
                )));
            }
            let expression = match mode {
                SearchMode::Literal if case_sensitive => Hir::literal(pattern.as_bytes()),
                // Let the regex engine apply Unicode case folding to the escaped text.
                SearchMode::Literal => parser
                    .build()
                    .parse(&regex_syntax::escape(pattern))
                    .map_err(|_| {
                        WorkspaceError::Internal("could not compile escaped literal".into())
                    })?,
                SearchMode::Regex => parser
                    .build()
                    .parse(pattern)
                    .map_err(|error| invalid_regex(index, &error))?,
            };
            expressions.push(expression);
        }
        Regex::builder()
            .configure(Regex::config().utf8_empty(false).match_kind(MatchKind::All))
            .build_many_from_hir(&expressions)
            .map(Self)
            .map_err(|e| WorkspaceError::InvalidInput(format!("simplify or split patterns: {e}")))
    }

    fn add_matches(&self, line: &[u8], hits: &mut PatternSet) {
        if self.0.pattern_len() == 1 {
            hits.insert(PatternID::ZERO);
            return;
        }
        // The sink receives the trailing LF, while grep matches the line without it.
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        self.0.which_overlapping_matches(&Input::new(line), hits);
    }
}

fn invalid_regex(index: usize, error: &regex_syntax::Error) -> WorkspaceError {
    let (position, reason) = match error {
        regex_syntax::Error::Parse(e) => (e.span().start, e.kind().to_string()),
        regex_syntax::Error::Translate(e) => (e.span().start, e.kind().to_string()),
        _ => {
            return WorkspaceError::InvalidInput(format!(
                "invalid regex in patterns[{index}]: {error}"
            ));
        }
    };
    WorkspaceError::InvalidInput(format!(
        "invalid regex in patterns[{index}] at line {}, column {} ({reason}). Fix the expression or use mode=\"literal\" for the whole batch",
        position.line, position.column
    ))
}

impl Matcher for SearchPatterns {
    type Captures = NoCaptures;
    type Error = NoError;

    fn new_captures(&self) -> Result<NoCaptures, NoError> {
        Ok(NoCaptures::new())
    }

    fn find_at(&self, haystack: &[u8], at: usize) -> Result<Option<Match>, NoError> {
        Ok(self
            .0
            .find(Input::new(haystack).range(at..))
            .map(|m| Match::new(m.start(), m.end())))
    }

    fn is_match(&self, line: &[u8]) -> Result<bool, NoError> {
        Ok(self.0.is_match(line))
    }
}

pub fn execute<'a>(
    resolve: impl Fn(&str) -> Result<(std::sync::Arc<crate::WorkspaceHandle>, String), WorkspaceError>,
    scope: impl Fn(&'a str) -> Result<(std::path::PathBuf, Vec<&'a str>), WorkspaceError>,
    args: &'a SearchArgs,
) -> Result<SearchOutput, WorkspaceError> {
    let output = args.output;
    if output != SearchFormat::Text && args.context_lines.is_some() {
        return Err(WorkspaceError::InvalidInput(
            "context_lines only applies to output=\"text\"".into(),
        ));
    }

    let limit = args
        .limit
        .unwrap_or(DEFAULT_MAX_RESULTS)
        .clamp(1, HARD_MAX_RESULTS);
    let context_lines = args.context_lines.unwrap_or(0).min(MAX_CONTEXT_LINES);

    let matcher = SearchPatterns::compile(&args.patterns, args.mode, args.case_sensitive)?;

    let glob = Globs::compile(&args.globs)?;
    if !(1..=20).contains(&args.paths.len()) || args.paths.iter().any(String::is_empty) {
        return Err(WorkspaceError::InvalidInput(
            "paths must contain 1-20 nonempty files or directories".into(),
        ));
    }
    let mut seen = std::collections::HashSet::new();
    let mut starts = Vec::new();
    for path in &args.paths {
        let (base, roots) = scope(path)?;
        if !seen.insert(base.clone()) {
            return Err(WorkspaceError::InvalidInput(format!(
                "duplicate search root {path}"
            )));
        }
        starts.push((base, roots));
    }
    let mut searcher = SearcherBuilder::new()
        .line_number(true)
        .before_context(if output == SearchFormat::Text {
            context_lines
        } else {
            0
        })
        .after_context(if output == SearchFormat::Text {
            context_lines
        } else {
            0
        })
        .build();

    let mut out = SearchOutput {
        output,
        files_searched: 0,
        results: 0,
        truncated: false,
        skipped: Skipped::default(),
        pattern_counts: vec![0; args.patterns.len()],
        body: String::new(),
    };
    let mut hits = PatternSet::new(args.patterns.len());
    let mut file_counts = vec![0u64; args.patterns.len()];
    let mut bytes = Vec::new();

    let mut glob_hits = Vec::new();
    for (base, paths) in starts {
        for path in paths {
            let (ws, local) = resolve(path)?;
            let root = &ws.root;
            let start = root.resolve_existing(&local)?;
            let walker_builder = workspace_walk(&start, glob.descend(&base));
            for dent_res in walker_builder.build() {
                let dent = match dent_res {
                    Ok(d) => d,
                    Err(error) => {
                        out.skipped.errors.walk_error(root, &error);
                        continue;
                    }
                };
                let Some(ft) = dent.file_type() else {
                    continue;
                };
                if !ft.is_file() {
                    continue;
                }
                let path = dent.path();
                let candidate = if dent.depth() == 0 {
                    std::path::Path::new(dent.file_name())
                } else {
                    path.strip_prefix(&base).expect("walk stays in search root")
                };
                if !glob.matches(candidate, false, &mut glob_hits) {
                    continue;
                }
                if let Err(reason) = read_candidate(root, path, &mut bytes) {
                    out.skipped.record(reason, root, Some(path));
                    continue;
                }

                out.files_searched += 1;
                let rel_display = ws.display(path);

                match output {
                    SearchFormat::Files => {
                        hits.clear();
                        searcher.search_slice(
                            &matcher,
                            &bytes,
                            Bytes(|_, line| {
                                if out.results >= limit {
                                    out.truncated = true;
                                    return Ok(false);
                                }
                                matcher.add_matches(line, &mut hits);
                                Ok(!hits.is_full())
                            }),
                        )?;
                        if !hits.is_empty()
                            && out.push_row(&format!("\n{rel_display}{}", indices(&hits)))
                        {
                            out.record_hits(&hits);
                        }
                    }
                    SearchFormat::Count => {
                        let mut lines = 0u64;
                        file_counts.fill(0);
                        searcher.search_slice(
                            &matcher,
                            &bytes,
                            Bytes(|_, line| {
                                if out.results >= limit {
                                    out.truncated = true;
                                    return Ok(false);
                                }
                                hits.clear();
                                matcher.add_matches(line, &mut hits);
                                for id in hits.iter() {
                                    file_counts[id.as_usize()] += 1;
                                }
                                lines += 1;
                                Ok(true)
                            }),
                        )?;
                        if lines > 0 {
                            let mut row = format!("\n{rel_display}: {lines}");
                            if file_counts.len() > 1 {
                                let counts: Vec<_> = file_counts
                                    .iter()
                                    .enumerate()
                                    .filter(|(_, count)| **count != 0)
                                    .map(|(id, count)| format!("{id}={count}"))
                                    .collect();
                                row.push_str(&format!(" [{}]", counts.join(",")));
                            }
                            if out.push_row(&row) {
                                out.results += 1;
                                for (total, count) in
                                    out.pattern_counts.iter_mut().zip(&file_counts)
                                {
                                    *total += count;
                                }
                            }
                        }
                    }
                    SearchFormat::Text => {
                        let mut sink = ContextSink {
                            rel_display: &rel_display,
                            limit,
                            matcher: &matcher,
                            hits: &mut hits,
                            out: &mut out,
                            file_emitted: false,
                            pending_break: false,
                        };
                        searcher.search_slice(&matcher, &bytes, &mut sink)?;
                    }
                }

                if out.truncated {
                    break;
                }
            }
            if out.truncated {
                break;
            }
        }

        if out.truncated {
            break;
        }
    }
    Ok(out)
}

struct ContextSink<'a> {
    rel_display: &'a str,
    limit: usize,
    matcher: &'a SearchPatterns,
    hits: &'a mut PatternSet,
    out: &'a mut SearchOutput,
    file_emitted: bool,
    pending_break: bool,
}

impl ContextSink<'_> {
    fn push_line(&mut self, line_num: u64, raw_line: &[u8], is_context: bool) -> bool {
        let text = String::from_utf8_lossy(raw_line);
        let trimmed = text.trim_end_matches(['\r', '\n']);
        let clipped: String = trimmed.chars().take(MAX_LINE_CHARS).collect();
        let prefix = if self.pending_break { "\n--" } else { "" };
        self.pending_break = false;
        self.file_emitted = true;
        let path = self.rel_display;
        let row = if is_context {
            format!("{prefix}\n{path}-{line_num}- {clipped}")
        } else {
            format!(
                "{prefix}\n{path}:{line_num}{}: {clipped}",
                indices(self.hits)
            )
        };
        self.out.push_row(&row)
    }
}

impl Sink for ContextSink<'_> {
    type Error = io::Error;

    fn matched(&mut self, _searcher: &Searcher, mat: &SinkMatch<'_>) -> Result<bool, io::Error> {
        if self.out.results >= self.limit {
            self.out.truncated = true;
            return Ok(false);
        }
        self.hits.clear();
        self.matcher.add_matches(mat.bytes(), self.hits);
        if !self.push_line(mat.line_number().unwrap_or(1), mat.bytes(), false) {
            return Ok(false);
        }
        self.out.record_hits(self.hits);
        Ok(true)
    }

    fn context(&mut self, _searcher: &Searcher, ctx: &SinkContext<'_>) -> Result<bool, io::Error> {
        if *ctx.kind() == SinkContextKind::Before && self.out.results >= self.limit {
            // Do not emit before-context for an un-emitted match beyond limit
            return Ok(true);
        }
        Ok(self.push_line(ctx.line_number().unwrap_or(1), ctx.bytes(), true))
    }

    fn context_break(&mut self, _searcher: &Searcher) -> Result<bool, io::Error> {
        if self.file_emitted {
            self.pending_break = true;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
