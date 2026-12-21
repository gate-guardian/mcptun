use std::path::Path;

use ignore::overrides::{Override, OverrideBuilder};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::json;

use super::discovery::{
    COVERAGE_HEADER_BYTES, EntryKind, MAX_OUTPUT_BYTES, NextPage, Unreadable, cursor_key,
    cursor_path, row_field, workspace_walk,
};
use crate::WorkspaceEngine;
use crate::error::ToolError;
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};
use crate::runtime::report::Report;

const DEFAULT_FIND_RESULTS: usize = 200;
const HARD_FIND_RESULTS: usize = 1000;
const MAX_GLOBS: usize = 32;
const HARD_MAX_DEPTH: usize = 20;

fn default_dot() -> String {
    ".".to_string()
}

// Only an omitted field may select all files without an explicit filter.
pub(super) fn deserialize_globs<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let globs = Vec::<String>::deserialize(d)?;
    if !(1..=MAX_GLOBS).contains(&globs.len()) {
        return Err(de::Error::custom(format!(
            "provide 1-{MAX_GLOBS} patterns or omit the globs field"
        )));
    }
    Ok(globs)
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct FindFilesArgs {
    /// Relative start dir (default '.').
    #[serde(default = "default_dot")]
    path: String,
    /// Match any of 1-32 Gitignore-style globs in one walk. Leading ! excludes across the batch.
    #[serde(
        default,
        deserialize_with = "deserialize_globs",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[schemars(length(min = 1, max = 32), inner(length(min = 1)))]
    globs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 20))]
    max_depth: Option<usize>,
    /// Default true when max_depth is set without globs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    include_dirs: Option<bool>,
    /// Default 200.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000))]
    max_results: Option<usize>,
    /// Exclusive cursor relative to path. Pass the whole next object back unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1))]
    after: Option<String>,
}

struct Globs {
    include: Vec<(usize, Override)>,
    exclude: Override,
}

impl Globs {
    fn compile(dir: &Path, globs: &[String]) -> Result<Self, ToolError> {
        let mut include = Vec::new();
        let mut exclude = OverrideBuilder::new(dir);
        for (i, glob) in globs.iter().enumerate() {
            let invalid = |err| ToolError::InvalidInput(format!("invalid globs[{i}]: {err}"));
            if matches!(glob.trim_end(), "!" | "!/") {
                return Err(ToolError::InvalidInput(format!(
                    "globs[{i}] needs a pattern after '!', e.g. '!target/'"
                )));
            }
            if glob.starts_with('!') {
                exclude.add(glob).map_err(invalid)?;
                continue;
            }
            let matcher = OverrideBuilder::new(dir)
                .add(glob)
                .map_err(invalid)?
                .build()
                .map_err(invalid)?;
            if matcher.is_empty() {
                return Err(ToolError::InvalidInput(format!(
                    "globs[{i}] must be a nonempty glob, e.g. '*.rs'"
                )));
            }
            include.push((i, matcher));
        }
        let exclude = exclude
            .build()
            .map_err(|e| ToolError::InvalidInput(format!("invalid exclusion globs: {e}")))?;
        Ok(Self { include, exclude })
    }

    fn matches(&self, path: &Path, is_dir: bool, hits: &mut Vec<usize>) -> bool {
        hits.clear();
        if self.exclude.matched(path, is_dir).is_ignore() {
            return false;
        }
        for (i, matcher) in &self.include {
            if matcher.matched(path, is_dir).is_whitelist() {
                hits.push(*i);
            }
        }
        self.include.is_empty() || !hits.is_empty()
    }
}

#[derive(Debug)]
struct Found {
    text: String,
    key: String,
    hits: Vec<usize>,
}

#[derive(Debug)]
struct FindFilesOutput {
    path: String,
    rows: Vec<Found>,
    next: Option<NextPage>,
    skipped: Unreadable,
    glob_counts: Vec<Option<usize>>,
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_sync(
        ToolMeta {
            name: "find_files",
            capability: ToolCapability::Read,
            allow_in_job: true,
            description: ToolDescription::Static(
                "Find paths recursively under one directory, respecting .gitignore. Omit globs for all files. Overlapping globs share one row with zero-based indices. Counts cover this page only. Pass next as the next call's arguments to continue. Use list_dirs for immediate children, including ignored names.",
            ),
            annotations: ToolAnnotations::Static(|| {
                json!({ "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true })
            }),
        },
        execute,
        report,
    );
}

fn execute(
    engine: &WorkspaceEngine,
    mut args: FindFilesArgs,
) -> Result<FindFilesOutput, ToolError> {
    let root = &engine.root;
    if args
        .max_depth
        .is_some_and(|d| !(1..=HARD_MAX_DEPTH).contains(&d))
    {
        return Err(ToolError::InvalidInput(format!(
            "max_depth must be 1-{HARD_MAX_DEPTH}"
        )));
    }
    let max_results = args.max_results.unwrap_or(DEFAULT_FIND_RESULTS);
    if !(1..=HARD_FIND_RESULTS).contains(&max_results) {
        return Err(ToolError::InvalidInput(format!(
            "max_results must be 1-{HARD_FIND_RESULTS}"
        )));
    }
    let start_dir = root.resolve_existing(&args.path)?;
    root.open_dir(&start_dir)?;
    let after = args
        .after
        .as_deref()
        .map(cursor_path)
        .transpose()?
        .map(|p| start_dir.join(p));

    let include_dirs = args
        .include_dirs
        .unwrap_or(args.max_depth.is_some() && args.globs.is_empty());
    let globs = Globs::compile(&start_dir, &args.globs)?;
    let excluded = globs.exclude.clone();
    let resume = after.clone();
    let mut walker_builder = workspace_walk(&start_dir, move |dir| {
        // A cursor on a directory still precedes all of its children in the sorted walk.
        resume
            .as_deref()
            .is_none_or(|key| dir >= key || key.starts_with(dir))
            && !excluded.matched(dir, true).is_ignore()
    });
    walker_builder.max_depth(args.max_depth);

    let mut out = FindFilesOutput {
        path: row_field(&root.display_rel(&start_dir)).into_owned(),
        rows: Vec::new(),
        next: None,
        skipped: Unreadable::default(),
        glob_counts: Vec::new(),
    };
    if args.globs.len() > 1 && !globs.include.is_empty() {
        out.glob_counts = vec![None; args.globs.len()];
        for (index, _) in &globs.include {
            out.glob_counts[*index] = Some(0);
        }
    }
    // Each count fits in four digits (or null), plus a comma.
    let header = out.path.len() + 96 + COVERAGE_HEADER_BYTES + 5 * out.glob_counts.len();
    let mut bytes = MAX_OUTPUT_BYTES.saturating_sub(header);
    let mut hits = Vec::new();

    for dent_res in walker_builder.build() {
        let dent = match dent_res {
            Ok(d) => d,
            Err(error) => {
                out.skipped.walk_error(root, &error);
                continue;
            }
        };
        if dent.depth() == 0 {
            continue;
        }
        let Some(ft) = dent.file_type() else {
            continue;
        };
        if !(ft.is_file() || include_dirs && ft.is_dir()) {
            continue;
        }

        let path = dent.path();
        if after.as_deref().is_some_and(|key| path <= key)
            || !globs.matches(path, ft.is_dir(), &mut hits)
        {
            continue;
        }
        let meta = match root.metadata(path) {
            Ok(meta) if meta.file_type() == ft => meta,
            _ => {
                out.skipped.record(root, Some(path));
                continue;
            }
        };
        let (kind, size_bytes) = if ft.is_dir() {
            (EntryKind::Dir, None)
        } else {
            (EntryKind::File, Some(meta.len()))
        };
        let mut row = kind.row(&root.display_rel(path), size_bytes);
        if !out.glob_counts.is_empty() {
            row.push_str(&format!("\t{}", json!(hits)));
        }
        if out.rows.len() >= max_results || row.len() > bytes {
            out.next = Some(fit_next(&mut args, &mut out.rows, bytes)?);
            break;
        }
        bytes -= row.len();
        let relative = path
            .strip_prefix(&start_dir)
            .expect("walk stays under its start directory");
        out.rows.push(Found {
            text: row,
            key: cursor_key(relative),
            hits: hits.clone(),
        });
    }
    if !out.glob_counts.is_empty() {
        for row in &out.rows {
            for &i in &row.hits {
                *out.glob_counts[i].get_or_insert(0) += 1;
            }
        }
    }
    Ok(out)
}

fn fit_next(
    args: &mut FindFilesArgs,
    rows: &mut Vec<Found>,
    mut bytes: usize,
) -> Result<NextPage, ToolError> {
    // Reserve the filters once, excluding the two quotes of the empty cursor.
    args.after = Some(String::new());
    let fixed = NextPage::new(args).len() - 2;
    while let Some(last) = rows.last() {
        if fixed + json!(last.key).to_string().len() <= bytes {
            args.after = Some(last.key.clone());
            return Ok(NextPage::new(args));
        }
        bytes += last.text.len();
        rows.pop();
    }
    Err(ToolError::InvalidInput(
        "no entry fits with next in 64 KiB, narrow path or split globs into smaller batches".into(),
    ))
}

fn report(out: &FindFilesOutput) -> Report {
    let trunc = if out.next.is_some() {
        ", truncated"
    } else {
        ""
    };
    let mut report = Report::from(format!(
        "# {} ({} entries{trunc})",
        out.path,
        out.rows.len()
    ));
    report
        .facts
        .insert("truncated".into(), json!(out.next.is_some()));
    if out.skipped.unreadable > 0 {
        report.text.push_str(&format!(
            "\n# skipped: {} unreadable",
            out.skipped.unreadable
        ));
        out.skipped.render_samples(&mut report.text);
        report.facts.insert("skipped".into(), json!(out.skipped));
    }
    if !out.glob_counts.is_empty() {
        let counts = json!(out.glob_counts);
        report
            .text
            .push_str(&format!("\n# shown entries by glob: {counts}"));
        report.facts.insert("glob_counts".into(), counts);
    }
    for row in &out.rows {
        report.text.push_str(&row.text);
    }
    if let Some(next) = &out.next {
        next.append_to(&mut report);
    }
    report
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use mcptun_protocol::Capabilities;
    use serde_json::json;

    use super::{MAX_OUTPUT_BYTES, execute, report};
    use crate::WorkspaceEngine;
    use crate::test_support::TempDir;

    #[test]
    fn find_files_respects_gitignore_depth_glob_limits_symlinks_and_renders() {
        let ws = TempDir::new("find");
        let outside = TempDir::new("find-outside");
        fs::write(outside.0.join("secret.rs"), "fn secret() {}").unwrap();

        fs::write(ws.0.join(".gitignore"), "target/\n*.log\n").unwrap();
        fs::create_dir_all(ws.0.join(".git")).unwrap();
        fs::write(ws.0.join(".git/config"), "[core]\n").unwrap();
        fs::create_dir_all(ws.0.join("target/debug")).unwrap();
        fs::write(ws.0.join("target/debug/out.rs"), "ignored").unwrap();
        fs::write(ws.0.join("debug.log"), "ignored").unwrap();
        fs::create_dir_all(ws.0.join("crates/a/src")).unwrap();
        fs::write(ws.0.join("crates/a/Cargo.toml"), "[package]\nname=\"a\"\n").unwrap();
        fs::write(ws.0.join("crates/a/src/lib.rs"), "pub fn a() {}\n").unwrap();
        fs::write(ws.0.join("Cargo.toml"), "[workspace]\n").unwrap();
        symlink(outside.0.join("secret.rs"), ws.0.join("leak.rs")).unwrap();

        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();

        let run = |args| report(&execute(&engine, serde_json::from_value(args).unwrap()).unwrap());
        let all = run(json!({}));
        assert_eq!(
            all.text,
            concat!(
                "# . (4 entries)\nfile\t14\t.gitignore\nfile\t12\tCargo.toml",
                "\nfile\t19\tcrates/a/Cargo.toml\nfile\t14\tcrates/a/src/lib.rs"
            )
        );
        assert_eq!(all.facts["truncated"], false);
        assert!(all.facts.get("glob_counts").is_none());
        assert_eq!(
            run(json!({"max_depth":1})).text,
            "# . (3 entries)\nfile\t14\t.gitignore\nfile\t12\tCargo.toml\ndir\t-\tcrates/"
        );
        assert_eq!(
            run(json!({"globs":["*.rs"]})).text,
            "# . (1 entries)\nfile\t14\tcrates/a/src/lib.rs"
        );
        let multi = run(json!({"globs":["*.rs","lib.*","*.log","*.rs","out.rs","Cargo.toml"]}));
        assert_eq!(multi.facts["glob_counts"], json!([1, 1, 0, 1, 0, 2]));
        assert_eq!(multi.text.matches("lib.rs").count(), 1);
        assert!(multi.text.ends_with("crates/a/src/lib.rs\t[0,1,3]"));
        let lim = run(json!({"globs":["*.rs","Cargo.toml"],"max_results":2}));
        assert!(lim.text.contains("2 entries, truncated"));
        assert_eq!(lim.facts["truncated"], true);
        assert_eq!(lim.facts["glob_counts"], json!([0, 2]));
    }

    #[test]
    fn find_files_exclusions_prune_subtrees_and_preserve_original_indices() {
        let ws = TempDir::new("glob-batch");
        fs::create_dir_all(ws.0.join("src/generated")).unwrap();
        fs::write(ws.0.join("src/generated/x.rs"), "x").unwrap();
        fs::write(ws.0.join("src/lib.rs"), "y").unwrap();
        fs::write(ws.0.join("src/skip.rs"), "z").unwrap();
        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();
        let run = |args| report(&execute(&engine, serde_json::from_value(args).unwrap()).unwrap());
        let found = run(json!({"path":"src","globs":["!generated/","*.rs","!skip.rs","/lib.rs"]}));
        assert_eq!(found.facts["glob_counts"], json!([null, 1, null, 1]));
        assert_eq!(
            found.text,
            "# src (1 entries)\n# shown entries by glob: [null,1,null,1]\nfile\t1\tsrc/lib.rs\t[1,3]"
        );
        let dirs = run(json!({"path":"src","globs":["generated/"],"include_dirs":true}));
        assert_eq!(dirs.text, "# src (1 entries)\ndir\t-\tsrc/generated/");
        let negative = run(json!({"path":"src","globs":["!generated/","!skip.rs"]}));
        assert_eq!(negative.text, "# src (1 entries)\nfile\t1\tsrc/lib.rs");
    }

    #[test]
    fn find_files_byte_budget_includes_indices_and_counts_only_complete_rows() {
        let ws = TempDir::new("find-budget");
        for i in 0..300 {
            fs::write(ws.0.join(format!("{i:03}-{}.rs", "x".repeat(200))), "").unwrap();
        }
        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();
        let mut args = json!({"globs":vec!["*.rs";32],"max_results":1000});
        let indices = json!((0..32).collect::<Vec<_>>()).to_string();
        let mut count = 0;
        while !args.is_null() {
            let page = report(&execute(&engine, serde_json::from_value(args).unwrap()).unwrap());
            assert!(page.text.len() <= MAX_OUTPUT_BYTES);
            let rows = page.text.lines().filter(|line| line.starts_with("file\t"));
            let start = count;
            for row in rows {
                assert_eq!(
                    row,
                    format!("file\t0\t{count:03}-{}.rs\t{indices}", "x".repeat(200))
                );
                count += 1;
            }
            assert!(count > start && count - start < 300);
            assert_eq!(page.facts["glob_counts"], json!(vec![count - start; 32]));
            assert_eq!(page.facts["truncated"], count < 300);
            args = page.facts.get("next").cloned().unwrap_or_default();
        }
        assert_eq!(count, 300);
    }
}
