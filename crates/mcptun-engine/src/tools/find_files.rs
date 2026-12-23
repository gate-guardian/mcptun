use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::discovery::{
    MAX_OUTPUT_BYTES, NextPage, WalkScope, cursor_key, cursor_path, entry_row, row_field,
};
use crate::Mount;
use crate::error::ToolError;
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};
use crate::workspace::tool_error;
use mcptun_runtime::report::Report;
use mcptun_workspace::discovery::{
    COVERAGE_HEADER_BYTES, EntryKind, FindQuery, Globs, Unreadable, list_directory,
};
use mcptun_workspace::search::{default_paths, deserialize_globs};

const MAX_DIRS: usize = 20;

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct FindFilesArgs {
    /// Distinct workspace-relative directories, in output order. Defaults to the root.
    #[serde(default = "default_paths")]
    #[schemars(length(min = 1, max = 20), inner(length(min = 1)))]
    paths: Vec<String>,
    /// Match any of 1-32 Gitignore-style globs in one walk. Leading ! excludes across the batch.
    #[serde(
        default,
        deserialize_with = "deserialize_globs",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[schemars(length(min = 1, max = 32), inner(length(min = 1)))]
    globs: Vec<String>,
    /// Defaults to one level without globs and unlimited with globs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 20))]
    max_depth: Option<usize>,
    /// Show ignored entries by default at depth one. Recursive walks respect ignore rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    include_ignored: Option<bool>,
    /// Shared across all roots. Defaults to 200.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000))]
    limit: Option<usize>,
    /// Exclusive cursor per requested directory. Pass the whole next object back unchanged.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    after: BTreeMap<String, String>,
}

struct Listing {
    dirs: Vec<Directory>,
    skipped: Unreadable,
    counts: Vec<Option<usize>>,
    next: Option<NextPage>,
}

struct Row {
    key: PathBuf,
    text: String,
    hits: Vec<usize>,
}

#[derive(Default)]
struct Directory {
    path: String,
    rows: Vec<Row>,
    total: Option<usize>,
    available: usize,
    shown: usize,
    error: Option<String>,
}

impl Directory {
    fn truncated(&self) -> bool {
        self.shown < self.available
    }

    fn header(&self) -> String {
        let path = row_field(&self.path);
        if let Some(error) = &self.error {
            return format!("# {path} (error) {}", row_field(error));
        }
        let trunc = if self.truncated() { ", truncated" } else { "" };
        let total = self.total.map(|n| format!("/{n}")).unwrap_or_default();
        format!("# {path} ({}{total} entries{trunc})", self.shown)
    }
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_sync(
        ToolMeta {
            name: "find_files",
            capability: ToolCapability::Read,
            description: ToolDescription::Static(
                "Browse immediate children of 1-20 directories (default root), including ignored names and symlink types. Supply globs to search recursively or max_depth to bound traversal. Rows use workspace-relative paths ready for read_files. Pass next unchanged to continue.",
            ),
            annotations: ToolAnnotations::Static(|| {
                json!({ "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true })
            }),
        },
        |mount,args| execute(mount,args).map(|out| report(&out)),
    );
}

fn execute(engine: &Mount, args: FindFilesArgs) -> Result<Listing, ToolError> {
    let limit = args.limit.unwrap_or(200);
    if !(1..=1000).contains(&limit) {
        return Err(ToolError::InvalidInput("limit must be 1-1000".into()));
    }
    let depth = args.max_depth.or(args.globs.is_empty().then_some(1));
    if depth.is_some_and(|d| !(1..=20).contains(&d)) {
        return Err(ToolError::InvalidInput("max_depth must be 1-20".into()));
    }
    if !(1..=MAX_DIRS).contains(&args.paths.len()) {
        return Err(ToolError::InvalidInput(format!(
            "paths must contain 1-{MAX_DIRS} directories"
        )));
    }
    if args.after.keys().any(|key| !args.paths.contains(key)) {
        return Err(ToolError::InvalidInput(
            "each after key must match a directory in paths, pass next unchanged".into(),
        ));
    }
    let shallow = depth == Some(1);
    let include_ignored = args.include_ignored.unwrap_or(shallow);
    let globs = Globs::compile(&args.globs).map_err(tool_error)?;
    let mut listing = Listing {
        dirs: Vec::new(),
        next: None,
        skipped: Unreadable::default(),
        counts: globs.initial_counts(args.globs.len()),
    };
    let mut seen = HashMap::new();
    for (i, path) in args.paths.iter().enumerate() {
        if path.is_empty() {
            return Err(ToolError::InvalidInput(format!(
                "paths[{i}] is empty, use '.' for the root"
            )));
        }
        let after = args
            .after
            .get(path)
            .map(|s| cursor_path(engine, s))
            .transpose()?;
        if let (Some(key), Some(max)) = (&after, depth)
            && key.components().count() > max
        {
            return Err(ToolError::InvalidInput(format!(
                "after for paths[{i}] exceeds max_depth, pass next unchanged"
            )));
        }
        let mut dir = Directory {
            path: path.clone(),
            ..Default::default()
        };
        let scope = WalkScope::new(engine, path);
        if let Ok(scope) = &scope
            && let Some(first) = seen.insert(scope.start.clone(), i)
        {
            return Err(ToolError::InvalidInput(format!(
                "paths[{i}] duplicates paths[{first}], list each directory once"
            )));
        }
        let result = scope.and_then(|scope| {
            if shallow && args.globs.is_empty() && include_ignored {
                return dir.browse(engine, &scope, after.as_deref(), limit);
            }
            let query = FindQuery {
                globs: &globs,
                start: &scope.start,
                collection: scope.collection,
                after: after.map(|key| scope.start.join(key)),
                max_depth: depth,
                include_ignored,
            };
            listing.walk(engine, &mut dir, &scope, query, limit)
        });
        if let Err(err) = result {
            if args.paths.len() == 1 || matches!(err, ToolError::PermissionDenied(_)) {
                return Err(err);
            }
            dir = Directory {
                path: path.clone(),
                error: Some(err.to_string()),
                ..Default::default()
            };
        }
        listing.dirs.push(dir);
    }
    listing.next = share_entries(engine, &mut listing.dirs, &args, limit)?;
    Ok(listing)
}

impl Listing {
    fn walk(
        &mut self,
        engine: &Mount,
        dir: &mut Directory,
        scope: &WalkScope<'_>,
        query: FindQuery<'_>,
        limit: usize,
    ) -> Result<(), ToolError> {
        let mut bytes = MAX_OUTPUT_BYTES;
        for &path in &scope.paths {
            let (ws, relative) = engine.target(path)?;
            let base = if scope.collection {
                ws.root.resolve_existing(&relative).map_err(tool_error)?
            } else {
                scope.start.clone()
            };
            for entry in query
                .walk(&ws.root, &base, &mut self.skipped)
                .map_err(tool_error)?
            {
                dir.available += 1;
                if dir.rows.len() == limit {
                    return Ok(());
                }
                let mut text = entry_row(entry.kind, &ws.display(&entry.path));
                if !self.counts.is_empty() {
                    text.push_str(&format!("\t{}", json!(entry.hits)));
                }
                if text.len() > bytes {
                    return Ok(());
                }
                bytes -= text.len();
                let key = entry
                    .path
                    .strip_prefix(&scope.start)
                    .expect("walk under start")
                    .to_owned();
                dir.rows.push(Row {
                    key,
                    text,
                    hits: entry.hits,
                });
            }
        }
        Ok(())
    }
}

impl Directory {
    fn browse(
        &mut self,
        engine: &Mount,
        scope: &WalkScope<'_>,
        after: Option<&Path>,
        limit: usize,
    ) -> Result<(), ToolError> {
        if scope.collection {
            let names = &scope.paths;
            let start = after.map_or(0, |key| {
                names.partition_point(|name| OsStr::new(name) <= key.as_os_str())
            });
            self.total = Some(names.len());
            self.available = names.len() - start;
            self.rows = names[start..]
                .iter()
                .take(limit)
                .map(|name| Row {
                    key: (*name).into(),
                    text: entry_row(EntryKind::Dir, name),
                    hits: vec![],
                })
                .collect();
        } else {
            let (ws, _) = engine.target(&self.path)?;
            let page = list_directory(&ws.root, &scope.start, after.map(Path::as_os_str), limit)
                .map_err(tool_error)?;
            self.total = Some(page.total);
            self.available = page.available;
            self.rows = page
                .entries
                .into_iter()
                .map(|(name, kind)| Row {
                    text: entry_row(kind, &ws.display(&scope.start.join(&name))),
                    key: name.into(),
                    hits: vec![],
                })
                .collect();
        }
        Ok(())
    }
}

fn share_entries(
    engine: &Mount,
    dirs: &mut [Directory],
    args: &FindFilesArgs,
    mut remaining: usize,
) -> Result<Option<NextPage>, ToolError> {
    // Each initial header needs a newline and up to three more digits for shown (max 1000).
    let headers: usize = dirs.iter().map(|dir| dir.header().len() + 4).sum();
    let mut bytes = MAX_OUTPUT_BYTES
        .checked_sub(headers + COVERAGE_HEADER_BYTES + 200)
        .ok_or_else(|| {
            ToolError::InvalidInput(
                "directory headers exceed 64 KiB, split paths or split globs into smaller batches"
                    .into(),
            )
        })?;
    let mut order = Vec::with_capacity(remaining);
    while remaining > 0 {
        let before = remaining;
        for (i, dir) in dirs.iter_mut().enumerate() {
            if let Some(row) = dir.rows.get(dir.shown)
                && row.text.len() <= bytes
            {
                dir.shown += 1;
                order.push(i);
                bytes -= row.text.len();
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
        }
        if remaining == before {
            break;
        }
    }
    if !dirs.iter().any(Directory::truncated) {
        return Ok(None);
    }

    // Avoid repeatedly serializing filters that cannot fit even without a cursor.
    if json!(args.globs).to_string().len() > MAX_OUTPUT_BYTES {
        return Err(ToolError::InvalidInput(
            "filters exceed 64 KiB, split globs".into(),
        ));
    }
    // Make room for the actual continuation, undoing whole rows in reverse grant order.
    while let Some(&last) = order.last() {
        let next = next_page(engine, dirs, args, last + 1);
        if next.len() <= bytes {
            return Ok(Some(next));
        }
        order.pop();
        let dir = &mut dirs[last];
        dir.shown -= 1;
        bytes += dir.rows[dir.shown].text.len();
    }
    Err(ToolError::InvalidInput(
        "no directory entry fits with next in 64 KiB, split paths or split globs into smaller batches".into(),
    ))
}

fn next_page(engine: &Mount, dirs: &[Directory], args: &FindFilesArgs, start: usize) -> NextPage {
    let mut next = FindFilesArgs {
        paths: Vec::new(),
        after: BTreeMap::new(),
        ..args.clone()
    };
    // Continue the round even when a page has fewer entries than directories.
    for dir in dirs[start..]
        .iter()
        .chain(&dirs[..start])
        .filter(|d| d.truncated())
    {
        next.paths.push(dir.path.clone());
        let key = match dir.rows[..dir.shown].last() {
            Some(row) => Some(cursor_key(engine, &row.key)),
            None => args.after.get(&dir.path).cloned(),
        };
        if let Some(key) = key {
            next.after.insert(dir.path.clone(), key);
        }
    }
    NextPage::new(&next)
}

fn report(listing: &Listing) -> Report {
    let mut counts = listing.counts.clone();
    if !counts.is_empty() {
        for row in listing.dirs.iter().flat_map(|dir| &dir.rows[..dir.shown]) {
            for &i in &row.hits {
                *counts[i].get_or_insert(0) += 1;
            }
        }
    }
    let mut text = String::new();
    let mut facts = Vec::with_capacity(listing.dirs.len());
    for (i, dir) in listing.dirs.iter().enumerate() {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&dir.header());
        if i == 0 {
            if listing.skipped.unreadable > 0 {
                text.push_str(&format!(
                    "\n# skipped: {} unreadable",
                    listing.skipped.unreadable
                ));
                listing.skipped.render_samples(&mut text);
            }
            if !counts.is_empty() {
                text.push_str(&format!("\n# shown entries by glob: {}", json!(counts)));
            }
        }
        for row in &dir.rows[..dir.shown] {
            text.push_str(&row.text);
        }
        facts.push(match &dir.error {
            Some(error) => json!({"path":dir.path, "status":"error", "error":error}),
            None => json!({"path":dir.path, "status":"ok", "shown":dir.shown,
                "total":dir.total, "truncated":dir.truncated()}),
        });
    }
    let mut report = Report::from(text);
    report.facts.insert("dirs".into(), facts.into());
    report
        .facts
        .insert("truncated".into(), json!(listing.next.is_some()));
    if listing.skipped.unreadable > 0 {
        report
            .facts
            .insert("skipped".into(), json!(listing.skipped));
    }
    if !counts.is_empty() {
        report.facts.insert("glob_counts".into(), json!(counts));
    }
    if let Some(next) = &listing.next {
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
    use crate::Mount;
    use crate::test_support::TempDir;

    #[test]
    fn find_files_includes_ignored_names_and_describes_symlinks() {
        let ws = TempDir::new("ws");
        let outside = TempDir::new("out");
        fs::write(outside.0.join("secret.txt"), "x").unwrap();
        fs::create_dir_all(ws.0.join("src")).unwrap();
        fs::write(ws.0.join("Cargo.toml"), "[workspace]\n").unwrap();
        fs::write(ws.0.join(".gitignore"), "target/\n").unwrap();
        fs::create_dir(ws.0.join("target")).unwrap();
        symlink(ws.0.join("Cargo.toml"), ws.0.join("link.toml")).unwrap();
        symlink(outside.0.join("secret.txt"), ws.0.join("escape.txt")).unwrap();

        let engine = Mount::open(&ws.0, Capabilities::read_only()).unwrap();
        let out = execute(&engine, serde_json::from_value(json!({})).unwrap()).unwrap();
        assert_eq!(
            report(&out).text,
            concat!(
                "# . (6/6 entries)\nfile\t8\t.gitignore\nfile\t12\tCargo.toml",
                "\nsymlink_external\t-\tescape.txt\nsymlink_file\t12\tlink.toml",
                "\ndir\t-\tsrc/\ndir\t-\ttarget/"
            )
        );

        let limited =
            execute(&engine, serde_json::from_value(json!({"limit":2})).unwrap()).unwrap();
        let first = report(&limited);
        let next = json!({"paths":["."],"limit":2,"after":{".":"Cargo.toml"}});
        assert_eq!(first.facts["next"], next);
        assert_eq!(
            first.text,
            format!(
                "# . (2/6 entries, truncated)\nfile\t8\t.gitignore\nfile\t12\tCargo.toml\nnext: {next}"
            )
        );
    }

    #[test]
    fn large_directories_share_a_bounded_page_of_whole_rows() {
        let ws = TempDir::new("dirs-budget");
        let paths = vec!["a".to_string(), "b".to_string()];
        for path in &paths {
            let dir = ws.0.join(path);
            fs::create_dir(&dir).unwrap();
            for i in (0..250).rev() {
                fs::write(dir.join(format!("{i:03}-{}", "x".repeat(200))), "").unwrap();
            }
        }
        let engine = Mount::open(&ws.0, Capabilities::read_only()).unwrap();
        let mut args = json!({"paths":paths,"limit":500});
        let mut counts = [0; 2];
        while !args.is_null() {
            let page = execute(&engine, serde_json::from_value(args).unwrap()).unwrap();
            let result = report(&page);
            assert!(result.text.len() <= MAX_OUTPUT_BYTES);
            assert!(page.dirs[0].shown.abs_diff(page.dirs[1].shown) <= 1);
            for dir in page.dirs {
                let index = usize::from(dir.path == "b");
                assert!(dir.shown > 0);
                for row in &dir.rows[..dir.shown] {
                    assert_eq!(
                        row.text,
                        format!(
                            "\nfile\t0\t{}/{:03}-{}",
                            dir.path,
                            counts[index],
                            "x".repeat(200)
                        )
                    );
                    counts[index] += 1;
                }
                assert_eq!(dir.truncated(), counts[index] < 250);
            }
            args = result.facts.get("next").cloned().unwrap_or_default();
        }
        assert_eq!(counts, [250, 250]);
    }
    #[test]
    fn find_files_exclusions_prune_subtrees_and_preserve_original_indices() {
        let ws = TempDir::new("glob-batch");
        fs::create_dir_all(ws.0.join("src/generated")).unwrap();
        fs::write(ws.0.join("src/generated/x.rs"), "x").unwrap();
        fs::write(ws.0.join("src/lib.rs"), "y").unwrap();
        fs::write(ws.0.join("src/skip.rs"), "z").unwrap();
        let engine = Mount::open(&ws.0, Capabilities::read_only()).unwrap();
        let run = |args| execute(&engine, serde_json::from_value(args).unwrap()).unwrap();
        let found = report(&run(
            json!({"paths":["src"],"globs":["!generated/","*.rs","!skip.rs","/lib.rs"]}),
        ));
        assert_eq!(found.facts["glob_counts"], json!([null, 1, null, 1]));
        assert!(found.text.contains("file\t1\tsrc/lib.rs\t[1,3]"));
        assert!(!found.text.contains("generated") && !found.text.contains("skip.rs"));

        let dirs = run(json!({"paths":["src"],"globs":["generated/"]}));
        assert_eq!(dirs.dirs[0].shown, 1);
        assert_eq!(dirs.dirs[0].rows[0].text, "\ndir\t-\tsrc/generated/");

        let negative = run(json!({"paths":["src"],"globs":["!generated/","!skip.rs"]}));
        assert_eq!(negative.dirs[0].shown, 1);
        assert_eq!(negative.dirs[0].rows[0].text, "\nfile\t1\tsrc/lib.rs");
    }

    #[test]
    fn find_files_byte_budget_includes_indices_and_counts_only_complete_rows() {
        let ws = TempDir::new("find-budget");
        for i in 0..300 {
            fs::write(ws.0.join(format!("{i:03}-{}.rs", "x".repeat(200))), "").unwrap();
        }
        let engine = Mount::open(&ws.0, Capabilities::read_only()).unwrap();
        let mut args = json!({"globs":vec!["*.rs";32],"limit":1000});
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
