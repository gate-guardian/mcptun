use std::collections::{BTreeMap, HashMap};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::Path;

use rustix::fs::FileType;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::discovery::{EntryKind, MAX_OUTPUT_BYTES, NextPage, cursor_key, cursor_path, row_field};
use crate::WorkspaceEngine;
use crate::error::ToolError;
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};
use crate::runtime::report::Report;
use crate::workspace::WorkspaceRoot;

const MAX_DIRS: usize = 20;
const DEFAULT_MAX_ENTRIES: usize = 200;
const HARD_MAX_ENTRIES: usize = 500;

fn default_paths() -> Vec<String> {
    vec![".".into()]
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListDirsArgs {
    /// Distinct workspace-relative directories, in output order. Defaults to the root.
    #[serde(default = "default_paths")]
    #[schemars(length(min = 1, max = 20), inner(length(min = 1)))]
    paths: Vec<String>,
    /// Total entries shared across directories, default 200.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 500))]
    max_entries: Option<usize>,
    /// Exclusive cursor per requested directory. Pass the whole next object back unchanged.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    after: BTreeMap<String, String>,
}

#[derive(Debug)]
struct Listing {
    dirs: Vec<Directory>,
    next: Option<NextPage>,
}

#[derive(Debug)]
struct Row {
    name: OsString,
    text: String,
}

#[derive(Debug)]
struct Directory {
    path: String,
    rows: Vec<Row>,
    total: usize,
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
        format!("# {path} ({}/{} entries{trunc})", self.shown, self.total)
    }
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_sync(
        ToolMeta {
            name: "list_dirs",
            capability: ToolCapability::Read,
            allow_in_job: true,
            description: ToolDescription::Static(
                "List immediate children of 1-20 directories, including ignored names and symlink types. Omit paths for the workspace root. Pass next as the next call's arguments to continue. Use find_files for recursive glob searches.",
            ),
            annotations: ToolAnnotations::Static(|| {
                json!({ "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true })
            }),
        },
        execute,
        report,
    );
}

fn execute(engine: &WorkspaceEngine, args: ListDirsArgs) -> Result<Listing, ToolError> {
    if !(1..=MAX_DIRS).contains(&args.paths.len()) {
        return Err(ToolError::InvalidInput(format!(
            "paths must contain 1-{MAX_DIRS} directories"
        )));
    }
    let max_entries = args.max_entries.unwrap_or(DEFAULT_MAX_ENTRIES);
    if !(1..=HARD_MAX_ENTRIES).contains(&max_entries) {
        return Err(ToolError::InvalidInput(format!(
            "max_entries must be 1-{HARD_MAX_ENTRIES}"
        )));
    }
    if args.after.keys().any(|key| !args.paths.contains(key)) {
        return Err(ToolError::InvalidInput(
            "each after key must match a directory in paths, pass next unchanged".into(),
        ));
    }
    let root = &engine.root;
    let single = args.paths.len() == 1;
    let mut seen = HashMap::new();
    let mut dirs = Vec::with_capacity(args.paths.len());
    for (i, path) in args.paths.iter().enumerate() {
        if path.is_empty() {
            return Err(ToolError::InvalidInput(format!(
                "paths[{i}] is empty, use '.' for the root"
            )));
        }
        let after = args.after.get(path).map(|s| cursor_path(s)).transpose()?;
        if after.as_ref().is_some_and(|p| p.components().count() != 1) {
            return Err(ToolError::InvalidInput(format!(
                "after for paths[{i}] must identify one child, pass next unchanged"
            )));
        }
        let resolved = root.resolve_existing(path);
        if let Ok(dir) = &resolved
            && let Some(first) = seen.insert(dir.clone(), i)
        {
            return Err(ToolError::InvalidInput(format!(
                "paths[{i}] duplicates paths[{first}], list each directory once"
            )));
        }
        let result = resolved.and_then(|dir| {
            list_one(
                root,
                &dir,
                after.as_deref().map(Path::as_os_str),
                max_entries,
            )
        });
        let (rows, total, available, error) = match result {
            Ok((rows, total, available)) => (rows, total, available, None),
            Err(err @ ToolError::PermissionDenied(_)) => return Err(err),
            Err(err) if single => return Err(err),
            Err(err) => (Vec::new(), 0, 0, Some(err.to_string())),
        };
        dirs.push(Directory {
            path: path.clone(),
            rows,
            total,
            available,
            shown: 0,
            error,
        });
    }
    let next = share_entries(&mut dirs, &args, max_entries)?;
    Ok(Listing { dirs, next })
}

fn list_one(
    root: &WorkspaceRoot,
    dir: &Path,
    after: Option<&OsStr>,
    limit: usize,
) -> Result<(Vec<Row>, usize, usize), ToolError> {
    // Count the whole directory but retain only the first page beyond the cursor.
    let mut first = BTreeMap::new();
    let mut total = 0;
    let mut available = 0;
    for entry in root.read_dir(dir)? {
        let entry = entry?;
        total += 1;
        if after.is_some_and(|key| entry.name.as_os_str() <= key) {
            continue;
        }
        available += 1;
        first.insert(entry.name, (entry.kind, entry.size));
        if first.len() > limit {
            first.pop_last();
        }
    }
    let rows = first
        .into_iter()
        .map(|(name, (kind, size))| {
            let (kind, size) = match kind {
                FileType::Directory => (EntryKind::Dir, None),
                FileType::RegularFile => (EntryKind::File, Some(size)),
                FileType::Symlink => symlink_kind(root, &dir.join(&name)),
                _ => (EntryKind::Special, None),
            };
            Row {
                text: kind.row(&name.to_string_lossy(), size),
                name,
            }
        })
        .collect();
    Ok((rows, total, available))
}

fn symlink_kind(root: &WorkspaceRoot, path: &Path) -> (EntryKind, Option<u64>) {
    let Some(target) = fs::canonicalize(path)
        .ok()
        .filter(|p| p.starts_with(root.root()))
    else {
        return (EntryKind::SymlinkExternal, None);
    };
    match root.metadata(&target) {
        Ok(meta) if meta.is_dir() => (EntryKind::SymlinkDir, None),
        Ok(meta) if meta.is_file() => (EntryKind::SymlinkFile, Some(meta.len())),
        _ => (EntryKind::SymlinkSpecial, None),
    }
}

fn share_entries(
    dirs: &mut [Directory],
    args: &ListDirsArgs,
    mut remaining: usize,
) -> Result<Option<NextPage>, ToolError> {
    // Each initial header needs a newline and up to two more digits for shown (max 500).
    let headers: usize = dirs.iter().map(|dir| dir.header().len() + 3).sum();
    let mut bytes = MAX_OUTPUT_BYTES.checked_sub(headers).ok_or_else(|| {
        ToolError::InvalidInput(
            "directory headers exceed 64 KiB, split paths into smaller batches".into(),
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

    // Make room for the actual continuation, undoing whole rows in reverse grant order.
    while let Some(&last) = order.last() {
        let next = next_page(dirs, args, last + 1);
        if next.len() <= bytes {
            return Ok(Some(next));
        }
        order.pop();
        let dir = &mut dirs[last];
        dir.shown -= 1;
        bytes += dir.rows[dir.shown].text.len();
    }
    Err(ToolError::InvalidInput(
        "no directory entry fits with next in 64 KiB, split paths into smaller batches".into(),
    ))
}

fn next_page(dirs: &[Directory], args: &ListDirsArgs, start: usize) -> NextPage {
    let mut next = ListDirsArgs {
        paths: Vec::new(),
        after: BTreeMap::new(),
        max_entries: args.max_entries,
    };
    // Continue the round even when a page has fewer entries than directories.
    for dir in dirs[start..]
        .iter()
        .chain(&dirs[..start])
        .filter(|d| d.truncated())
    {
        next.paths.push(dir.path.clone());
        let key = match dir.rows[..dir.shown].last() {
            Some(row) => Some(cursor_key(Path::new(&row.name))),
            None => args.after.get(&dir.path).cloned(),
        };
        if let Some(key) = key {
            next.after.insert(dir.path.clone(), key);
        }
    }
    NextPage::new(&next)
}

fn report(listing: &Listing) -> Report {
    let mut text = String::new();
    let mut facts = Vec::with_capacity(listing.dirs.len());
    for dir in &listing.dirs {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&dir.header());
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

    use super::{ListDirsArgs, MAX_OUTPUT_BYTES, execute, report};
    use crate::WorkspaceEngine;
    use crate::test_support::TempDir;

    #[test]
    fn list_dirs_includes_ignored_names_and_describes_symlinks() {
        let ws = TempDir::new("ws");
        let outside = TempDir::new("out");
        fs::write(outside.0.join("secret.txt"), "x").unwrap();
        fs::create_dir_all(ws.0.join("src")).unwrap();
        fs::write(ws.0.join("Cargo.toml"), "[workspace]\n").unwrap();
        fs::write(ws.0.join(".gitignore"), "target/\n").unwrap();
        fs::create_dir(ws.0.join("target")).unwrap();
        symlink(ws.0.join("Cargo.toml"), ws.0.join("link.toml")).unwrap();
        symlink(outside.0.join("secret.txt"), ws.0.join("escape.txt")).unwrap();

        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();
        let out = execute(
            &engine,
            ListDirsArgs {
                paths: vec![".".into()],
                max_entries: None,
                after: Default::default(),
            },
        )
        .unwrap();
        assert_eq!(
            report(&out).text,
            concat!(
                "# . (6/6 entries)\nfile\t8\t.gitignore\nfile\t12\tCargo.toml",
                "\nsymlink_external\t-\tescape.txt\nsymlink_file\t12\tlink.toml",
                "\ndir\t-\tsrc/\ndir\t-\ttarget/"
            )
        );

        let limited = execute(
            &engine,
            ListDirsArgs {
                paths: vec![".".into()],
                max_entries: Some(2),
                after: Default::default(),
            },
        )
        .unwrap();
        let first = report(&limited);
        let next = json!({"paths":["."],"max_entries":2,"after":{".":"Cargo.toml"}});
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
        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();
        let mut args = json!({"paths":paths,"max_entries":500});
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
                        format!("\nfile\t0\t{:03}-{}", counts[index], "x".repeat(200))
                    );
                    counts[index] += 1;
                }
                assert_eq!(dir.truncated(), counts[index] < 250);
            }
            args = result.facts.get("next").cloned().unwrap_or_default();
        }
        assert_eq!(counts, [250, 250]);
    }
}
