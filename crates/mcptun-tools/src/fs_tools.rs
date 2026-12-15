use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;

use ignore::WalkBuilder;
use ignore::overrides::OverrideBuilder;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::boundary::{
    ToolError, WorkspaceRoot, ensure_directory, ensure_regular_file, validate_relative_components,
};

const DEFAULT_MAX_ENTRIES: usize = 200;
const HARD_MAX_ENTRIES: usize = 500;
const DEFAULT_FIND_RESULTS: usize = 200;
const HARD_FIND_RESULTS: usize = 1000;
const MAX_FIND_OUTPUT_BYTES: usize = 64 * 1024;
const HARD_MAX_DEPTH: usize = 20;
const HARD_MAX_BATCH_FILES: usize = 20;
const DEFAULT_READ_BYTES: usize = 64 * 1024;
const HARD_READ_BYTES: usize = 200 * 1024;
const MAX_READABLE_FILE_BYTES: u64 = 10 * 1024 * 1024;

const fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct ListDirArgs {
    #[serde(default = "default_dot")]
    path: String,
    #[serde(default)]
    max_entries: Option<usize>,
}

fn default_dot() -> String {
    ".".to_string()
}

pub fn list_dir(root: &WorkspaceRoot, args: Value) -> Result<Value, ToolError> {
    let parsed: ListDirArgs = serde_json::from_value(args)
        .map_err(|e| ToolError::InvalidInput(format!("invalid list_dir arguments: {e}")))?;
    let max_entries = parsed
        .max_entries
        .unwrap_or(DEFAULT_MAX_ENTRIES)
        .clamp(1, HARD_MAX_ENTRIES);

    let dir_path = root.resolve_existing(&parsed.path)?;
    ensure_directory(&dir_path)?;

    let mut entries = Vec::new();
    for entry_res in fs::read_dir(&dir_path)? {
        let entry = entry_res?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let file_type = entry.file_type()?;
        let (kind, size_bytes): (&'static str, Option<u64>) = if file_type.is_symlink() {
            // Check resolved target stays inside workspace root before reporting type
            let link_path = entry.path();
            let resolved_ok = fs::canonicalize(&link_path)
                .ok()
                .filter(|c| c.starts_with(root.root()));
            if let Some(target) = resolved_ok {
                let meta = fs::metadata(&target).ok();
                if meta.as_ref().is_some_and(fs::Metadata::is_dir) {
                    ("symlink_dir", None)
                } else if meta.as_ref().is_some_and(fs::Metadata::is_file) {
                    ("symlink_file", Some(meta.map_or(0, |m| m.len())))
                } else {
                    ("symlink_special", None)
                }
            } else {
                ("symlink_external", None)
            }
        } else if file_type.is_dir() {
            ("dir", None)
        } else if file_type.is_file() {
            let sz = entry.metadata().map_or(0, |m| m.len());
            ("file", Some(sz))
        } else {
            ("special", None)
        };
        entries.push((name, kind, size_bytes));
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let total_seen = entries.len();
    let truncated = total_seen > max_entries;
    entries.truncate(max_entries);

    let items: Vec<Value> = entries
        .into_iter()
        .map(|(name, kind, size_bytes)| match size_bytes {
            Some(sz) => json!({
                "name": name,
                "kind": kind,
                "size_bytes": sz,
            }),
            None => json!({
                "name": name,
                "kind": kind,
            }),
        })
        .collect();

    Ok(json!({
        "path": root.display_rel(&dir_path),
        "entries": items,
        "truncated": truncated,
        "total_seen": total_seen,
    }))
}

#[derive(Debug, Deserialize)]
struct FindFilesArgs {
    #[serde(default = "default_dot")]
    path: String,
    #[serde(default)]
    glob: Option<String>,
    #[serde(default)]
    max_depth: Option<usize>,
    #[serde(default)]
    include_dirs: Option<bool>,
    #[serde(default)]
    max_results: Option<usize>,
}

pub fn find_files(root: &WorkspaceRoot, args: Value) -> Result<Value, ToolError> {
    let parsed: FindFilesArgs = serde_json::from_value(args)
        .map_err(|e| ToolError::InvalidInput(format!("invalid find_files arguments: {e}")))?;

    let max_depth = match parsed.max_depth {
        Some(0) => {
            return Err(ToolError::InvalidInput("max_depth must be >= 1".into()));
        }
        Some(d) => Some(d.clamp(1, HARD_MAX_DEPTH)),
        None => None,
    };

    let max_results = parsed
        .max_results
        .unwrap_or(DEFAULT_FIND_RESULTS)
        .clamp(1, HARD_FIND_RESULTS);

    let start_dir = root.resolve_existing(&parsed.path)?;
    ensure_directory(&start_dir)?;

    let glob_opt = parsed
        .glob
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let include_dirs = parsed
        .include_dirs
        .unwrap_or(parsed.max_depth.is_some() && glob_opt.is_none());

    let mut walker_builder = WalkBuilder::new(&start_dir);
    walker_builder
        .follow_links(false)
        .hidden(false)
        .require_git(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .sort_by_file_name(|a, b| a.cmp(b))
        .filter_entry(|entry| entry.file_name() != ".git");

    if let Some(depth) = max_depth {
        walker_builder.max_depth(Some(depth));
    }

    let dir_override_matcher = if let Some(glob_pat) = glob_opt {
        let mut overrides = OverrideBuilder::new(&start_dir);
        overrides
            .add(glob_pat)
            .map_err(|e| ToolError::InvalidInput(format!("invalid glob '{glob_pat}': {e}")))?;
        let built = overrides
            .build()
            .map_err(|e| ToolError::InvalidInput(format!("invalid glob '{glob_pat}': {e}")))?;
        walker_builder.overrides(built);

        let mut dir_overrides = OverrideBuilder::new(&start_dir);
        dir_overrides
            .add(glob_pat)
            .map_err(|e| ToolError::InvalidInput(format!("invalid glob '{glob_pat}': {e}")))?;
        Some(
            dir_overrides
                .build()
                .map_err(|e| ToolError::InvalidInput(format!("invalid glob '{glob_pat}': {e}")))?,
        )
    } else {
        None
    };

    let mut entries = Vec::new();
    let mut output_bytes = 0usize;
    let mut truncated = false;

    for dent_res in walker_builder.build() {
        let dent = match dent_res {
            Ok(d) => d,
            Err(_) => continue,
        };
        if dent.depth() == 0 {
            continue;
        }
        let Some(ft) = dent.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if !ft.is_file() && !(include_dirs && ft.is_dir()) {
            continue;
        }

        let path = dent.path();
        let Ok(canonical) = fs::canonicalize(path) else {
            continue;
        };
        if !canonical.starts_with(root.root()) {
            continue;
        }

        if ft.is_dir()
            && let Some(matcher) = &dir_override_matcher
        {
            let rel_from_start = canonical.strip_prefix(&start_dir).unwrap_or(path);
            if !matcher.matched(rel_from_start, true).is_whitelist() {
                continue;
            }
        }

        let (kind, size_bytes): (&'static str, Option<u64>) = if ft.is_dir() {
            ("dir", None)
        } else {
            let sz = dent.metadata().map_or(0, |m| m.len());
            ("file", Some(sz))
        };

        let rel_display = root.display_rel(&canonical);
        let approx_len = rel_display.len() + 48;
        if entries.len() >= max_results
            || (!entries.is_empty() && output_bytes + approx_len > MAX_FIND_OUTPUT_BYTES)
        {
            truncated = true;
            break;
        }

        output_bytes += approx_len;
        let item = match size_bytes {
            Some(sz) => json!({
                "path": rel_display,
                "kind": kind,
                "size_bytes": sz,
            }),
            None => json!({
                "path": rel_display,
                "kind": kind,
            }),
        };
        entries.push(item);
    }

    Ok(json!({
        "path": root.display_rel(&start_dir),
        "count": entries.len(),
        "entries": entries,
        "truncated": truncated,
    }))
}

#[derive(Debug, Deserialize)]
struct ReadFileArgs {
    path: String,
    #[serde(default)]
    start_line: Option<usize>,
    #[serde(default)]
    end_line: Option<usize>,
    #[serde(default)]
    max_bytes: Option<usize>,
    #[serde(default = "default_true")]
    include_sha256: bool,
}

pub fn read_file(root: &WorkspaceRoot, args: Value) -> Result<Value, ToolError> {
    let parsed: ReadFileArgs = serde_json::from_value(args)
        .map_err(|e| ToolError::InvalidInput(format!("invalid read_file arguments: {e}")))?;

    let max_bytes = parsed
        .max_bytes
        .unwrap_or(DEFAULT_READ_BYTES)
        .clamp(1, HARD_READ_BYTES);

    let file_path = root.resolve_existing(&parsed.path)?;
    read_file_resolved(
        root,
        &file_path,
        &parsed.path,
        parsed.start_line,
        parsed.end_line,
        max_bytes,
        parsed.include_sha256,
    )
}

#[derive(Debug, Deserialize)]
struct ReadManyFileItem {
    path: String,
    #[serde(default)]
    start_line: Option<usize>,
    #[serde(default)]
    end_line: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct ReadManyFilesArgs {
    files: Vec<ReadManyFileItem>,
    #[serde(default)]
    max_bytes: Option<usize>,
    #[serde(default)]
    max_bytes_per_file: Option<usize>,
    #[serde(default = "default_true")]
    include_sha256: bool,
}

pub fn read_many_files(root: &WorkspaceRoot, args: Value) -> Result<Value, ToolError> {
    let parsed: ReadManyFilesArgs = serde_json::from_value(args)
        .map_err(|e| ToolError::InvalidInput(format!("invalid read_many_files arguments: {e}")))?;

    if parsed.files.is_empty() {
        return Err(ToolError::InvalidInput(
            "files must contain at least 1 entry".into(),
        ));
    }
    if parsed.files.len() > HARD_MAX_BATCH_FILES {
        return Err(ToolError::InvalidInput(format!(
            "files cannot exceed {HARD_MAX_BATCH_FILES} entries per call"
        )));
    }

    let total_budget = parsed
        .max_bytes
        .unwrap_or(DEFAULT_READ_BYTES)
        .clamp(1, HARD_READ_BYTES);
    let per_file_cap = parsed
        .max_bytes_per_file
        .map(|v| v.clamp(1, HARD_READ_BYTES));

    // Fail closed if any requested path fails relative validation (e.g., '..' or absolute path)
    for item in &parsed.files {
        validate_relative_components(&item.path)?;
    }

    let mut remaining = total_budget;
    let mut total_bytes = 0usize;
    let mut any_truncated = false;
    let mut results = Vec::with_capacity(parsed.files.len());

    for item in &parsed.files {
        let resolved = match root.resolve_existing(&item.path) {
            Ok(p) => p,
            Err(ToolError::PermissionDenied(msg)) => {
                return Err(ToolError::PermissionDenied(msg));
            }
            Err(err) => {
                results.push(json!({
                    "path": item.path,
                    "ok": false,
                    "error": err.to_string(),
                }));
                continue;
            }
        };

        if remaining == 0 {
            any_truncated = true;
            results.push(json!({
                "path": item.path,
                "ok": true,
                "truncated": true,
                "skipped_due_to_budget": true,
                "content": "",
            }));
            continue;
        }

        let file_budget = remaining.min(per_file_cap.unwrap_or(remaining));
        match read_file_resolved(
            root,
            &resolved,
            &item.path,
            item.start_line,
            item.end_line,
            file_budget,
            parsed.include_sha256,
        ) {
            Ok(mut val) => {
                let used = val["content"].as_str().map_or(0, str::len);
                remaining = remaining.saturating_sub(used);
                total_bytes += used;
                if val["truncated"].as_bool() == Some(true) {
                    any_truncated = true;
                }
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("ok".to_string(), Value::Bool(true));
                }
                results.push(val);
            }
            Err(ToolError::PermissionDenied(msg)) => {
                return Err(ToolError::PermissionDenied(msg));
            }
            Err(err) => {
                results.push(json!({
                    "path": item.path,
                    "ok": false,
                    "error": err.to_string(),
                }));
            }
        }
    }

    Ok(json!({
        "files": results,
        "total_bytes": total_bytes,
        "budget_bytes": total_budget,
        "truncated": any_truncated,
    }))
}

fn read_file_resolved(
    root: &WorkspaceRoot,
    file_path: &Path,
    rel_path: &str,
    start_line: Option<usize>,
    end_line: Option<usize>,
    max_bytes: usize,
    include_sha256: bool,
) -> Result<Value, ToolError> {
    let start_line = start_line.unwrap_or(1);
    if start_line == 0 {
        return Err(ToolError::InvalidInput("start_line must be >= 1".into()));
    }
    if let Some(end) = end_line
        && end < start_line
    {
        return Err(ToolError::InvalidInput(
            "end_line must be >= start_line".into(),
        ));
    }

    let meta = ensure_regular_file(file_path)?;
    if meta.len() > MAX_READABLE_FILE_BYTES {
        return Err(ToolError::InvalidInput(format!(
            "file exceeds maximum readable size of {} bytes",
            MAX_READABLE_FILE_BYTES
        )));
    }

    let file = fs::File::open(file_path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = include_sha256.then(Sha256::new);

    let mut total_bytes_read: u64 = 0;
    let mut line_no: usize = 0;
    let mut out = String::new();
    let mut truncated = false;
    let mut next_start_line: Option<usize> = None;
    let mut actual_end_line = start_line.saturating_sub(1);
    let mut hit_eof = false;
    let mut stop_collecting = false;
    let mut line_buf = Vec::new();

    loop {
        line_buf.clear();
        let n = reader.read_until(b'\n', &mut line_buf)?;
        if n == 0 {
            hit_eof = true;
            break;
        }

        total_bytes_read += n as u64;
        if total_bytes_read > MAX_READABLE_FILE_BYTES {
            return Err(ToolError::InvalidInput(format!(
                "file exceeds maximum readable size of {} bytes",
                MAX_READABLE_FILE_BYTES
            )));
        }

        if let Some(h) = hasher.as_mut() {
            h.update(&line_buf);
        }

        let line_str = std::str::from_utf8(&line_buf).map_err(|_| {
            ToolError::InvalidInput(format!("'{rel_path}' is not valid UTF-8 text"))
        })?;

        line_no += 1;

        if !stop_collecting && line_no >= start_line {
            let line = line_str
                .strip_suffix('\n')
                .unwrap_or(line_str)
                .strip_suffix('\r')
                .unwrap_or_else(|| line_str.strip_suffix('\n').unwrap_or(line_str));
            let formatted = format!("{line_no}: {line}\n");
            if out.len() + formatted.len() > max_bytes {
                if out.is_empty() {
                    // Single line larger than max_bytes: slice on UTF-8 char boundary
                    let budget = max_bytes.saturating_sub(32);
                    let mut cut = 0;
                    for (idx, ch) in line.char_indices() {
                        if idx + ch.len_utf8() > budget {
                            break;
                        }
                        cut = idx + ch.len_utf8();
                    }
                    out.push_str(&format!("{line_no}: {}...\n", &line[..cut]));
                    actual_end_line = line_no;
                    let has_more = !reader.fill_buf()?.is_empty();
                    if has_more {
                        truncated = true;
                        next_start_line = Some(line_no + 1);
                    } else {
                        hit_eof = true;
                    }
                } else {
                    truncated = true;
                    next_start_line = Some(line_no);
                }
                stop_collecting = true;
                if !include_sha256 {
                    break;
                }
            } else {
                out.push_str(&formatted);
                actual_end_line = line_no;
                if end_line == Some(line_no) {
                    stop_collecting = true;
                    if !include_sha256 {
                        hit_eof = reader.fill_buf()?.is_empty();
                        break;
                    }
                }
            }
        }
    }

    let sha256_val = hasher
        .map(|h| Value::String(hex::encode(h.finalize())))
        .unwrap_or(Value::Null);
    let total_lines_val = if hit_eof { json!(line_no) } else { Value::Null };

    Ok(json!({
        "path": root.display_rel(file_path),
        "sha256": sha256_val,
        "total_lines": total_lines_val,
        "start_line": start_line,
        "end_line": actual_end_line,
        "truncated": truncated,
        "next_start_line": next_start_line,
        "content": out,
    }))
}
