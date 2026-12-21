use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::io::{BufRead, BufReader, Read};
use std::num::NonZeroUsize;
use std::path::Path;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::FileVersion;
use crate::WorkspaceEngine;
use crate::error::ToolError;
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};
use crate::runtime::report::Report;
use crate::workspace::{WorkspaceRoot, validate_relative_components};

const HARD_MAX_BATCH_FILES: usize = 20;
const MAX_RANGES: usize = 32;
const DEFAULT_READ_BYTES: usize = 64 * 1024;
const HARD_READ_BYTES: usize = 200 * 1024;
const MAX_READABLE_FILE_BYTES: u64 = 10 * 1024 * 1024;
const BINARY_SNIFF_BYTES: usize = 8 * 1024;

fn supplied_ranges<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<[usize; 2]>, D::Error> {
    let ranges = Vec::deserialize(d)?;
    if ranges.is_empty() {
        return Err(serde::de::Error::custom(
            "omit ranges to read the whole file",
        ));
    }
    Ok(ranges)
}

/// One file entry inside a `read_files` call.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadFileItem {
    /// Workspace-relative path.
    pub path: String,
    /// Inclusive 1-based [first, last] pairs. Omit for the whole file.
    /// Overlapping or adjacent ranges merge in file order.
    #[serde(default, skip_serializing, deserialize_with = "supplied_ranges")]
    #[schemars(with = "Vec<[NonZeroUsize; 2]>", length(min = 1, max = 32))]
    pub ranges: Vec<[usize; 2]>,
    /// Read the last N lines with their original numbers. Mutually exclusive with ranges.
    pub tail_lines: Option<NonZeroUsize>,
    /// Upper bound on this file's numbered lines, in bytes.
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_bytes: Option<usize>,
    /// Skip the body if unchanged. Otherwise read the current file.
    pub known_version: Option<FileVersion>,
    /// Require this whole-file version. A mismatch returns a conflict without content.
    pub version: Option<FileVersion>,
}

impl ReadFileItem {
    fn normalize(&mut self, index: usize) -> Result<(), ToolError> {
        validate_relative_components(&self.path)?;
        for (field, token) in [
            ("version", &self.version),
            ("known_version", &self.known_version),
        ] {
            if let Some(token) = token {
                token.validate().map_err(|message| {
                    ToolError::InvalidInput(format!("files[{index}].{field}: {message}"))
                })?;
            }
        }
        if self.tail_lines.is_some() && !self.ranges.is_empty() {
            return Err(ToolError::InvalidInput(format!(
                "files[{index}]: use either tail_lines or ranges"
            )));
        }
        if self.ranges.is_empty() {
            self.ranges.push([1, usize::MAX]);
        }
        if self.ranges.len() > MAX_RANGES {
            return Err(ToolError::InvalidInput(format!(
                "files[{index}].ranges must contain 1-{MAX_RANGES} pairs or be omitted for the whole file"
            )));
        }
        for (j, &[first, last]) in self.ranges.iter().enumerate() {
            if first == 0 || first > last {
                return Err(ToolError::InvalidInput(format!(
                    "files[{index}].ranges[{j}] must be [first, last] with 1 <= first <= last"
                )));
            }
        }
        self.ranges.sort_unstable();
        self.ranges.dedup_by(|next, prev| {
            if next[0] > prev[1].saturating_add(1) {
                return false;
            }
            prev[1] = prev[1].max(next[1]);
            true
        });
        Ok(())
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadFilesArgs {
    /// One entry per distinct path. Group all ranges for a file together.
    #[schemars(length(min = 1, max = 20))]
    pub files: Vec<ReadFileItem>,
    /// Share bytes fairly across files. Short reads release unused space (default 65536).
    #[serde(default)]
    #[schemars(range(min = 1, max = 204800))]
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct NextRead {
    path: String,
    ranges: Vec<[usize; 2]>,
    version: FileVersion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReadFileItemOutput {
    Ok {
        path: String,
        version: FileVersion,
        total_lines: usize,
        ranges: Vec<[usize; 2]>,
        next: Option<NextRead>,
        content: String,
    },
    Unchanged {
        path: String,
        version: FileVersion,
    },
    Skipped {
        next: NextRead,
    },
    Conflict {
        path: String,
        current_version: FileVersion,
        error: String,
    },
    Error {
        path: String,
        error: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReadFilesOutput {
    pub files: Vec<ReadFileItemOutput>,
    pub total_bytes: usize,
    pub budget_bytes: usize,
    pub truncated: bool,
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_sync(
        ToolMeta {
            name: "read_files",
            capability: ToolCapability::Read,
            allow_in_job: true,
            description: ToolDescription::Static(
                "Read numbered UTF-8 lines from 1-20 files sharing max_bytes. Use ranges like [[1,5],[20,30]] or tail_lines for the end. Omit both for the whole file. Pass each next object directly in files to resume. Use version for change_files.",
            ),
            annotations: ToolAnnotations::Static(|| {
                json!({ "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true })
            }),
        },
        execute,
        report,
    );
}

pub(crate) fn execute(
    engine: &WorkspaceEngine,
    args: ReadFilesArgs,
) -> Result<ReadFilesOutput, ToolError> {
    read_files(&engine.root, args)
}

/// Stage at most one batch budget per item, so redistribution never reopens a file.
pub(crate) fn read_files(
    root: &WorkspaceRoot,
    mut args: ReadFilesArgs,
) -> Result<ReadFilesOutput, ToolError> {
    if args.files.is_empty() {
        return Err(ToolError::InvalidInput(
            "files must contain at least 1 entry".into(),
        ));
    }
    if args.files.len() > HARD_MAX_BATCH_FILES {
        return Err(ToolError::InvalidInput(format!(
            "files cannot exceed {HARD_MAX_BATCH_FILES} entries per call"
        )));
    }

    let total_budget = args
        .max_bytes
        .unwrap_or(DEFAULT_READ_BYTES)
        .clamp(1, HARD_READ_BYTES);
    let single = args.files.len() == 1;
    for (index, item) in args.files.iter_mut().enumerate() {
        item.normalize(index)?;
    }

    let mut results = Vec::with_capacity(args.files.len());
    let mut paths = HashMap::new();
    for (index, item) in args.files.iter_mut().enumerate() {
        let resolved = root.resolve_existing(&item.path);
        if let Ok(path) = &resolved
            && let Some(first) = paths.insert(path.clone(), index)
        {
            return Err(ToolError::InvalidInput(format!(
                "files[{index}].path duplicates files[{first}].path; combine the ranges in files[{first}].ranges"
            )));
        }
        let result = resolved.and_then(|path| read_file_resolved(root, &path, item, total_budget));
        results.push(match result {
            Ok(ReadFileItemOutput::Conflict { error, .. }) if single => {
                return Err(ToolError::Conflict(error));
            }
            Ok(output) => output,
            Err(e @ ToolError::PermissionDenied(_)) => return Err(e),
            Err(err) if single => return Err(err),
            Err(err) => ReadFileItemOutput::Error {
                path: item.path.clone(),
                error: err.to_string(),
            },
        });
    }

    let delivered = share_budget(&results, total_budget);
    let total_bytes = delivered.iter().sum();
    for ((file, bytes), item) in results.iter_mut().zip(delivered).zip(args.files) {
        file.finish_page(bytes, item);
    }
    let truncated = results.iter().any(|item| item.next().is_some());
    Ok(ReadFilesOutput {
        files: results,
        total_bytes,
        budget_bytes: total_budget,
        truncated,
    })
}

impl ReadFileItemOutput {
    fn body(&self) -> &str {
        match self {
            Self::Ok { content, .. } => content,
            _ => "",
        }
    }

    fn next(&self) -> Option<&NextRead> {
        match self {
            Self::Ok { next, .. } => next.as_ref(),
            Self::Skipped { next } => Some(next),
            _ => None,
        }
    }

    fn finish_page(&mut self, bytes: usize, item: ReadFileItem) {
        let Self::Ok {
            version,
            total_lines,
            content,
            ranges,
            next,
            ..
        } = self
        else {
            return;
        };
        content.truncate(bytes);
        // Split once, after both budgets. A gap never counts as a delivered line.
        let mut keep = content.lines().count();
        let mut remaining = Vec::new();
        for [first, last] in item.ranges {
            let last = last.min(*total_lines);
            if first > last {
                break;
            }
            let count = keep.min(last - first + 1);
            if count > 0 {
                ranges.push([first, first + count - 1]);
                keep -= count;
            }
            if first + count <= last {
                remaining.push([first + count, last]);
            }
        }
        if !remaining.is_empty() {
            let request = NextRead {
                path: item.path,
                ranges: remaining,
                version: version.clone(),
            };
            if bytes == 0 {
                *self = Self::Skipped { next: request };
                return;
            }
            *next = Some(request);
        }
    }
}

fn share_budget(files: &[ReadFileItemOutput], budget: usize) -> Vec<usize> {
    let demand: Vec<_> = files.iter().map(|file| file.body().len()).collect();
    if demand.iter().sum::<usize>() <= budget {
        return demand;
    }

    // Merge the files' line ends by cumulative byte offset. A short file drops
    // out automatically. Input order only breaks ties at the same byte offset.
    let mut next = BinaryHeap::new();
    let mut delivered = vec![0; files.len()];
    for (i, file) in files.iter().enumerate() {
        if let Some(end) = file.body().find('\n') {
            next.push(Reverse((end + 1, i)));
        }
    }
    let mut remaining = budget;
    while let Some(Reverse((end, i))) = next.pop() {
        let cost = end - delivered[i];
        if cost > remaining {
            continue;
        }
        remaining -= cost;
        delivered[i] = end;
        if let Some(offset) = files[i].body()[end..].find('\n') {
            next.push(Reverse((end + offset + 1, i)));
        }
    }
    delivered
}

fn read_file_resolved(
    root: &WorkspaceRoot,
    file_path: &Path,
    item: &mut ReadFileItem,
    total_budget: usize,
) -> Result<ReadFileItemOutput, ToolError> {
    let rel_path = &item.path;
    let max_bytes = item
        .max_bytes
        .unwrap_or(total_budget)
        .clamp(1, total_budget);

    let file = root.open_file(file_path)?;
    let meta = file.metadata()?;
    if meta.len() > MAX_READABLE_FILE_BYTES {
        return Err(ToolError::InvalidInput(format!(
            "file exceeds maximum readable size of {} bytes",
            MAX_READABLE_FILE_BYTES
        )));
    }

    let mut limited = file.take(MAX_READABLE_FILE_BYTES + 1);
    let mut reader = BufReader::new(&mut limited);
    let mut snapshot = Vec::new();
    let reader: &mut dyn BufRead = if let Some(tail) = item.tail_lines {
        // Count and render from one bounded snapshot, including a final unterminated line.
        reader.read_to_end(&mut snapshot)?;
        let count = snapshot.iter().filter(|&&b| b == b'\n').count()
            + usize::from(!snapshot.is_empty() && !snapshot.ends_with(b"\n"));
        item.ranges[0][0] = count.saturating_sub(tail.get()) + 1;
        &mut snapshot.as_slice()
    } else {
        &mut reader
    };
    let mut hasher = Sha256::new();

    let mut total_bytes_read: u64 = 0;
    let mut line_no: usize = 0;
    let mut out = String::new();
    let mut requested = item.ranges.as_slice();
    let mut oversized_line = None;
    let mut line_buf = Vec::new();

    loop {
        line_buf.clear();
        let n = reader.read_until(b'\n', &mut line_buf)?;
        if n == 0 {
            break;
        }
        if line_no == 0 && line_buf.iter().take(BINARY_SNIFF_BYTES).any(|&b| b == 0) {
            return Err(ToolError::InvalidInput(format!(
                "'{rel_path}' is a binary file (contains NUL bytes); read_files only supports UTF-8 text"
            )));
        }

        total_bytes_read += n as u64;
        if total_bytes_read > MAX_READABLE_FILE_BYTES {
            return Err(ToolError::InvalidInput(format!(
                "file exceeds maximum readable size of {} bytes",
                MAX_READABLE_FILE_BYTES
            )));
        }

        hasher.update(&line_buf);

        let line_str = std::str::from_utf8(&line_buf).map_err(|_| {
            ToolError::InvalidInput(format!("'{rel_path}' is not valid UTF-8 text"))
        })?;

        line_no += 1;

        let Some(&[first, last]) = requested.first() else {
            continue;
        };
        if line_no < first {
            continue;
        }
        let line = line_str.strip_suffix('\n').unwrap_or(line_str);
        let line = line.strip_suffix('\r').unwrap_or(line);
        let prefix = format!("{line_no}: ");
        let required = prefix.len() + line.len() + 1;
        if out.len() + required > max_bytes {
            if out.is_empty() {
                // Version checks take precedence over budget diagnostics.
                oversized_line = Some((line_no, required));
            }
            requested = &[];
            continue;
        }
        out.push_str(&prefix);
        out.push_str(line);
        out.push('\n');
        if line_no == last {
            requested = &requested[1..];
        }
    }

    let version = FileVersion::from_digest(&hasher.finalize());
    // A cache hit must never hide a failed continuation precondition.
    if let Some(expected) = &item.version
        && !expected.matches(&version)
    {
        return Ok(ReadFileItemOutput::Conflict {
            path: root.display_rel(file_path),
            error: format!(
                "version '{expected}' does not match current '{version}', re-read the file from the beginning"
            ),
            current_version: version,
        });
    }
    if let Some(known) = &item.known_version
        && known.matches(&version)
    {
        return Ok(ReadFileItemOutput::Unchanged {
            path: root.display_rel(file_path),
            version,
        });
    }

    if let Some((line, required)) = oversized_line {
        return Err(ToolError::InvalidInput(if required > HARD_READ_BYTES {
            format!(
                "'{rel_path}' line {line} needs {required} formatted bytes, exceeding the read_files hard limit of {HARD_READ_BYTES}; split the line before reading it"
            )
        } else {
            format!(
                "'{rel_path}' line {line} needs {required} formatted bytes (budget: {max_bytes}); retry this file alone with ranges=[[{line},{line}]] and max_bytes={required} or higher for both the file and the call"
            )
        }));
    }
    Ok(ReadFileItemOutput::Ok {
        path: root.display_rel(file_path),
        version,
        total_lines: line_no,
        ranges: Vec::new(),
        next: None,
        content: out,
    })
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
            let trimmed = content.trim_end_matches('\n');
            if !trimmed.is_empty() {
                header.push('\n');
                header.push_str(trimmed);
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
