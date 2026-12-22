use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::io::{BufRead, BufReader, Read};
use std::num::NonZeroUsize;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use sha2::{Digest, Sha256};

use super::FileVersion;
use crate::error::WorkspaceError;
use crate::validate_relative_components;

const HARD_MAX_BATCH_FILES: usize = 20;
const MAX_RANGES: usize = 32;
const DEFAULT_READ_BYTES: usize = 64 * 1024;
pub const HARD_READ_BYTES: usize = 200 * 1024;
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
pub struct ReadFileItem {
    /// Workspace-relative path or exact mcptun://output/ URI.
    pub path: String,
    /// Byte page for a single output URI. Start at 0, then pass next_offset. Omit for numbered lines.
    pub offset: Option<usize>,
    /// Preview a single PNG/JPEG output URI. Excludes offset and line options.
    #[serde(default)]
    pub thumbnail: bool,
    /// Inclusive 1-based [first, last] pairs. Omit for the whole file.
    /// Overlapping or adjacent ranges merge in file order.
    #[serde(default, skip_serializing, deserialize_with = "supplied_ranges")]
    #[schemars(with = "Vec<[NonZeroUsize; 2]>", length(min = 1, max = 32))]
    pub ranges: Vec<[usize; 2]>,
    /// Read the last N lines with their original numbers. Mutually exclusive with ranges.
    pub tail_lines: Option<NonZeroUsize>,
    /// Budget for numbered lines or a single output byte page (up to 524288).
    #[serde(default)]
    #[schemars(range(min = 1, max = 524288))]
    pub max_bytes: Option<usize>,
    /// Skip the body if unchanged. Otherwise read the current file.
    pub known_version: Option<FileVersion>,
    /// Require this whole-file version. A mismatch returns a conflict without content.
    pub version: Option<FileVersion>,
}

impl ReadFileItem {
    fn normalize(&mut self, index: usize) -> Result<(), WorkspaceError> {
        if !self.path.starts_with(crate::OUTPUT_PREFIX) {
            validate_relative_components(&self.path)?;
        }
        if self.offset.is_some() || self.thumbnail {
            return Err(WorkspaceError::InvalidInput(
                "offset and thumbnail require a single output URI".into(),
            ));
        }
        for (field, token) in [
            ("version", &self.version),
            ("known_version", &self.known_version),
        ] {
            if let Some(token) = token {
                token.validate().map_err(|message| {
                    WorkspaceError::InvalidInput(format!("files[{index}].{field}: {message}"))
                })?;
            }
        }
        if self.tail_lines.is_some() && !self.ranges.is_empty() {
            return Err(WorkspaceError::InvalidInput(format!(
                "files[{index}]: use either tail_lines or ranges"
            )));
        }
        if self.ranges.is_empty() {
            self.ranges.push([1, usize::MAX]);
        }
        if self.ranges.len() > MAX_RANGES {
            return Err(WorkspaceError::InvalidInput(format!(
                "files[{index}].ranges must contain 1-{MAX_RANGES} pairs or be omitted for the whole file"
            )));
        }
        for (j, &[first, last]) in self.ranges.iter().enumerate() {
            if first == 0 || first > last {
                return Err(WorkspaceError::InvalidInput(format!(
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
pub struct ReadFilesArgs {
    /// One entry per distinct path. Group all ranges for a file together.
    #[schemars(length(min = 1, max = 20))]
    pub files: Vec<ReadFileItem>,
    /// Share bytes fairly across files. Short reads release unused space (default 65536).
    #[serde(default)]
    #[schemars(range(min = 1, max = 204800))]
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NextRead {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
    pub ranges: Vec<[usize; 2]>,
    pub version: FileVersion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadFileItemOutput {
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
pub struct ReadFilesOutput {
    pub files: Vec<ReadFileItemOutput>,
    pub total_bytes: usize,
    pub budget_bytes: usize,
    pub truncated: bool,
}

pub struct IndexedText<R> {
    pub reader: R,
    pub version: FileVersion,
    pub total_lines: usize,
    pub skipped_lines: usize,
}

pub fn execute<R: Read>(
    resolve: impl Fn(&str) -> Result<(std::sync::Arc<crate::WorkspaceHandle>, String), WorkspaceError>,
    output: impl Fn(&ReadFileItem) -> Result<IndexedText<R>, WorkspaceError>,
    args: ReadFilesArgs,
) -> Result<ReadFilesOutput, WorkspaceError> {
    let mut args = args;
    if args.files.is_empty() {
        return Err(WorkspaceError::InvalidInput(
            "files must contain at least 1 entry".into(),
        ));
    }
    if args.files.len() > HARD_MAX_BATCH_FILES {
        return Err(WorkspaceError::InvalidInput(format!(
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
        let mut unique = |key: std::path::PathBuf| {
            if let Some(first) = paths.insert(key, index) {
                return Err(WorkspaceError::InvalidInput(format!(
                    "files[{index}].path duplicates files[{first}].path; combine the ranges in files[{first}].ranges"
                )));
            }
            Ok(())
        };
        let result = if item.path.starts_with(crate::OUTPUT_PREFIX) {
            unique(item.path.clone().into())?;
            output(item).and_then(|source| {
                if let Some(tail) = item.tail_lines {
                    item.ranges[0][0] = source.total_lines.saturating_sub(tail.get()) + 1;
                }
                read_text(
                    &mut BufReader::new(source.reader),
                    Some((source.version, source.total_lines, source.skipped_lines)),
                    item.path.clone(),
                    item,
                    total_budget,
                )
            })
        } else {
            match resolve(&item.path).and_then(|(ws, relative)| {
                let path = ws.root.resolve_existing(&relative)?;
                Ok((ws, path))
            }) {
                Ok((ws, path)) => {
                    unique(path.clone())?;
                    read_workspace(&ws, &path, item, total_budget)
                }
                Err(error) => Err(error),
            }
        };
        results.push(match result {
            Ok(ReadFileItemOutput::Conflict { error, .. }) if single => {
                return Err(WorkspaceError::Conflict(error));
            }
            Ok(output) => output,
            Err(e @ WorkspaceError::PermissionDenied(_)) => return Err(e),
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
    pub fn body(&self) -> &str {
        match self {
            Self::Ok { content, .. } => content,
            _ => "",
        }
    }

    pub fn next(&self) -> Option<&NextRead> {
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
                max_bytes: item.max_bytes,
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

fn set_tail_start(item: &mut ReadFileItem, bytes: &[u8]) {
    if let Some(tail) = item.tail_lines {
        let count = bytes.iter().filter(|&&b| b == b'\n').count()
            + usize::from(!bytes.is_empty() && !bytes.ends_with(b"\n"));
        item.ranges[0][0] = count.saturating_sub(tail.get()) + 1;
    }
}

fn read_workspace(
    ws: &crate::WorkspaceHandle,
    path: &std::path::Path,
    item: &mut ReadFileItem,
    total_budget: usize,
) -> Result<ReadFileItemOutput, WorkspaceError> {
    let file = ws.root.open_file(path)?;
    if file.metadata()?.len() > MAX_READABLE_FILE_BYTES {
        return Err(WorkspaceError::InvalidInput(format!(
            "file exceeds maximum readable size of {MAX_READABLE_FILE_BYTES} bytes"
        )));
    }
    let mut reader = BufReader::new(file.take(MAX_READABLE_FILE_BYTES + 1));
    let mut snapshot = Vec::new();
    let reader: &mut dyn BufRead = if item.tail_lines.is_some() {
        reader.read_to_end(&mut snapshot)?;
        set_tail_start(item, &snapshot);
        &mut snapshot.as_slice()
    } else {
        &mut reader
    };
    read_text(reader, None, ws.display(path), item, total_budget)
}

// Count the exact formatted size even if a single log line exceeds the
// entire response budget. Keep only the prefix needed for deliverable lines.
fn read_indexed_line(reader: &mut dyn BufRead, line: &mut Vec<u8>) -> std::io::Result<usize> {
    let mut length = 0;
    let mut last = None;
    loop {
        let bytes = reader.fill_buf()?;
        if bytes.is_empty() {
            break;
        }
        let end = bytes.iter().position(|&b| b == b'\n');
        let take = end.unwrap_or(bytes.len());
        if take > 0 {
            last = Some(bytes[take - 1]);
        }
        length += take;
        if length <= HARD_READ_BYTES + 1 {
            line.extend_from_slice(&bytes[..take]);
        }
        reader.consume(take + usize::from(end.is_some()));
        if end.is_some() {
            line.push(b'\n');
            break;
        }
    }
    Ok(length - usize::from(last == Some(b'\r')))
}

fn read_text(
    reader: &mut dyn BufRead,
    indexed: Option<(FileVersion, usize, usize)>,
    display: String,
    item: &mut ReadFileItem,
    total_budget: usize,
) -> Result<ReadFileItemOutput, WorkspaceError> {
    let rel_path = &item.path;
    let max_bytes = item
        .max_bytes
        .unwrap_or(total_budget)
        .clamp(1, total_budget);
    let mut hasher = Sha256::new();

    let mut total_bytes_read: u64 = 0;
    let mut line_no = indexed.as_ref().map_or(0, |(_, _, skipped)| *skipped);
    let mut out = String::new();
    let mut requested = item.ranges.as_slice();
    let mut oversized_line = None;
    let mut line_buf = Vec::new();

    loop {
        if indexed.is_some() && requested.is_empty() {
            break;
        }
        line_buf.clear();
        let n = if indexed.is_some() {
            // The store verified UTF-8 and the digest at publication. Skip unwanted
            // lines without copying them and cap allocations for huge single lines.
            if line_no + 1 < requested[0][0] {
                if reader.skip_until(b'\n')? == 0 {
                    break;
                }
                line_no += 1;
                continue;
            }
            let length = read_indexed_line(reader, &mut line_buf)?;
            if length > HARD_READ_BYTES {
                let line = line_no + 1;
                if out.is_empty() {
                    oversized_line = Some((line, length + format!("{line}: ").len() + 1));
                }
                break;
            }
            line_buf.len()
        } else {
            reader.read_until(b'\n', &mut line_buf)?
        };
        if n == 0 {
            break;
        }
        if line_no == 0 && line_buf.iter().take(BINARY_SNIFF_BYTES).any(|&b| b == 0) {
            return Err(WorkspaceError::InvalidInput(format!(
                "'{rel_path}' is a binary file (contains NUL bytes); read_files only supports UTF-8 text"
            )));
        }

        total_bytes_read += n as u64;
        if indexed.is_none() && total_bytes_read > MAX_READABLE_FILE_BYTES {
            return Err(WorkspaceError::InvalidInput(format!(
                "file exceeds maximum readable size of {} bytes",
                MAX_READABLE_FILE_BYTES
            )));
        }

        if indexed.is_none() {
            hasher.update(&line_buf);
        }

        let line_str = std::str::from_utf8(&line_buf).map_err(|_| {
            WorkspaceError::InvalidInput(format!("'{rel_path}' is not valid UTF-8 text"))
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

    let (version, total_lines) = match indexed {
        Some((version, total, _)) => (version, total),
        None => (FileVersion::from_digest(&hasher.finalize()), line_no),
    };
    // A cache hit must never hide a failed continuation precondition.
    if let Some(expected) = &item.version
        && !expected.matches(&version)
    {
        return Ok(ReadFileItemOutput::Conflict {
            path: display,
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
            path: display,
            version,
        });
    }

    if let Some((line, required)) = oversized_line {
        return Err(WorkspaceError::InvalidInput(
            if required > HARD_READ_BYTES && rel_path.starts_with(crate::OUTPUT_PREFIX) {
                format!(
                    "line {line} needs {required} bytes; use read_files with this URI alone and offset=0 for byte paging"
                )
            } else if required > HARD_READ_BYTES {
                format!(
                    "'{rel_path}' line {line} needs {required} formatted bytes, exceeding the read_files hard limit of {HARD_READ_BYTES}; split the line before reading it"
                )
            } else {
                format!(
                    "'{rel_path}' line {line} needs {required} formatted bytes (budget: {max_bytes}); retry this file alone with ranges=[[{line},{line}]] and max_bytes={required} or higher for both the file and the call"
                )
            },
        ));
    }
    Ok(ReadFileItemOutput::Ok {
        path: display,
        version,
        total_lines,
        ranges: Vec::new(),
        next: None,
        content: out,
    })
}
