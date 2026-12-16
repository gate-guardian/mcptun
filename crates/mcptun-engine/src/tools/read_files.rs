use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::WorkspaceEngine;
use crate::boundary::{WorkspaceRoot, validate_relative_components};
use crate::error::ToolError;
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};

const HARD_MAX_BATCH_FILES: usize = 20;
const DEFAULT_READ_BYTES: usize = 64 * 1024;
const HARD_READ_BYTES: usize = 200 * 1024;
const MAX_READABLE_FILE_BYTES: u64 = 10 * 1024 * 1024;
const BINARY_SNIFF_BYTES: usize = 8 * 1024;

const fn default_true() -> bool {
    true
}

/// One file entry inside a `read_files` call.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadFileItem {
    /// Workspace-relative path.
    pub path: String,
    /// 1-based (default 1).
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub start_line: Option<usize>,
    /// 1-based inclusive.
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub end_line: Option<usize>,
    /// Content cap for this file in bytes (default: remaining shared budget).
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_bytes: Option<usize>,
    /// If the file's current sha256 equals this value, skip the body and report
    /// status "unchanged". On mismatch the file is read normally.
    #[serde(default)]
    pub known_sha256: Option<String>,
    /// Require the file's current sha256 to equal this value; on mismatch the
    /// item reports status "conflict" with current_sha256 (never stale content).
    #[serde(default)]
    pub expected_sha256: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadFilesArgs {
    /// Files to read (1..=20 entries; a single file is one entry).
    #[schemars(length(min = 1, max = 20))]
    pub files: Vec<ReadFileItem>,
    /// Shared content budget in bytes consumed in order (default 65536).
    #[serde(default)]
    #[schemars(range(min = 1, max = 204800))]
    pub max_bytes: Option<usize>,
    /// Emit full-file sha256 per file (default true; always computed when
    /// known_sha256/expected_sha256 is set on an entry).
    #[serde(default = "default_true")]
    pub include_sha256: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReadFileItemOutput {
    Ok {
        path: String,
        sha256: Option<String>,
        total_lines: Option<usize>,
        start_line: usize,
        end_line: usize,
        truncated: bool,
        next_start_line: Option<usize>,
        content: String,
    },
    Unchanged {
        path: String,
        sha256: String,
    },
    Skipped {
        path: String,
        next_start_line: usize,
    },
    Conflict {
        path: String,
        current_sha256: String,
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
                "Read UTF-8 workspace files with line numbers (1-20 per call sharing a byte budget). Each entry takes a line window, a per-file max_bytes cap, known_sha256 (skip the body when the file is unchanged) and expected_sha256 (report \"conflict\" instead of stale content). Truncated reads report next_start_line for continuation.",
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
    args: ReadFilesArgs,
) -> Result<ReadFilesOutput, ToolError> {
    read_files(&engine.root, args)
}

/// Reads 1-20 files sharing an ordered byte budget. Per-file failures land as
/// `Error` entries in batch mode but propagate as tool errors for a
/// single-file call, keeping single-read semantics identical to a direct read.
pub(crate) fn read_files(
    root: &WorkspaceRoot,
    args: ReadFilesArgs,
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

    // Fail closed if any requested path fails relative validation (e.g., '..' or absolute path)
    for item in &args.files {
        validate_relative_components(&item.path)?;
        if item.start_line == Some(0) {
            return Err(ToolError::InvalidInput("start_line must be >= 1".into()));
        }
        if let (Some(s), Some(e)) = (item.start_line, item.end_line)
            && e < s
        {
            return Err(ToolError::InvalidInput(
                "end_line must be >= start_line".into(),
            ));
        }
    }

    let mut remaining = total_budget;
    let mut total_bytes = 0usize;
    let mut any_truncated = false;
    let mut results = Vec::with_capacity(args.files.len());

    for item in &args.files {
        // Resolve before the budget check: an exhausted budget must never launder
        // a boundary violation into a "skipped" result.
        let resolved = match root.resolve_existing(&item.path) {
            Ok(p) => p,
            Err(e @ ToolError::PermissionDenied(_)) => return Err(e),
            Err(err) => {
                if single {
                    return Err(err);
                }
                results.push(ReadFileItemOutput::Error {
                    path: item.path.clone(),
                    error: err.to_string(),
                });
                continue;
            }
        };

        if remaining == 0 {
            any_truncated = true;
            results.push(ReadFileItemOutput::Skipped {
                path: item.path.clone(),
                next_start_line: item.start_line.unwrap_or(1).max(1),
            });
            continue;
        }

        let per_cap = item
            .max_bytes
            .map(|v| v.clamp(1, HARD_READ_BYTES))
            .unwrap_or(remaining);
        let file_budget = remaining.min(per_cap);
        let needs_sha =
            args.include_sha256 || item.known_sha256.is_some() || item.expected_sha256.is_some();

        match read_file_resolved(
            root,
            &resolved,
            &item.path,
            &ReadSpec {
                start_line: item.start_line,
                end_line: item.end_line,
                max_bytes: file_budget,
                need_sha256: needs_sha,
                known_sha256: item.known_sha256.as_deref(),
                expected_sha256: item.expected_sha256.as_deref(),
            },
        ) {
            Ok(item_out) => {
                if single && let ReadFileItemOutput::Conflict { ref error, .. } = item_out {
                    return Err(ToolError::Conflict(error.clone()));
                }
                if let ReadFileItemOutput::Ok {
                    ref content,
                    truncated,
                    ..
                } = item_out
                {
                    let used = content.len();
                    remaining = remaining.saturating_sub(used);
                    total_bytes += used;
                    if truncated {
                        any_truncated = true;
                    }
                }
                results.push(item_out);
            }
            Err(e @ ToolError::PermissionDenied(_)) => return Err(e),
            Err(err) => {
                if single {
                    return Err(err);
                }
                results.push(ReadFileItemOutput::Error {
                    path: item.path.clone(),
                    error: err.to_string(),
                });
            }
        }
    }

    Ok(ReadFilesOutput {
        files: results,
        total_bytes,
        budget_bytes: total_budget,
        truncated: any_truncated,
    })
}

/// Per-item read parameters for `read_file_resolved`; sha fields force hashing
/// even when `need_sha256` is false.
struct ReadSpec<'a> {
    start_line: Option<usize>,
    end_line: Option<usize>,
    max_bytes: usize,
    need_sha256: bool,
    known_sha256: Option<&'a str>,
    expected_sha256: Option<&'a str>,
}

fn read_file_resolved(
    root: &WorkspaceRoot,
    file_path: &Path,
    rel_path: &str,
    spec: &ReadSpec<'_>,
) -> Result<ReadFileItemOutput, ToolError> {
    let start_line = spec.start_line.unwrap_or(1);
    let end_line = spec.end_line;
    let max_bytes = spec.max_bytes;
    let include_sha256 = spec.need_sha256;
    let known_sha256 = spec.known_sha256;
    let expected_sha256 = spec.expected_sha256;

    let meta = fs::metadata(file_path)?;
    if meta.is_dir() {
        return Err(ToolError::InvalidInput(format!(
            "'{rel_path}' is a directory; use list_dir to browse it"
        )));
    }
    if !meta.is_file() {
        return Err(ToolError::InvalidInput(format!(
            "'{rel_path}' is not a regular file"
        )));
    }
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
    let mut oversized_line = None;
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

        if let Some(h) = hasher.as_mut() {
            h.update(&line_buf);
        }

        let line_str = std::str::from_utf8(&line_buf).map_err(|_| {
            ToolError::InvalidInput(format!("'{rel_path}' is not valid UTF-8 text"))
        })?;

        line_no += 1;

        if !stop_collecting && line_no >= start_line {
            let line = line_str.strip_suffix('\n').unwrap_or(line_str);
            let line = line.strip_suffix('\r').unwrap_or(line);
            let prefix = format!("{line_no}: ");
            let required = prefix.len() + line.len() + 1;
            if out.len() + required > max_bytes {
                if out.is_empty() {
                    // Hash preconditions take precedence over budget diagnostics.
                    oversized_line = Some(required);
                }
                truncated = true;
                next_start_line = Some(line_no);
                stop_collecting = true;
                if !include_sha256 {
                    break;
                }
            } else {
                out.push_str(&prefix);
                out.push_str(line);
                out.push('\n');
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

    let sha = hasher.map(|h| hex::encode(h.finalize()));

    // expected_sha256 is a strict precondition: never hand back content when the
    // file changed under the caller (e.g. mid-pagination).
    if let (Some(actual), Some(expected)) = (&sha, expected_sha256)
        && !actual.eq_ignore_ascii_case(expected.trim())
    {
        return Ok(ReadFileItemOutput::Conflict {
            path: root.display_rel(file_path),
            current_sha256: actual.clone(),
            error: format!(
                "expected sha256 '{expected}' does not match current '{actual}'; re-read the file from the beginning"
            ),
        });
    }
    // known_sha256 is an optimistic skip: unchanged means the caller's copy is
    // still current, so the body is omitted entirely.
    if let (Some(actual), Some(known)) = (&sha, known_sha256)
        && actual.eq_ignore_ascii_case(known.trim())
    {
        return Ok(ReadFileItemOutput::Unchanged {
            path: root.display_rel(file_path),
            sha256: actual.clone(),
        });
    }

    if let Some(required) = oversized_line {
        return Err(ToolError::InvalidInput(if required > HARD_READ_BYTES {
            format!(
                "'{rel_path}' line {start_line} needs {required} formatted bytes, exceeding the read_files hard limit of {HARD_READ_BYTES}; split the line before reading it"
            )
        } else {
            format!(
                "'{rel_path}' line {start_line} needs {required} formatted bytes (budget: {max_bytes}); retry this file alone with start_line={start_line} and max_bytes={required} or higher for both the file and the call"
            )
        }));
    }
    let total_lines = hit_eof.then_some(line_no);

    Ok(ReadFileItemOutput::Ok {
        path: root.display_rel(file_path),
        sha256: sha,
        total_lines,
        start_line,
        end_line: actual_end_line,
        truncated,
        next_start_line,
        content: out,
    })
}

fn render_item(prefix: &str, item: &ReadFileItemOutput) -> String {
    match item {
        ReadFileItemOutput::Unchanged { path, sha256 } => {
            format!("{prefix} {path} (unchanged, sha256: {sha256})")
        }
        ReadFileItemOutput::Skipped {
            path,
            next_start_line,
        } => {
            format!(
                "{prefix} {path} [skipped: budget exhausted, next_start_line: {next_start_line}]"
            )
        }
        ReadFileItemOutput::Conflict {
            path,
            current_sha256,
            ..
        } => {
            format!("{prefix} {path} [conflict: file changed, current sha256: {current_sha256}]")
        }
        ReadFileItemOutput::Error { path, error } => {
            format!("{prefix} {path} [error: {error}]")
        }
        ReadFileItemOutput::Ok {
            path,
            sha256,
            total_lines,
            start_line,
            end_line,
            truncated,
            next_start_line,
            content,
        } => {
            let mut header = if let Some(total) = total_lines {
                format!("{prefix} {path} (lines {start_line}-{end_line}/{total}")
            } else {
                format!("{prefix} {path} (lines {start_line}-{end_line}")
            };
            if let Some(sha) = sha256 {
                header.push_str(&format!(", sha256: {sha}"));
            }
            if *truncated {
                header.push_str(", truncated");
                if let Some(next) = next_start_line {
                    header.push_str(&format!(", next_start_line: {next}"));
                }
            }
            header.push(')');
            let trimmed = content.trim_end_matches('\n');
            if !trimmed.is_empty() {
                header.push('\n');
                header.push_str(trimmed);
            }
            header
        }
    }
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
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    use mcptun_protocol::Capabilities;
    use uuid::Uuid;

    use super::{
        ReadFileItem, ReadFileItemOutput, ReadFilesArgs, ReadFilesOutput, execute, render,
    };
    use crate::WorkspaceEngine;
    use crate::error::ToolError;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-rf-{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn item(path: &str) -> ReadFileItem {
        ReadFileItem {
            path: path.into(),
            start_line: None,
            end_line: None,
            max_bytes: None,
            known_sha256: None,
            expected_sha256: None,
        }
    }

    #[test]
    fn oversized_lines_never_advance_a_cursor_or_override_sha_preconditions() {
        let ws = TempDir::new("long-lines");
        let engine = WorkspaceEngine::for_tool_jobs(&ws.0);
        let read = |files, max_bytes| {
            execute(
                &engine,
                ReadFilesArgs {
                    files,
                    max_bytes: Some(max_bytes),
                    include_sha256: false,
                },
            )
        };
        for suffix in ["", "\nnext\n"] {
            let data = format!("x\n\u{6c49}\u{5b57}{suffix}");
            fs::write(ws.0.join("text"), &data).unwrap();
            let page = read(vec![item("text")], 9).unwrap();
            assert!(matches!(&page.files[0], ReadFileItemOutput::Ok {
                next_start_line: Some(2), content, ..
            } if content == "1: x\n"));
            let second = || ReadFileItem {
                start_line: Some(2),
                ..item("text")
            };
            let err = read(vec![second()], 9).unwrap_err().to_string();
            assert!(
                err.contains("start_line=2") && err.contains("max_bytes=10"),
                "{err}"
            );
            let retry = read(vec![second()], 10).unwrap();
            assert_eq!(retry.total_bytes, 10);
            assert!(
                matches!(&retry.files[0], ReadFileItemOutput::Ok {content, ..}
                if content == "2: \u{6c49}\u{5b57}\n")
            );
            let hash = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(data.as_bytes()));
            let batch = read(
                vec![
                    second(),
                    ReadFileItem {
                        known_sha256: Some(hash),
                        ..second()
                    },
                    ReadFileItem {
                        expected_sha256: Some("wrong".into()),
                        ..second()
                    },
                    item("text"),
                ],
                5,
            )
            .unwrap();
            assert!(matches!(batch.files[0], ReadFileItemOutput::Error { .. }));
            assert!(matches!(
                batch.files[1],
                ReadFileItemOutput::Unchanged { .. }
            ));
            assert!(matches!(
                batch.files[2],
                ReadFileItemOutput::Conflict { .. }
            ));
            assert_eq!(batch.total_bytes, 5);
        }
        fs::write(ws.0.join("text"), "a".repeat(super::HARD_READ_BYTES)).unwrap();
        let err = read(vec![item("text")], super::HARD_READ_BYTES).unwrap_err();
        assert!(err.to_string().contains("hard limit"), "{err}");
    }

    #[test]
    fn read_files_batches_budgets_and_sha_flags() {
        let ws = TempDir::new("batch");
        let outside = TempDir::new("outside");
        fs::write(outside.0.join("secret.txt"), "top-secret").unwrap();
        fs::write(ws.0.join("a.txt"), "alpha1\nalpha2\nalpha3\n").unwrap();
        fs::write(ws.0.join("b.txt"), "beta1\nbeta2\n").unwrap();
        fs::create_dir_all(ws.0.join("sub")).unwrap();
        fs::write(ws.0.join("blob.bin"), b"\x89PNG\x00\x01text").unwrap();
        symlink(outside.0.join("secret.txt"), ws.0.join("escape.txt")).unwrap();

        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();

        let ok = execute(
            &engine,
            ReadFilesArgs {
                files: vec![
                    ReadFileItem {
                        start_line: Some(2),
                        end_line: Some(3),
                        ..item("a.txt")
                    },
                    item("missing.txt"),
                    item("sub"),
                    item("blob.bin"),
                    item("b.txt"),
                ],
                max_bytes: None,
                include_sha256: true,
            },
        )
        .unwrap();
        assert_eq!(ok.files.len(), 5);
        assert!(matches!(
            &ok.files[0],
            ReadFileItemOutput::Ok { content, .. } if content == "2: alpha2\n3: alpha3\n"
        ));
        assert!(matches!(&ok.files[1], ReadFileItemOutput::Error { .. }));
        assert!(matches!(
            &ok.files[2],
            ReadFileItemOutput::Error { error, .. } if error.contains("list_dir")
        ));
        assert!(matches!(
            &ok.files[3],
            ReadFileItemOutput::Error { error, .. } if error.contains("binary")
        ));
        assert!(matches!(
            &ok.files[4],
            ReadFileItemOutput::Ok { content, .. } if content.contains("1: beta1")
        ));

        let tight = execute(
            &engine,
            ReadFilesArgs {
                files: vec![item("a.txt"), item("b.txt")],
                max_bytes: Some(12),
                include_sha256: true,
            },
        )
        .unwrap();
        assert!(tight.truncated);
        assert!(matches!(
            &tight.files[0],
            ReadFileItemOutput::Ok {
                truncated: true,
                ..
            }
        ));

        let exhausted = execute(
            &engine,
            ReadFilesArgs {
                files: vec![
                    item("a.txt"),
                    ReadFileItem {
                        start_line: Some(2),
                        ..item("b.txt")
                    },
                ],
                max_bytes: Some(20),
                include_sha256: true,
            },
        )
        .unwrap();
        assert_eq!(
            exhausted.files[1],
            ReadFileItemOutput::Skipped {
                path: "b.txt".into(),
                next_start_line: 2,
            }
        );

        let trav = execute(
            &engine,
            ReadFilesArgs {
                files: vec![item("a.txt"), item("../outside/secret.txt")],
                max_bytes: Some(1),
                include_sha256: true,
            },
        );
        assert!(matches!(trav, Err(ToolError::PermissionDenied(_))));

        let ext = execute(
            &engine,
            ReadFilesArgs {
                files: vec![item("a.txt"), item("escape.txt")],
                max_bytes: Some(1),
                include_sha256: true,
            },
        );
        assert!(matches!(ext, Err(ToolError::PermissionDenied(_))));

        // include_sha256: false skips sha + total_lines when window ends early.
        let fast = execute(
            &engine,
            ReadFilesArgs {
                files: vec![ReadFileItem {
                    start_line: Some(1),
                    end_line: Some(2),
                    ..item("a.txt")
                }],
                max_bytes: None,
                include_sha256: false,
            },
        )
        .unwrap();
        assert!(matches!(
            &fast.files[0],
            ReadFileItemOutput::Ok {
                sha256: None,
                total_lines: None,
                content,
                ..
            } if content == "1: alpha1\n2: alpha2\n"
        ));
    }

    #[test]
    fn read_files_sha256_preconditions_and_render() {
        let ws = TempDir::new("sha");
        fs::write(ws.0.join("page.txt"), "p1\np2\np3\n").unwrap();
        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();

        let full = execute(
            &engine,
            ReadFilesArgs {
                files: vec![item("page.txt")],
                max_bytes: None,
                include_sha256: true,
            },
        )
        .unwrap();
        let sha = match &full.files[0] {
            ReadFileItemOutput::Ok {
                sha256: Some(s),
                total_lines: Some(3),
                ..
            } => s.clone(),
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(sha.len(), 64);

        let unchanged = execute(
            &engine,
            ReadFilesArgs {
                files: vec![ReadFileItem {
                    known_sha256: Some(sha.clone()),
                    ..item("page.txt")
                }],
                max_bytes: None,
                include_sha256: true,
            },
        )
        .unwrap();
        assert_eq!(
            unchanged.files[0],
            ReadFileItemOutput::Unchanged {
                path: "page.txt".into(),
                sha256: sha.clone(),
            }
        );

        let batch_conflict = execute(
            &engine,
            ReadFilesArgs {
                files: vec![
                    ReadFileItem {
                        expected_sha256: Some("deadbeef".into()),
                        ..item("page.txt")
                    },
                    item("page.txt"),
                ],
                max_bytes: None,
                include_sha256: false,
            },
        )
        .unwrap();
        assert!(matches!(
            &batch_conflict.files[0],
            ReadFileItemOutput::Conflict { current_sha256, .. } if current_sha256 == &sha
        ));
        assert!(matches!(
            &batch_conflict.files[1],
            ReadFileItemOutput::Ok { .. }
        ));

        let part = execute(
            &engine,
            ReadFilesArgs {
                files: vec![ReadFileItem {
                    max_bytes: Some(8),
                    ..item("page.txt")
                }],
                max_bytes: None,
                include_sha256: true,
            },
        )
        .unwrap();
        let next = match &part.files[0] {
            ReadFileItemOutput::Ok {
                next_start_line: Some(n),
                ..
            } => *n,
            other => panic!("expected truncated with next_start_line, got {other:?}"),
        };
        fs::write(ws.0.join("page.txt"), "p1\np2\np3-CHANGED\n").unwrap();
        let resumed = execute(
            &engine,
            ReadFilesArgs {
                files: vec![ReadFileItem {
                    start_line: Some(next),
                    expected_sha256: Some(sha),
                    ..item("page.txt")
                }],
                max_bytes: None,
                include_sha256: true,
            },
        );
        assert!(matches!(resumed, Err(ToolError::Conflict(_))));

        // Render parity (single + multi)
        let single_rendered = render(&ReadFilesOutput {
            files: vec![ReadFileItemOutput::Ok {
                path: "src/main.rs".into(),
                sha256: Some("abcd1234".into()),
                total_lines: Some(10),
                start_line: 1,
                end_line: 2,
                truncated: false,
                next_start_line: None,
                content: "1: fn main() {}\n2: // end\n".into(),
            }],
            total_bytes: 25,
            budget_bytes: 100,
            truncated: false,
        });
        assert_eq!(
            single_rendered,
            "# src/main.rs (lines 1-2/10, sha256: abcd1234)\n1: fn main() {}\n2: // end"
        );

        let multi_rendered = render(&ReadFilesOutput {
            files: vec![
                ReadFileItemOutput::Ok {
                    path: "a.rs".into(),
                    sha256: None,
                    total_lines: None,
                    start_line: 1,
                    end_line: 1,
                    truncated: false,
                    next_start_line: None,
                    content: "1: a\n".into(),
                },
                ReadFileItemOutput::Error {
                    path: "missing.rs".into(),
                    error: "not found".into(),
                },
                ReadFileItemOutput::Skipped {
                    path: "b.rs".into(),
                    next_start_line: 3,
                },
                ReadFileItemOutput::Unchanged {
                    path: "same.rs".into(),
                    sha256: "cafe".into(),
                },
                ReadFileItemOutput::Conflict {
                    path: "stale.rs".into(),
                    current_sha256: "beef".into(),
                    error: "mismatch".into(),
                },
            ],
            total_bytes: 5,
            budget_bytes: 100,
            truncated: true,
        });
        assert!(multi_rendered.contains("# read_files (5 files, 5/100 bytes, truncated)"));
        assert!(multi_rendered.contains("## a.rs (lines 1-1)\n1: a"));
        assert!(multi_rendered.contains("## missing.rs [error: not found]"));
        assert!(multi_rendered.contains("## b.rs [skipped: budget exhausted, next_start_line: 3]"));
        assert!(multi_rendered.contains("## same.rs (unchanged, sha256: cafe)"));
        assert!(
            multi_rendered.contains("## stale.rs [conflict: file changed, current sha256: beef]")
        );
    }
}
