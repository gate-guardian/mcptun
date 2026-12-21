//! Capture Git blobs without checkout filters. No Git command stages the parent's files.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, Write};
use std::os::unix::fs::PermissionsExt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::managed::{Base, Start};
use super::{ToolError, WorkspaceRoot};
use crate::sandbox::scan::is_sensitive_env_filename;
use crate::workspace::repository::{git, git_cmd, records, run_git};
use crate::workspace::validate_relative_components;

pub(super) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, ToolError> + Send + 'static,
) -> Result<T, ToolError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|err| ToolError::Internal(format!("worktree worker failed: {err}")))?
}

const MAX_TREE: usize = 64 * 1024 * 1024;
const MAX_FILE: usize = 4 * 1024 * 1024;
const MAX_FILES: usize = 16_384;

pub(super) type Files = BTreeMap<String, Blob>;
pub(super) type Overlay = BTreeMap<String, Option<Blob>>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Version {
    pub sha256: String,
    pub executable: bool,
}

#[derive(PartialEq, Eq)]
pub(super) struct Blob {
    pub version: Version,
    pub bytes: Vec<u8>,
}

pub(super) fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

impl Blob {
    fn new(bytes: Vec<u8>, executable: bool) -> Self {
        Self {
            version: Version {
                sha256: digest(&bytes),
                executable,
            },
            bytes,
        }
    }
}

pub(super) fn validate_path(path: &str) -> Result<(), ToolError> {
    let clean = validate_relative_components(path)?;
    if path.is_empty()
        || clean.to_str() != Some(path)
        || path.contains('\\')
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|s| s == ".git" || is_sensitive_env_filename(s))
    {
        return Err(ToolError::PermissionDenied(
            "managed checkout contains a sensitive or unsupported path; remove it from the selection or revision".into(),
        ));
    }
    Ok(())
}

pub(super) fn read(root: &WorkspaceRoot, path: &str) -> Result<Option<Blob>, ToolError> {
    validate_path(path)?;
    let file = match root.open_file(&root.root().join(path)) {
        Ok(f) => f,
        Err(ToolError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let meta = file.metadata()?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_FILE {
        return Err(budget());
    }
    Ok(Some(Blob::new(
        bytes,
        meta.permissions().mode() & 0o111 != 0,
    )))
}

fn budget() -> ToolError {
    ToolError::InvalidInput(
        "managed worktree exceeds 4 MiB per file, 64 MiB total or 16384 paths; narrow the checkout"
            .into(),
    )
}

fn malformed() -> ToolError {
    ToolError::Conflict(
        "invalid or incomplete Git tree; verify the repository before retrying".into(),
    )
}

pub(super) async fn resolve(root: &WorkspaceRoot, rev: &str) -> Result<String, ToolError> {
    let result = git(
        root,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{rev}^{{commit}}"),
        ],
    )
    .await?;
    let oid = result.trim();
    if !matches!(oid.len(), 40 | 64) || !oid.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(malformed());
    }
    Ok(oid.to_owned())
}

pub(super) async fn committed(root: &WorkspaceRoot, oid: &str) -> Result<Files, ToolError> {
    let mut cmd = git_cmd(root)?;
    cmd.args(["ls-tree", "-rlz", "--full-tree", oid]);
    let listing = run_git(&mut cmd, "ls-tree", 4 * 1024 * 1024).await?;
    if listing.is_truncated() {
        return Err(budget());
    }
    let listing = String::from_utf8(listing.render_plain()).map_err(|_| malformed())?;
    let mut input = tempfile::tempfile()?;
    let mut entries = Vec::new();
    let mut total = 0usize;
    for record in listing.split_terminator('\0') {
        let (meta, path) = record.split_once('\t').ok_or_else(malformed)?;
        validate_path(path)?;
        let fields: Vec<_> = meta.split_ascii_whitespace().collect();
        let [mode @ ("100644" | "100755"), "blob", hash, size] = fields[..] else {
            return Err(ToolError::InvalidInput(format!(
                "'{path}' is not a regular Git file; links and submodules are unsupported"
            )));
        };
        let size = size.parse::<usize>().map_err(|_| malformed())?;
        total = total.saturating_add(size);
        if size > MAX_FILE || total > MAX_TREE || entries.len() >= MAX_FILES {
            return Err(budget());
        }
        writeln!(input, "{hash}")?;
        entries.push((path.to_owned(), mode == "100755", hash.to_owned(), size));
    }
    input.rewind()?;
    let mut cmd = git_cmd(root)?;
    cmd.args(["cat-file", "--batch"]).stdin(input);
    let output = run_git(&mut cmd, "cat-file", total + entries.len() * 96 + 1).await?;
    if output.is_truncated() {
        return Err(malformed());
    }
    blocking(move || {
        let bytes = output.render_plain();
        drop(output);
        let mut remaining = bytes.as_slice();
        let mut files = Files::new();
        for (path, executable, hash, size) in entries {
            let header = format!("{hash} blob {size}\n");
            remaining = remaining
                .strip_prefix(header.as_bytes())
                .ok_or_else(malformed)?;
            let (data, rest) = remaining.split_at_checked(size).ok_or_else(malformed)?;
            remaining = rest.strip_prefix(b"\n").ok_or_else(malformed)?;
            files.insert(path, Blob::new(data.to_vec(), executable));
        }
        if !remaining.is_empty() {
            return Err(malformed());
        }
        Ok(files)
    })
    .await
}

pub(super) async fn overlay(root: &WorkspaceRoot, start: &Start) -> Result<Overlay, ToolError> {
    if start.base == Base::Head {
        return Ok(Overlay::new());
    }
    let changed = git(
        root,
        &[
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--name-status",
            "-z",
            "HEAD",
            "--",
        ],
    )
    .await?;
    // A staged deletion may leave an untracked file at the same path. Do not
    // read it unless the caller selected it through include_untracked.
    let mut paths = BTreeSet::new();
    let mut deleted = Overlay::new();
    let mut records_iter = changed.split_terminator('\0');
    while let Some(status) = records_iter.next() {
        let path = records_iter.next().ok_or_else(malformed)?;
        validate_path(path)?;
        match status {
            "D" => {
                deleted.insert(path.to_owned(), None);
            }
            "M" | "A" | "T" => {
                paths.insert(path.to_owned());
            }
            _ => {
                return Err(ToolError::Conflict(
                    "resolve unmerged Git paths before using base=current".into(),
                ));
            }
        }
    }
    if !start.include_untracked.is_empty() {
        let mut cmd = git_cmd(root)?;
        cmd.args([
            "--literal-pathspecs",
            "ls-files",
            "-z",
            "--others",
            "--exclude-standard",
            "--",
        ])
        .args(&start.include_untracked);
        let untracked = records(&mut cmd, "ls-files").await?;
        let eligible: BTreeSet<_> = untracked.split_terminator('\0').collect();
        for path in &start.include_untracked {
            if !eligible.contains(path.as_str()) {
                return Err(ToolError::InvalidInput(format!(
                    "'{path}' must be an untracked, non-ignored regular file"
                )));
            }
            paths.insert(path.clone());
        }
    }
    let changes = collect(root.clone(), paths).await?;
    if start
        .include_untracked
        .iter()
        .any(|p| changes.get(p).is_none_or(Option::is_none))
    {
        return Err(ToolError::Conflict(
            "selected file disappeared during checkout".into(),
        ));
    }
    deleted.extend(changes);
    Ok(deleted)
}

async fn collect(root: WorkspaceRoot, paths: BTreeSet<String>) -> Result<Overlay, ToolError> {
    if paths.len() > MAX_FILES {
        return Err(budget());
    }
    blocking(move || {
        root.verify_root()?;
        let mut result = Overlay::new();
        let mut total = 0;
        for path in paths {
            let blob = read(&root, &path)?;
            total += blob.as_ref().map_or(0, |f| f.bytes.len());
            if total > MAX_TREE {
                return Err(budget());
            }
            result.insert(path, blob);
        }
        Ok(result)
    })
    .await
}

pub(super) fn merge(files: &mut Files, overlay: Overlay) -> Result<(), ToolError> {
    for (path, blob) in overlay {
        if let Some(blob) = blob {
            files.insert(path, blob);
        } else {
            files.remove(&path);
        }
    }
    if files.len() > MAX_FILES || files.values().map(|b| b.bytes.len()).sum::<usize>() > MAX_TREE {
        return Err(budget());
    }
    Ok(())
}

pub(super) async fn visible(root: &WorkspaceRoot, baseline: &Files) -> Result<Files, ToolError> {
    let tracked = git(
        root,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ],
    )
    .await?;
    let paths = tracked
        .split_terminator('\0')
        .map(str::to_owned)
        .chain(baseline.keys().cloned())
        .collect();
    let mut files = Files::new();
    merge(&mut files, collect(root.clone(), paths).await?)?;
    Ok(files)
}
