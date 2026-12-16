use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use mcptun_protocol::Capabilities;
use sha2::{Digest, Sha256};
use similar::TextDiff;
use uuid::Uuid;

use super::{
    EditChangeOutput, EditFilesArgs, EditFilesOutput, ExpectedCount, FileChange, LineRange,
    MovedKind, PatchHunk,
};
use crate::boundary::{ResolvedWriteTarget, WorkspaceRoot, ensure_regular_file};
use crate::error::ToolError;

const MAX_EDITABLE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_WRITE_BYTES: usize = 400 * 1024;
const MAX_CHANGES_PER_CALL: usize = 50;
const MAX_DIFF_BYTES: usize = 64 * 1024;
const EMPTY_SHA256: &str = "empty";

/// Applies an `edit_files` transaction: validates every change's preconditions
/// against the pre-batch filesystem state, then commits each prepared change
/// with per-file atomic publishes and best-effort rollback on failure.
pub(super) fn edit_files(
    root: &WorkspaceRoot,
    caps: &Capabilities,
    args: EditFilesArgs,
) -> Result<EditFilesOutput, ToolError> {
    if args.changes.is_empty() {
        return Err(ToolError::InvalidInput(
            "changes must contain at least 1 entry".into(),
        ));
    }
    if args.changes.len() > MAX_CHANGES_PER_CALL {
        return Err(ToolError::InvalidInput(format!(
            "changes cannot exceed {MAX_CHANGES_PER_CALL} entries per call"
        )));
    }

    for (i, change) in args.changes.iter().enumerate() {
        let (cap_name, granted) = match change {
            FileChange::Delete { .. } => ("delete", caps.delete),
            _ => ("edit", caps.edit),
        };
        if !granted {
            return Err(ToolError::PermissionDenied(format!(
                "changes[{i}]: {cap_name} capability disabled"
            )));
        }
    }

    let mut touched: HashMap<PathBuf, usize> = HashMap::new();
    let mut prepared = Vec::with_capacity(args.changes.len());
    for (i, change) in args.changes.iter().enumerate() {
        prepared.push(prepare_change(root, change, i, &mut touched)?);
    }

    if !args.dry_run {
        commit_all(root, &prepared)?;
    }

    let changes = prepared.into_iter().map(|p| p.into_output(root)).collect();
    Ok(EditFilesOutput {
        dry_run: args.dry_run,
        changes,
    })
}

// ---------- prepare: resolve + snapshot + validate ----------

enum Prepared {
    Write(Box<PreparedWrite>),
    Move(Box<PreparedMove>),
    Delete(Box<PreparedDelete>),
}

struct PreparedWrite {
    target: ResolvedWriteTarget,
    patched: bool,
    before: Option<FileSnapshot>,
    after: Vec<u8>,
    diff: (String, bool),
    edits_applied: Option<usize>,
    replacements: Option<usize>,
}

struct PreparedMove {
    src: PathBuf,
    src_is_dir: bool,
    src_sha256: Option<String>,
    dst: ResolvedWriteTarget,
    dst_before: Option<FileSnapshot>,
}

struct PreparedDelete {
    path: PathBuf,
    display: String,
    before: FileSnapshot,
}

struct FileSnapshot {
    bytes: Vec<u8>,
    sha256: String,
    perms: fs::Permissions,
}

impl Prepared {
    fn into_output(self, root: &WorkspaceRoot) -> EditChangeOutput {
        match self {
            Self::Write(p) => {
                let new_sha256 = p.after_sha();
                let created = p.before.is_none();
                let bytes_written = p.after.len();
                let (diff, diff_truncated) = p.diff;
                if p.patched {
                    EditChangeOutput::Patch {
                        path: p.target.display_rel,
                        edits_applied: p.edits_applied.unwrap_or(1),
                        replacements: p.replacements.unwrap_or(1),
                        new_sha256,
                        diff,
                        diff_truncated,
                    }
                } else {
                    EditChangeOutput::Write {
                        path: p.target.display_rel,
                        created,
                        bytes_written,
                        new_sha256,
                        diff,
                        diff_truncated,
                    }
                }
            }
            Self::Move(p) => EditChangeOutput::Move {
                from: root.display_rel(&p.src),
                to: p.dst.display_rel,
                moved: if p.src_is_dir {
                    MovedKind::Dir
                } else {
                    MovedKind::File
                },
                overwrote: p.dst_before.is_some(),
                sha256: p.src_sha256,
            },
            Self::Delete(p) => EditChangeOutput::Delete {
                path: p.display,
                size_bytes: p.before.bytes.len(),
                previous_sha256: p.before.sha256,
            },
        }
    }
}

impl PreparedWrite {
    fn after_sha(&self) -> String {
        hex::encode(Sha256::digest(&self.after))
    }
}

fn prepare_change(
    root: &WorkspaceRoot,
    change: &FileChange,
    i: usize,
    touched: &mut HashMap<PathBuf, usize>,
) -> Result<Prepared, ToolError> {
    match change {
        FileChange::Write {
            path,
            content,
            expected_sha256,
        } => prepare_write(root, i, touched, path, content, expected_sha256.as_deref()),
        FileChange::Patch {
            path,
            expected_sha256,
            edits,
        } => prepare_patch(root, i, touched, path, expected_sha256, edits),
        FileChange::Move {
            from,
            to,
            expected_sha256,
            to_sha256,
        } => prepare_move(
            root,
            i,
            touched,
            from,
            to,
            expected_sha256.as_deref(),
            to_sha256.as_deref(),
        ),
        FileChange::Delete {
            path,
            expected_sha256,
        } => prepare_delete(root, i, touched, path, expected_sha256),
    }
    .map_err(|e| prefixed(e, i))
}

fn prefixed(err: ToolError, i: usize) -> ToolError {
    let p = format!("changes[{i}]: ");
    match err {
        ToolError::PermissionDenied(m) => ToolError::PermissionDenied(format!("{p}{m}")),
        ToolError::Conflict(m) => ToolError::Conflict(format!("{p}{m}")),
        ToolError::InvalidInput(m) => ToolError::InvalidInput(format!("{p}{m}")),
        ToolError::Internal(m) => ToolError::Internal(format!("{p}{m}")),
        ToolError::Io(e) => ToolError::Io(std::io::Error::new(e.kind(), format!("{p}{e}"))),
    }
}

fn mark(
    touched: &mut HashMap<PathBuf, usize>,
    path: PathBuf,
    display: &str,
    i: usize,
) -> Result<(), ToolError> {
    if let Some(&j) = touched.get(&path) {
        return Err(ToolError::InvalidInput(format!(
            "'{display}' is also used by changes[{j}]; each path may appear in at most one change"
        )));
    }
    touched.insert(path, i);
    Ok(())
}

fn read_snapshot(
    path: &Path,
    meta: &fs::Metadata,
    display: &str,
) -> Result<FileSnapshot, ToolError> {
    if meta.len() > MAX_EDITABLE_BYTES {
        return Err(ToolError::InvalidInput(format!(
            "file '{display}' exceeds maximum size of {MAX_EDITABLE_BYTES} bytes"
        )));
    }
    let bytes = fs::read(path)?;
    Ok(FileSnapshot {
        sha256: hex::encode(Sha256::digest(&bytes)),
        bytes,
        perms: meta.permissions(),
    })
}

fn verify_sha256(current: &str, expected: &str) -> Result<(), ToolError> {
    if !current.eq_ignore_ascii_case(expected.trim()) {
        return Err(ToolError::Conflict(format!(
            "expected sha256 '{expected}' does not match current '{current}'; re-read the file before editing"
        )));
    }
    Ok(())
}

fn prepare_write(
    root: &WorkspaceRoot,
    i: usize,
    touched: &mut HashMap<PathBuf, usize>,
    path: &str,
    content: &str,
    expected: Option<&str>,
) -> Result<Prepared, ToolError> {
    if content.len() > MAX_WRITE_BYTES {
        return Err(ToolError::InvalidInput(format!(
            "content exceeds maximum write size of {MAX_WRITE_BYTES} bytes"
        )));
    }
    let target = root.resolve_for_write(path)?;
    mark(touched, target.target_path.clone(), &target.display_rel, i)?;

    let before = match &target.existing_meta {
        Some(meta) if meta.is_file() => {
            let snap = read_snapshot(&target.target_path, meta, &target.display_rel)?;
            match expected {
                None => {
                    return Err(ToolError::Conflict(format!(
                        "file '{}' already exists; pass expected_sha256 \"{}\" to overwrite, or use kind=\"patch\"",
                        target.display_rel, snap.sha256
                    )));
                }
                Some(e) if e.trim() == EMPTY_SHA256 => {
                    return Err(ToolError::Conflict(format!(
                        "file '{}' already exists (sha256 '{}') but expected_sha256 is \"empty\"",
                        target.display_rel, snap.sha256
                    )));
                }
                Some(e) => {
                    verify_sha256(&snap.sha256, e)?;
                    Some(snap)
                }
            }
        }
        Some(_) => {
            return Err(ToolError::InvalidInput(format!(
                "target '{}' exists and is not a regular file",
                target.display_rel
            )));
        }
        None => match expected {
            None | Some(EMPTY_SHA256) => None,
            Some(_) => {
                return Err(ToolError::Conflict(format!(
                    "file '{}' does not exist; omit expected_sha256 or set it to \"empty\" to create",
                    target.display_rel
                )));
            }
        },
    };

    let after = content.as_bytes().to_vec();
    if after.len() as u64 > MAX_EDITABLE_BYTES {
        return Err(ToolError::InvalidInput(format!(
            "resulting file '{}' exceeds maximum size of {MAX_EDITABLE_BYTES} bytes",
            target.display_rel
        )));
    }

    let before_text = before
        .as_ref()
        .and_then(|s| String::from_utf8(s.bytes.clone()).ok())
        .unwrap_or_default();
    let diff = format_capped_diff(&target.display_rel, &before_text, content);

    Ok(Prepared::Write(Box::new(PreparedWrite {
        target,
        patched: false,
        before,
        after,
        diff,
        edits_applied: None,
        replacements: None,
    })))
}

fn prepare_patch(
    root: &WorkspaceRoot,
    i: usize,
    touched: &mut HashMap<PathBuf, usize>,
    path: &str,
    expected: &str,
    edits: &[PatchHunk],
) -> Result<Prepared, ToolError> {
    if expected.trim().is_empty() {
        return Err(ToolError::InvalidInput(
            "expected_sha256 must not be empty".into(),
        ));
    }
    if edits.is_empty() {
        return Err(ToolError::InvalidInput(
            "patch edits must contain at least 1 entry".into(),
        ));
    }
    if edits.len() > 50 {
        return Err(ToolError::InvalidInput(
            "patch edits cannot exceed 50 entries".into(),
        ));
    }

    let (file_path, _sym_meta) = root.resolve_existing_no_symlink_leaf(path)?;
    let meta = ensure_regular_file(&file_path)?;
    let display = root.display_rel(&file_path);
    mark(touched, file_path.clone(), &display, i)?;

    let snap = read_snapshot(&file_path, &meta, &display)?;
    verify_sha256(&snap.sha256, expected)?;

    let original = String::from_utf8(snap.bytes.clone())
        .map_err(|_| ToolError::InvalidInput(format!("'{display}' is not valid UTF-8 text")))?;

    let mut updated = original.clone();
    let mut total_replacements = 0usize;
    for (ei, hunk) in edits.iter().enumerate() {
        total_replacements += apply_hunk(&mut updated, hunk, &display, ei)?;
        if updated.len() as u64 > MAX_EDITABLE_BYTES {
            return Err(ToolError::InvalidInput(format!(
                "edited file '{display}' exceeds maximum size of {MAX_EDITABLE_BYTES} bytes"
            )));
        }
    }

    let diff = format_capped_diff(&display, &original, &updated);
    Ok(Prepared::Write(Box::new(PreparedWrite {
        target: ResolvedWriteTarget {
            existing_ancestor: file_path.parent().unwrap_or(&file_path).to_path_buf(),
            missing_dirs: Vec::new(),
            file_name: file_path.file_name().unwrap_or_default().into(),
            target_path: file_path,
            display_rel: display,
            existing_meta: Some(meta),
        },
        patched: true,
        before: Some(snap),
        after: updated.into_bytes(),
        diff,
        edits_applied: Some(edits.len()),
        replacements: Some(total_replacements),
    })))
}

fn prepare_move(
    root: &WorkspaceRoot,
    i: usize,
    touched: &mut HashMap<PathBuf, usize>,
    from: &str,
    to: &str,
    expected: Option<&str>,
    to_sha256: Option<&str>,
) -> Result<Prepared, ToolError> {
    if let Some(e) = expected
        && e.trim().is_empty()
    {
        return Err(ToolError::InvalidInput(
            "expected_sha256 must not be empty".into(),
        ));
    }

    let (src, src_meta) = root.resolve_existing_no_symlink_leaf(from)?;
    let from_disp = root.display_rel(&src);
    mark(touched, src.clone(), &from_disp, i)?;

    if !src_meta.is_file() && !src_meta.is_dir() {
        return Err(ToolError::InvalidInput(format!(
            "source '{from_disp}' is neither a regular file nor a directory"
        )));
    }
    if expected.is_some() && !src_meta.is_file() {
        return Err(ToolError::InvalidInput(
            "expected_sha256 can only be used when moving a regular file".into(),
        ));
    }
    let src_sha256 = if src_meta.is_file() {
        let actual = stream_sha256(&src)?;
        if let Some(e) = expected {
            verify_sha256(&actual, e)?;
        }
        Some(actual)
    } else {
        None
    };

    let dst = root.resolve_for_write(to)?;
    mark(touched, dst.target_path.clone(), &dst.display_rel, i)?;

    if dst.existing_meta.is_some()
        && fs::canonicalize(&dst.target_path).ok().as_deref() == Some(src.as_path())
    {
        return Err(ToolError::InvalidInput(
            "source and destination are the same path".into(),
        ));
    }
    if src_meta.is_dir() && dst.target_path.starts_with(&src) {
        return Err(ToolError::InvalidInput(
            "cannot move a directory inside itself".into(),
        ));
    }

    let dst_before = match &dst.existing_meta {
        Some(dm) => {
            let Some(e) = to_sha256 else {
                let cur = if dm.is_file() {
                    stream_sha256(&dst.target_path)?
                } else {
                    "-".to_string()
                };
                return Err(ToolError::Conflict(format!(
                    "destination '{}' already exists; pass to_sha256 \"{cur}\" to overwrite",
                    dst.display_rel
                )));
            };
            if e.trim() == EMPTY_SHA256 {
                return Err(ToolError::Conflict(format!(
                    "destination '{}' already exists but to_sha256 is \"empty\"",
                    dst.display_rel
                )));
            }
            if !dm.is_file() || !src_meta.is_file() {
                return Err(ToolError::InvalidInput(
                    "overwriting is only supported when moving a regular file onto an existing regular file".into(),
                ));
            }
            let snap = read_snapshot(&dst.target_path, dm, &dst.display_rel)?;
            verify_sha256(&snap.sha256, e)?;
            Some(snap)
        }
        None => match to_sha256 {
            None | Some(EMPTY_SHA256) => None,
            Some(_) => {
                return Err(ToolError::Conflict(format!(
                    "destination '{}' does not exist; omit to_sha256 or set it to \"empty\"",
                    dst.display_rel
                )));
            }
        },
    };

    Ok(Prepared::Move(Box::new(PreparedMove {
        src,
        src_is_dir: src_meta.is_dir(),
        src_sha256,
        dst,
        dst_before,
    })))
}

fn prepare_delete(
    root: &WorkspaceRoot,
    i: usize,
    touched: &mut HashMap<PathBuf, usize>,
    path: &str,
    expected: &str,
) -> Result<Prepared, ToolError> {
    if expected.trim().is_empty() {
        return Err(ToolError::InvalidInput(
            "expected_sha256 must not be empty".into(),
        ));
    }
    let (file_path, meta) = root.resolve_existing_no_symlink_leaf(path)?;
    if !meta.is_file() {
        return Err(ToolError::InvalidInput(format!(
            "'{path}' is not a regular file; delete only supports regular files"
        )));
    }
    let display = root.display_rel(&file_path);
    mark(touched, file_path.clone(), &display, i)?;

    let snap = read_snapshot(&file_path, &meta, &display)?;
    verify_sha256(&snap.sha256, expected)?;

    Ok(Prepared::Delete(Box::new(PreparedDelete {
        path: file_path,
        display,
        before: snap,
    })))
}

// ---------- hunk application ----------

fn apply_hunk(
    buf: &mut String,
    hunk: &PatchHunk,
    display: &str,
    ei: usize,
) -> Result<usize, ToolError> {
    let ctx = format!("edits[{ei}]");
    if hunk.old_string.is_empty() {
        return Err(ToolError::InvalidInput(format!(
            "{ctx}: old_string must not be empty"
        )));
    }
    if let Some(r) = &hunk.line_range
        && (r.start_line == 0 || r.end_line < r.start_line)
    {
        return Err(ToolError::InvalidInput(format!(
            "{ctx}: line_range must satisfy 1 <= start_line <= end_line"
        )));
    }

    let offsets = match_offsets(buf, &hunk.old_string, hunk.line_range.as_ref());
    let count = offsets.len();
    let expected = hunk
        .expected_replacements
        .unwrap_or(ExpectedCount::Exactly(1));

    match expected {
        ExpectedCount::Exactly(n) if count != n as usize => {
            if count == 0 {
                let total = buf.matches(&hunk.old_string).count();
                return Err(ToolError::InvalidInput(if total > 0 {
                    format!(
                        "{ctx}: old_string not found inside line_range in '{display}' ({total} occurrences exist outside that range)"
                    )
                } else {
                    format!("{ctx}: old_string not found in '{display}'")
                }));
            }
            return Err(ToolError::InvalidInput(format!(
                "{ctx}: old_string matched {count} times in '{display}' but expected {n}; provide more context, set line_range, or set expected_replacements to {count} or \"all\""
            )));
        }
        ExpectedCount::All if count == 0 => {
            return Err(ToolError::InvalidInput(format!(
                "{ctx}: old_string not found in '{display}'"
            )));
        }
        _ => {}
    }

    let mut out = String::with_capacity(buf.len() + hunk.new_string.len() * count);
    let mut cursor = 0usize;
    for &off in &offsets {
        out.push_str(&buf[cursor..off]);
        out.push_str(&hunk.new_string);
        cursor = off + hunk.old_string.len();
    }
    out.push_str(&buf[cursor..]);
    *buf = out;
    Ok(count)
}

/// Byte offsets of `needle` matches fully contained inside `range`'s line window
/// (or all matches when no range is given).
fn match_offsets(text: &str, needle: &str, range: Option<&LineRange>) -> Vec<usize> {
    let all: Vec<usize> = text.match_indices(needle).map(|(i, _)| i).collect();
    let Some(r) = range else {
        return all;
    };
    let (lo, hi) = line_span_bytes(text, r.start_line, r.end_line);
    all.into_iter()
        .filter(|&s| s >= lo && s + needle.len() <= hi)
        .collect()
}

/// Byte span [start, end) covering whole lines `start_line..=end_line`.
fn line_span_bytes(text: &str, start_line: usize, end_line: usize) -> (usize, usize) {
    let mut cur = 1usize;
    let mut lo = None;
    for (i, ch) in text.char_indices() {
        if cur == start_line && lo.is_none() {
            lo = Some(i);
        }
        if ch == '\n' {
            if cur == end_line {
                return (lo.unwrap_or(text.len()), i + 1);
            }
            cur += 1;
        }
    }
    match lo {
        Some(l) => (l, text.len()),
        None => (text.len(), text.len()),
    }
}

// ---------- commit: ordered atomic publish + rollback ----------

enum Undo {
    RestoreFile { path: PathBuf, snap: FileSnapshot },
    RemoveFile { path: PathBuf },
    RenameBack { dst: PathBuf, src: PathBuf },
    RemoveDirs { dirs: Vec<PathBuf> },
}

fn commit_all(root: &WorkspaceRoot, prepared: &[Prepared]) -> Result<(), ToolError> {
    let mut undos: Vec<Undo> = Vec::with_capacity(prepared.len() * 2);
    for (i, p) in prepared.iter().enumerate() {
        if let Err(e) = commit_change(root, p, &mut undos) {
            let applied = undos
                .iter()
                .filter(|u| !matches!(u, Undo::RemoveDirs { .. }))
                .count();
            let conflicts = rollback(undos);
            let mut msg = format!(
                "changes[{i}] failed during commit: {e}; rolled back {applied} applied change(s)"
            );
            if !conflicts.is_empty() {
                msg.push_str(&format!("; rollback conflicts: {}", conflicts.join(", ")));
            }
            return Err(ToolError::Internal(msg));
        }
    }
    Ok(())
}

fn commit_change(
    root: &WorkspaceRoot,
    p: &Prepared,
    undos: &mut Vec<Undo>,
) -> Result<(), ToolError> {
    match p {
        Prepared::Write(w) => {
            let dirs = created_dirs(&w.target.existing_ancestor, &w.target.missing_dirs);
            let parent = root.ensure_write_parent(&w.target)?;
            if !dirs.is_empty() {
                undos.push(Undo::RemoveDirs { dirs });
            }
            let final_path = parent.join(&w.target.file_name);
            match &w.before {
                Some(snap) => {
                    atomic_write_overwrite(
                        &parent,
                        &final_path,
                        &w.after,
                        Some(snap.perms.clone()),
                    )?;
                    undos.push(Undo::RestoreFile {
                        path: final_path,
                        snap: FileSnapshot {
                            bytes: snap.bytes.clone(),
                            sha256: snap.sha256.clone(),
                            perms: snap.perms.clone(),
                        },
                    });
                }
                None => {
                    atomic_write_create_new(&parent, &final_path, &w.after)?;
                    undos.push(Undo::RemoveFile { path: final_path });
                }
            }
            Ok(())
        }
        Prepared::Move(m) => {
            let dirs = created_dirs(&m.dst.existing_ancestor, &m.dst.missing_dirs);
            let parent = root.ensure_write_parent(&m.dst)?;
            if !dirs.is_empty() {
                undos.push(Undo::RemoveDirs { dirs });
            }
            let dst_final = parent.join(&m.dst.file_name);
            if m.dst_before.is_none() && fs::symlink_metadata(&dst_final).is_ok() {
                return Err(ToolError::Conflict(format!(
                    "destination '{}' was created concurrently",
                    m.dst.display_rel
                )));
            }
            fs::rename(&m.src, &dst_final)?;
            if let Some(snap) = &m.dst_before {
                undos.push(Undo::RestoreFile {
                    path: dst_final.clone(),
                    snap: FileSnapshot {
                        bytes: snap.bytes.clone(),
                        sha256: snap.sha256.clone(),
                        perms: snap.perms.clone(),
                    },
                });
            }
            undos.push(Undo::RenameBack {
                dst: dst_final,
                src: m.src.clone(),
            });
            Ok(())
        }
        Prepared::Delete(d) => {
            fs::remove_file(&d.path)?;
            undos.push(Undo::RestoreFile {
                path: d.path.clone(),
                snap: FileSnapshot {
                    bytes: d.before.bytes.clone(),
                    sha256: d.before.sha256.clone(),
                    perms: d.before.perms.clone(),
                },
            });
            Ok(())
        }
    }
}

fn created_dirs(ancestor: &Path, missing: &[std::ffi::OsString]) -> Vec<PathBuf> {
    let mut dirs = Vec::with_capacity(missing.len());
    let mut cur = ancestor.to_path_buf();
    for d in missing {
        cur.push(d);
        dirs.push(cur.clone());
    }
    dirs
}

fn rollback(undos: Vec<Undo>) -> Vec<String> {
    let mut conflicts = Vec::new();
    for undo in undos.into_iter().rev() {
        match undo {
            Undo::RestoreFile { path, snap } => {
                let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
                if let Err(e) =
                    atomic_write_overwrite(&parent, &path, &snap.bytes, Some(snap.perms))
                {
                    conflicts.push(format!("failed to restore {}: {e}", path.display()));
                }
            }
            Undo::RemoveFile { path } => {
                if let Err(e) = fs::remove_file(&path)
                    && e.kind() != ErrorKind::NotFound
                {
                    conflicts.push(format!("failed to remove {}: {e}", path.display()));
                }
            }
            Undo::RenameBack { dst, src } => {
                if let Err(e) = fs::rename(&dst, &src) {
                    conflicts.push(format!(
                        "failed to move {} back to {}: {e}",
                        dst.display(),
                        src.display()
                    ));
                }
            }
            Undo::RemoveDirs { dirs } => {
                for d in dirs.iter().rev() {
                    let _ = fs::remove_dir(d);
                }
            }
        }
    }
    conflicts
}

// ---------- low-level fs helpers ----------

fn stream_sha256(path: &Path) -> Result<String, ToolError> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn atomic_write_overwrite(
    parent: &Path,
    target: &Path,
    data: &[u8],
    perms: Option<fs::Permissions>,
) -> Result<(), ToolError> {
    let tmp_path: PathBuf = parent.join(format!(".mcptun.tmp.{}", Uuid::new_v4()));
    let write_res = (|| -> Result<(), ToolError> {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        tmp_file.write_all(data)?;
        tmp_file.sync_all()?;
        drop(tmp_file);
        if let Some(p) = perms {
            fs::set_permissions(&tmp_path, p)?;
        }
        fs::rename(&tmp_path, target)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

fn atomic_write_create_new(parent: &Path, target: &Path, data: &[u8]) -> Result<(), ToolError> {
    let tmp_path: PathBuf = parent.join(format!(".mcptun.tmp.{}", Uuid::new_v4()));
    let write_res = (|| -> Result<(), ToolError> {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        tmp_file.write_all(data)?;
        tmp_file.sync_all()?;
        drop(tmp_file);

        match fs::hard_link(&tmp_path, target) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
                Ok(())
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(ToolError::Conflict(format!(
                "target '{}' was created concurrently",
                target.display()
            ))),
            Err(_) => {
                if fs::symlink_metadata(target).is_ok() {
                    Err(ToolError::Conflict(format!(
                        "target '{}' was created concurrently",
                        target.display()
                    )))
                } else {
                    fs::rename(&tmp_path, target)?;
                    Ok(())
                }
            }
        }
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

fn format_capped_diff(rel_display: &str, old: &str, new: &str) -> (String, bool) {
    let diff = TextDiff::from_lines(old, new)
        .unified_diff()
        .context_radius(3)
        .header(&format!("a/{rel_display}"), &format!("b/{rel_display}"))
        .to_string();

    if diff.len() <= MAX_DIFF_BYTES {
        return (diff, false);
    }

    let budget = MAX_DIFF_BYTES.saturating_sub(32);
    let mut cut = 0;
    for (idx, ch) in diff.char_indices() {
        if idx + ch.len_utf8() > budget {
            break;
        }
        cut = idx + ch.len_utf8();
    }
    let mut out = diff[..cut].to_string();
    out.push_str("\n... (diff truncated)\n");
    (out, true)
}
