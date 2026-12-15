use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use mcptun_protocol::Capabilities;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use similar::TextDiff;
use uuid::Uuid;

use crate::boundary::{ToolError, WorkspaceRoot, ensure_regular_file};

const MAX_EDITABLE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_WRITE_BYTES: usize = 400 * 1024;
const MAX_EDITS_PER_CALL: usize = 50;
const MAX_DIFF_BYTES: usize = 64 * 1024;

#[derive(Debug, Deserialize)]
struct EditHunk {
    old_text: String,
    new_text: String,
    #[serde(default)]
    replace_all: bool,
}

#[derive(Debug, Deserialize)]
struct EditFileArgs {
    path: String,
    expected_sha256: String,
    #[serde(default)]
    old_text: Option<String>,
    #[serde(default)]
    new_text: Option<String>,
    #[serde(default)]
    replace_all: Option<bool>,
    #[serde(default)]
    edits: Option<Vec<EditHunk>>,
}

pub fn edit_file(
    root: &WorkspaceRoot,
    caps: &Capabilities,
    args: Value,
) -> Result<Value, ToolError> {
    if !caps.edit {
        return Err(ToolError::PermissionDenied(
            "workspace is mounted read-only (edit capability disabled)".into(),
        ));
    }

    let parsed: EditFileArgs = serde_json::from_value(args)
        .map_err(|e| ToolError::InvalidInput(format!("invalid edit_file arguments: {e}")))?;

    if parsed.expected_sha256.trim().is_empty() {
        return Err(ToolError::InvalidInput(
            "expected_sha256 must not be empty".into(),
        ));
    }

    let has_shorthand =
        parsed.old_text.is_some() || parsed.new_text.is_some() || parsed.replace_all.is_some();
    let (hunks, used_edits_array) = match (parsed.edits, has_shorthand) {
        (Some(_), true) => {
            return Err(ToolError::InvalidInput(
                "specify either 'edits' array or 'old_text'/'new_text', not both".into(),
            ));
        }
        (Some(list), false) => {
            if list.is_empty() {
                return Err(ToolError::InvalidInput(
                    "edits must contain at least 1 entry".into(),
                ));
            }
            if list.len() > MAX_EDITS_PER_CALL {
                return Err(ToolError::InvalidInput(format!(
                    "edits cannot exceed {MAX_EDITS_PER_CALL} entries per call"
                )));
            }
            (list, true)
        }
        (None, _) => {
            let old_text = parsed.old_text.ok_or_else(|| {
                ToolError::InvalidInput("either 'edits' or 'old_text'/'new_text' is required".into())
            })?;
            let new_text = parsed.new_text.ok_or_else(|| {
                ToolError::InvalidInput("'new_text' is required with 'old_text'".into())
            })?;
            (
                vec![EditHunk {
                    old_text,
                    new_text,
                    replace_all: parsed.replace_all.unwrap_or(false),
                }],
                false,
            )
        }
    };

    for (idx, hunk) in hunks.iter().enumerate() {
        if hunk.old_text.is_empty() {
            let msg = if used_edits_array {
                format!("edits[{idx}]: old_text must not be empty")
            } else {
                "old_text must not be empty".to_string()
            };
            return Err(ToolError::InvalidInput(msg));
        }
    }

    let (file_path, _) = root.resolve_existing_no_symlink_leaf(&parsed.path)?;
    let meta = ensure_regular_file(&file_path)?;
    if meta.len() > MAX_EDITABLE_BYTES {
        return Err(ToolError::InvalidInput(format!(
            "file exceeds maximum editable size of {} bytes",
            MAX_EDITABLE_BYTES
        )));
    }

    let orig_perms = meta.permissions();
    let raw = fs::read(&file_path)?;
    let current_sha256 = hex::encode(Sha256::digest(&raw));
    verify_expected_sha256(&current_sha256, &parsed.expected_sha256, "re-read file before editing")?;

    let original = String::from_utf8(raw).map_err(|_| {
        ToolError::InvalidInput(format!("'{}' is not valid UTF-8 text", parsed.path))
    })?;

    let mut updated = original.clone();
    let mut total_replacements = 0usize;
    for (idx, hunk) in hunks.iter().enumerate() {
        let match_count = updated.matches(&hunk.old_text).count();
        if match_count == 0 {
            let msg = if used_edits_array {
                format!("edits[{idx}]: old_text was not found in target file")
            } else {
                "old_text was not found in target file".to_string()
            };
            return Err(ToolError::InvalidInput(msg));
        }
        if match_count > 1 && !hunk.replace_all {
            let msg = if used_edits_array {
                format!(
                    "edits[{idx}]: old_text matched {match_count} times; provide more surrounding context or set replace_all=true"
                )
            } else {
                format!(
                    "old_text matched {match_count} times; provide more surrounding context or set replace_all=true"
                )
            };
            return Err(ToolError::InvalidInput(msg));
        }

        if hunk.replace_all {
            updated = updated.replace(&hunk.old_text, &hunk.new_text);
            total_replacements += match_count;
        } else {
            updated = updated.replacen(&hunk.old_text, &hunk.new_text, 1);
            total_replacements += 1;
        }

        if updated.len() as u64 > MAX_EDITABLE_BYTES {
            return Err(ToolError::InvalidInput(format!(
                "edited file exceeds maximum editable size of {} bytes",
                MAX_EDITABLE_BYTES
            )));
        }
    }

    let new_sha256 = hex::encode(Sha256::digest(updated.as_bytes()));
    let rel_display = root.display_rel(&file_path);

    let parent = file_path
        .parent()
        .ok_or_else(|| ToolError::Io(std::io::Error::other("missing parent directory")))?;
    atomic_write_overwrite(parent, &file_path, updated.as_bytes(), Some(orig_perms))?;

    let (diff, diff_truncated) = format_capped_diff(&rel_display, &original, &updated);

    Ok(json!({
        "path": rel_display,
        "edits_applied": hunks.len(),
        "replacements": total_replacements,
        "previous_sha256": current_sha256,
        "new_sha256": new_sha256,
        "diff": diff,
        "diff_truncated": diff_truncated,
    }))
}

#[derive(Debug, Deserialize)]
struct WriteFileArgs {
    path: String,
    content: String,
    #[serde(default)]
    expected_sha256: Option<String>,
}

pub fn write_file(
    root: &WorkspaceRoot,
    caps: &Capabilities,
    args: Value,
) -> Result<Value, ToolError> {
    if !caps.edit {
        return Err(ToolError::PermissionDenied(
            "workspace is mounted read-only (edit capability disabled)".into(),
        ));
    }

    let parsed: WriteFileArgs = serde_json::from_value(args)
        .map_err(|e| ToolError::InvalidInput(format!("invalid write_file arguments: {e}")))?;

    if parsed.content.len() > MAX_WRITE_BYTES {
        return Err(ToolError::InvalidInput(format!(
            "content exceeds maximum write size of {} bytes",
            MAX_WRITE_BYTES
        )));
    }
    if let Some(ref s) = parsed.expected_sha256
        && s.trim().is_empty()
    {
        return Err(ToolError::InvalidInput(
            "expected_sha256 must be a non-empty hex digest or null".into(),
        ));
    }

    let target = root.resolve_for_write(&parsed.path)?;
    let bytes_written = parsed.content.len();
    let new_sha256 = hex::encode(Sha256::digest(parsed.content.as_bytes()));

    if let Some(existing_meta) = &target.existing_meta {
        if !existing_meta.is_file() {
            return Err(ToolError::InvalidInput(format!(
                "target '{}' exists and is not a regular file",
                target.display_rel
            )));
        }
        let Some(expected) = parsed.expected_sha256.as_deref() else {
            return Err(ToolError::Conflict(format!(
                "target file '{}' already exists; read_file first and pass its expected_sha256 to overwrite",
                target.display_rel
            )));
        };
        if existing_meta.len() > MAX_EDITABLE_BYTES {
            return Err(ToolError::InvalidInput(format!(
                "existing file exceeds maximum editable size of {} bytes",
                MAX_EDITABLE_BYTES
            )));
        }

        let raw = fs::read(&target.target_path)?;
        let current_sha256 = hex::encode(Sha256::digest(&raw));
        verify_expected_sha256(&current_sha256, expected, "re-read file before writing")?;

        let parent = target
            .target_path
            .parent()
            .ok_or_else(|| ToolError::Io(std::io::Error::other("missing parent directory")))?;
        atomic_write_overwrite(
            parent,
            &target.target_path,
            parsed.content.as_bytes(),
            Some(existing_meta.permissions()),
        )?;

        let orig_text = String::from_utf8(raw).unwrap_or_default();
        let (diff, diff_truncated) =
            format_capped_diff(&target.display_rel, &orig_text, &parsed.content);

        Ok(json!({
            "path": target.display_rel,
            "created": false,
            "bytes_written": bytes_written,
            "previous_sha256": current_sha256,
            "new_sha256": new_sha256,
            "diff": diff,
            "diff_truncated": diff_truncated,
        }))
    } else {
        if parsed.expected_sha256.is_some() {
            return Err(ToolError::Conflict(format!(
                "target file '{}' does not exist, but expected_sha256 was provided; omit or set expected_sha256 to null to create a new file",
                target.display_rel
            )));
        }

        let parent = root.ensure_write_parent(&target)?;
        let final_path = parent.join(&target.file_name);
        atomic_write_create_new(&parent, &final_path, parsed.content.as_bytes())?;

        let (diff, diff_truncated) = format_capped_diff(&target.display_rel, "", &parsed.content);

        Ok(json!({
            "path": target.display_rel,
            "created": true,
            "bytes_written": bytes_written,
            "previous_sha256": Value::Null,
            "new_sha256": new_sha256,
            "diff": diff,
            "diff_truncated": diff_truncated,
        }))
    }
}

#[derive(Debug, Deserialize)]
struct MoveFileArgs {
    from: String,
    to: String,
    #[serde(default)]
    overwrite: bool,
    #[serde(default)]
    expected_sha256: Option<String>,
}

pub fn move_file(
    root: &WorkspaceRoot,
    caps: &Capabilities,
    args: Value,
) -> Result<Value, ToolError> {
    if !caps.edit {
        return Err(ToolError::PermissionDenied(
            "workspace is mounted read-only (edit capability disabled)".into(),
        ));
    }

    let parsed: MoveFileArgs = serde_json::from_value(args)
        .map_err(|e| ToolError::InvalidInput(format!("invalid move_file arguments: {e}")))?;

    let (src_canon, src_meta) = root.resolve_existing_no_symlink_leaf(&parsed.from)?;
    if !src_meta.is_file() && !src_meta.is_dir() {
        return Err(ToolError::InvalidInput(format!(
            "source '{}' is neither a regular file nor a directory",
            parsed.from
        )));
    }

    let sha256 = if let Some(expected) = parsed.expected_sha256.as_deref() {
        if expected.trim().is_empty() {
            return Err(ToolError::InvalidInput(
                "expected_sha256 must not be empty".into(),
            ));
        }
        if !src_meta.is_file() {
            return Err(ToolError::InvalidInput(
                "expected_sha256 can only be used when moving a regular file".into(),
            ));
        }
        let actual = stream_sha256(&src_canon)?;
        verify_expected_sha256(&actual, expected, "re-read source file before moving")?;
        Some(actual)
    } else if src_meta.is_file() {
        Some(stream_sha256(&src_canon)?)
    } else {
        None
    };

    let dst = root.resolve_for_write(&parsed.to)?;

    if dst.existing_meta.is_some()
        && fs::canonicalize(&dst.target_path).ok().as_deref() == Some(src_canon.as_path())
    {
        return Err(ToolError::InvalidInput(
            "source and destination are the same path".into(),
        ));
    }

    if src_meta.is_dir() && dst.target_path.starts_with(&src_canon) {
        return Err(ToolError::InvalidInput(
            "cannot move a directory inside itself".into(),
        ));
    }

    if let Some(dst_meta) = &dst.existing_meta {
        if !parsed.overwrite {
            return Err(ToolError::Conflict(format!(
                "destination '{}' already exists; pass overwrite=true to replace",
                dst.display_rel
            )));
        }
        if !src_meta.is_file() || !dst_meta.is_file() {
            return Err(ToolError::InvalidInput(
                "overwrite=true is only supported when moving a regular file onto an existing regular file".into(),
            ));
        }
    }

    let dst_parent = root.ensure_write_parent(&dst)?;
    let dst_final = dst_parent.join(&dst.file_name);

    if !parsed.overwrite && fs::symlink_metadata(&dst_final).is_ok() {
        return Err(ToolError::Conflict(format!(
            "destination '{}' already exists",
            dst.display_rel
        )));
    }

    fs::rename(&src_canon, &dst_final)?;

    Ok(json!({
        "from": root.display_rel(&src_canon),
        "to": dst.display_rel,
        "kind": if src_meta.is_file() { "file" } else { "dir" },
        "overwrote": dst.existing_meta.is_some(),
        "sha256": sha256,
    }))
}

#[derive(Debug, Deserialize)]
struct DeleteFileArgs {
    path: String,
    #[serde(default)]
    expected_sha256: Option<String>,
}

pub fn delete_file(
    root: &WorkspaceRoot,
    caps: &Capabilities,
    args: Value,
) -> Result<Value, ToolError> {
    if !caps.delete {
        return Err(ToolError::PermissionDenied(
            "delete capability disabled (start agent with --allow-delete)".into(),
        ));
    }

    let parsed: DeleteFileArgs = serde_json::from_value(args)
        .map_err(|e| ToolError::InvalidInput(format!("invalid delete_file arguments: {e}")))?;

    let (file_path, meta) = root.resolve_existing_no_symlink_leaf(&parsed.path)?;
    if !meta.is_file() {
        return Err(ToolError::InvalidInput(
            "delete_file only supports regular files".into(),
        ));
    }

    let current_sha256 = stream_sha256(&file_path)?;
    if let Some(expected) = parsed.expected_sha256.as_deref() {
        if expected.trim().is_empty() {
            return Err(ToolError::InvalidInput(
                "expected_sha256 must not be empty".into(),
            ));
        }
        verify_expected_sha256(&current_sha256, expected, "re-read file before deleting")?;
    }

    fs::remove_file(&file_path)?;

    Ok(json!({
        "path": root.display_rel(&file_path),
        "deleted": true,
        "previous_sha256": current_sha256,
        "size_bytes": meta.len(),
    }))
}

fn verify_expected_sha256(
    current: &str,
    expected: &str,
    hint: &str,
) -> Result<(), ToolError> {
    if !current.eq_ignore_ascii_case(expected.trim()) {
        return Err(ToolError::Conflict(format!(
            "expected sha256 '{}' does not match current sha256 '{}'; {hint}",
            expected, current
        )));
    }
    Ok(())
}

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

fn atomic_write_create_new(
    parent: &Path,
    target: &Path,
    data: &[u8],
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
