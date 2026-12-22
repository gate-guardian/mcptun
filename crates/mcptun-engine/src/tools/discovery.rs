use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

use serde::Serialize;
use serde_json::{Value, json};

use crate::error::ToolError;
use mcptun_runtime::report::Report;

pub(super) use mcptun_workspace::discovery::{MAX_OUTPUT_BYTES, row_field};
// Keep ordinary keys readable without losing the byte order of non-UTF-8 names.
pub(super) fn cursor_key(mount: &crate::Mount, path: &Path) -> String {
    let key = match path.to_str() {
        Some(s) if !s.starts_with('~') => s.to_owned(),
        _ => format!("~{}", URL_SAFE_NO_PAD.encode(path.as_os_str().as_bytes())),
    };
    if mount.workspaces.projects.is_collection() {
        format!("{}:{key}", mount.scope_id())
    } else {
        key
    }
}

pub(super) fn cursor_path(mount: &crate::Mount, key: &str) -> Result<PathBuf, ToolError> {
    let invalid = || ToolError::InvalidInput("invalid after cursor, pass next unchanged".into());
    let key = if mount.workspaces.projects.is_collection() {
        key.split_once(':')
            .filter(|(scope, _)| *scope == mount.scope_id())
            .map(|(_, key)| key)
            .ok_or_else(|| ToolError::Conflict("collection changed; start a new listing".into()))?
    } else {
        key
    };
    let raw = match key.strip_prefix('~') {
        Some(encoded) => URL_SAFE_NO_PAD.decode(encoded).map_err(|_| invalid())?,
        None => key.as_bytes().to_vec(),
    };
    if raw.contains(&0)
        || raw
            .split(|&b| b == b'/')
            .any(|part| matches!(part, b"" | b"." | b".."))
    {
        return Err(invalid());
    }
    Ok(OsString::from_vec(raw).into())
}

#[derive(Debug)]
pub(super) struct NextPage {
    args: Value,
    line: String,
}

impl NextPage {
    pub(super) fn new(args: &impl Serialize) -> Self {
        let args = json!(args);
        Self {
            line: format!("\nnext: {args}"),
            args,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.line.len()
    }

    pub(super) fn append_to(&self, report: &mut Report) {
        report.text.push_str(&self.line);
        report.facts.insert("next".into(), self.args.clone());
    }
}

use mcptun_workspace::discovery::EntryKind;
pub(super) fn entry_row(kind: EntryKind, name: &str) -> String {
    use EntryKind::*;
    let (label, size) = match kind {
        File(bytes) => ("file", Some(bytes)),
        Dir => ("dir", None),
        SymlinkDir => ("symlink_dir", None),
        SymlinkFile(bytes) => ("symlink_file", Some(bytes)),
        SymlinkSpecial => ("symlink_special", None),
        SymlinkExternal => ("symlink_external", None),
        Special => ("special", None),
    };
    let suffix = if kind == Dir { "/" } else { "" };
    let size = size.map_or_else(|| "-".into(), |n| n.to_string());
    format!("\n{label}\t{size}\t{}{suffix}", row_field(name))
}

/// A collection walk starts separately at each approved member. Never walk its parent.
pub(super) struct WalkScope<'a> {
    pub start: PathBuf,
    pub paths: Vec<&'a str>,
    pub collection: bool,
}
impl<'a> WalkScope<'a> {
    pub fn new(mount: &'a crate::Mount, path: &'a str) -> Result<Self, ToolError> {
        if mount.collection_root(path)? {
            return Ok(Self {
                start: mount.root_path().to_owned(),
                paths: mount.project_names().unwrap_or_default(),
                collection: true,
            });
        }
        let (ws, relative) = mount.target(path)?;
        let start = ws
            .root
            .resolve_existing(&relative)
            .map_err(crate::workspace::tool_error)?;
        Ok(Self {
            start,
            paths: vec![path],
            collection: false,
        })
    }
}
