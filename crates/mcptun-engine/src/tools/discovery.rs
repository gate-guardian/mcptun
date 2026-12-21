use std::borrow::Cow;
use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ignore::WalkBuilder;
use serde::Serialize;
use serde_json::{Value, json};

use crate::error::ToolError;
use crate::runtime::report::Report;
use crate::workspace::WorkspaceRoot;

pub(super) const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_SAMPLES: usize = 3;
const MAX_SAMPLE_BYTES: usize = 256;
pub(super) const COVERAGE_HEADER_BYTES: usize = 160 + MAX_SAMPLES * MAX_SAMPLE_BYTES;

// Keep filenames and diagnostics on one line, separate from the next instruction.
pub(super) fn row_field(s: &str) -> Cow<'_, str> {
    if s.contains(['\n', '\r', '\t']) {
        Cow::Owned(json!(s).to_string())
    } else {
        Cow::Borrowed(s)
    }
}

// Keep ordinary keys readable without losing the byte order of non-UTF-8 names.
pub(super) fn cursor_key(path: &Path) -> String {
    match path.to_str() {
        Some(s) if !s.starts_with('~') => s.to_owned(),
        _ => format!("~{}", URL_SAFE_NO_PAD.encode(path.as_os_str().as_bytes())),
    }
}

pub(super) fn cursor_path(key: &str) -> Result<PathBuf, ToolError> {
    let invalid = || ToolError::InvalidInput("invalid after cursor, pass next unchanged".into());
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

#[derive(Debug, Default, Serialize)]
pub(super) struct Unreadable {
    pub unreadable: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unreadable_samples: Vec<String>,
}

impl Unreadable {
    pub(super) fn walk_error(&mut self, root: &WorkspaceRoot, error: &ignore::Error) {
        let path = match error {
            ignore::Error::WithPath { path, .. } => Some(path.as_path()),
            _ => None,
        };
        self.record(root, path);
    }

    pub(super) fn record(&mut self, root: &WorkspaceRoot, path: Option<&Path>) {
        self.unreadable += 1;
        if self.unreadable_samples.len() < MAX_SAMPLES
            && let Some(path) = path.and_then(|p| p.strip_prefix(root.root()).ok())
            && let Some(path) = path.to_str()
            && !path.is_empty()
            && json!(path).to_string().len() <= MAX_SAMPLE_BYTES
        {
            self.unreadable_samples.push(path.to_owned());
        }
    }

    pub(super) fn render_samples(&self, text: &mut String) {
        if !self.unreadable_samples.is_empty() {
            text.push_str("\n# unreadable samples: ");
            text.push_str(&json!(self.unreadable_samples).to_string());
        }
    }
}

// Apply requested filters after ignore rules. WalkBuilder::overrides would re-include ignored files.
pub(super) fn workspace_walk(
    root: &Path,
    descend: impl Fn(&Path) -> bool + Send + Sync + 'static,
) -> WalkBuilder {
    let mut walk = WalkBuilder::new(root);
    walk.follow_links(false)
        .hidden(false)
        .require_git(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .sort_by_file_name(|a, b| a.cmp(b))
        .filter_entry(move |entry| {
            entry.file_name() != ".git"
                && (!entry.file_type().is_some_and(|ty| ty.is_dir()) || descend(entry.path()))
        });
    walk
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EntryKind {
    File,
    Dir,
    SymlinkDir,
    SymlinkFile,
    SymlinkSpecial,
    SymlinkExternal,
    Special,
}

impl EntryKind {
    pub(super) fn row(self, name: &str, size: Option<u64>) -> String {
        let label = match self {
            Self::File => "file",
            Self::Dir => "dir",
            Self::SymlinkDir => "symlink_dir",
            Self::SymlinkFile => "symlink_file",
            Self::SymlinkSpecial => "symlink_special",
            Self::SymlinkExternal => "symlink_external",
            Self::Special => "special",
        };
        let suffix = if self == Self::Dir { "/" } else { "" };
        let size = size.map_or_else(|| "-".into(), |n| n.to_string());
        format!("\n{label}\t{size}\t{}{suffix}", row_field(name))
    }
}
