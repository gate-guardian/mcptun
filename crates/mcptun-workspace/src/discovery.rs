use crate::WorkspaceRoot;
use ignore::WalkBuilder;
use serde::Serialize;
use serde_json::json;
use std::{borrow::Cow, path::Path};
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_SAMPLES: usize = 3;
const MAX_SAMPLE_BYTES: usize = 256;
pub const COVERAGE_HEADER_BYTES: usize = 160 + MAX_SAMPLES * MAX_SAMPLE_BYTES;

// Keep filenames and diagnostics on one line, separate from the next instruction.
pub fn row_field(s: &str) -> Cow<'_, str> {
    if s.contains(['\n', '\r', '\t']) {
        Cow::Owned(json!(s).to_string())
    } else {
        Cow::Borrowed(s)
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Unreadable {
    pub unreadable: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unreadable_samples: Vec<String>,
}

impl Unreadable {
    pub(crate) fn walk_error(&mut self, root: &WorkspaceRoot, error: &ignore::Error) {
        let path = match error {
            ignore::Error::WithPath { path, .. } => Some(path.as_path()),
            _ => None,
        };
        self.record(root, path);
    }

    pub fn record(&mut self, root: &WorkspaceRoot, path: Option<&Path>) {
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

    pub fn render_samples(&self, text: &mut String) {
        if !self.unreadable_samples.is_empty() {
            text.push_str("\n# unreadable samples: ");
            text.push_str(&json!(self.unreadable_samples).to_string());
        }
    }
}

// Apply requested filters after ignore rules. WalkBuilder::overrides would re-include ignored files.
pub(crate) fn workspace_walk(
    root: &Path,
    descend: impl Fn(&Path) -> bool + Send + Sync + 'static,
) -> WalkBuilder {
    let mut walk = WalkBuilder::new(root);
    walk.parents(false)
        .follow_links(false)
        .hidden(false)
        .require_git(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .sort_by_file_name(|a, b| a.cmp(b))
        .filter_entry(move |entry| {
            entry.file_name().to_str().is_none_or(|name| {
                crate::policy::PathPolicy::decide(name, crate::policy::Operation::Search)
                    != crate::policy::Decision::Deny
            }) && (!entry.file_type().is_some_and(|ty| ty.is_dir()) || descend(entry.path()))
        });
    walk
}

use crate::WorkspaceError;
use ignore::overrides::{Override, OverrideBuilder};
use rustix::fs::FileType;
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File(u64),
    Dir,
    SymlinkDir,
    SymlinkFile(u64),
    SymlinkSpecial,
    SymlinkExternal,
    Special,
}

pub struct DirectoryPage {
    pub entries: Vec<(OsString, EntryKind)>,
    pub total: usize,
    pub available: usize,
}

pub fn list_directory(
    root: &WorkspaceRoot,
    dir: &Path,
    after: Option<&OsStr>,
    limit: usize,
) -> Result<DirectoryPage, WorkspaceError> {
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
    let entries = first
        .into_iter()
        .map(|(name, (kind, size))| {
            let kind = match kind {
                FileType::Directory => EntryKind::Dir,
                FileType::RegularFile => EntryKind::File(size),
                FileType::Symlink => symlink_kind(root, &dir.join(&name)),
                _ => EntryKind::Special,
            };
            (name, kind)
        })
        .collect();
    Ok(DirectoryPage {
        entries,
        total,
        available,
    })
}

fn symlink_kind(root: &WorkspaceRoot, path: &Path) -> EntryKind {
    let Some(target) = fs::canonicalize(path)
        .ok()
        .filter(|p| p.starts_with(root.root()))
    else {
        return EntryKind::SymlinkExternal;
    };
    match root.metadata(&target) {
        Ok(meta) if meta.is_dir() => EntryKind::SymlinkDir,
        Ok(meta) if meta.is_file() => EntryKind::SymlinkFile(meta.len()),
        _ => EntryKind::SymlinkSpecial,
    }
}

pub struct Globs {
    include: Vec<(usize, Override)>,
    exclude: Override,
}

impl Globs {
    pub fn compile(globs: &[String]) -> Result<Self, WorkspaceError> {
        let mut include = Vec::new();
        let mut exclude = OverrideBuilder::new("");
        for (i, glob) in globs.iter().enumerate() {
            let invalid = |err| WorkspaceError::InvalidInput(format!("invalid globs[{i}]: {err}"));
            if matches!(glob.trim_end(), "!" | "!/") {
                return Err(WorkspaceError::InvalidInput(format!(
                    "globs[{i}] needs a pattern after '!', e.g. '!target/'"
                )));
            }
            if glob.starts_with('!') {
                exclude.add(glob).map_err(invalid)?;
                continue;
            }
            let matcher = OverrideBuilder::new("")
                .add(glob)
                .map_err(invalid)?
                .build()
                .map_err(invalid)?;
            if matcher.is_empty() {
                return Err(WorkspaceError::InvalidInput(format!(
                    "globs[{i}] must be a nonempty glob, e.g. '*.rs'"
                )));
            }
            include.push((i, matcher));
        }
        let exclude = exclude
            .build()
            .map_err(|e| WorkspaceError::InvalidInput(format!("invalid exclusion globs: {e}")))?;
        Ok(Self { include, exclude })
    }

    pub(crate) fn descend(&self, start: &Path) -> impl Fn(&Path) -> bool + Send + Sync + use<> {
        let excluded = self.exclude.clone();
        let start = start.to_owned();
        move |dir| {
            dir.strip_prefix(&start).is_ok_and(|rel| {
                rel.as_os_str().is_empty() || !excluded.matched(rel, true).is_ignore()
            })
        }
    }

    pub(crate) fn matches(&self, path: &Path, is_dir: bool, hits: &mut Vec<usize>) -> bool {
        hits.clear();
        if self.exclude.matched(path, is_dir).is_ignore() {
            return false;
        }
        for (i, matcher) in &self.include {
            if matcher.matched(path, is_dir).is_whitelist() {
                hits.push(*i);
            }
        }
        self.include.is_empty() || !hits.is_empty()
    }
}

pub struct FileMatch {
    pub path: std::path::PathBuf,
    pub kind: EntryKind,
    pub hits: Vec<usize>,
}

pub struct FindQuery<'a> {
    pub globs: &'a Globs,
    pub start: &'a Path,
    pub after: Option<std::path::PathBuf>,
    pub collection: bool,
    pub max_depth: Option<usize>,
    pub include_ignored: bool,
}

impl Globs {
    pub fn initial_counts(&self, count: usize) -> Vec<Option<usize>> {
        if count <= 1 || self.include.is_empty() {
            return Vec::new();
        }
        let mut counts = vec![None; count];
        for (index, _) in &self.include {
            counts[*index] = Some(0);
        }
        counts
    }
}

impl FindQuery<'_> {
    pub fn walk(
        &self,
        root: &WorkspaceRoot,
        base: &Path,
        skipped: &mut Unreadable,
    ) -> Result<impl Iterator<Item = FileMatch>, WorkspaceError> {
        let mut hits = Vec::new();
        root.open_dir(base)?;
        let descend = self.globs.descend(self.start);
        let resume = self.after.clone();
        let mut walker_builder = workspace_walk(base, move |dir| {
            // A cursor on a directory still precedes all of its children in the sorted walk.
            resume
                .as_deref()
                .is_none_or(|key| dir >= key || key.starts_with(dir))
                && descend(dir)
        });
        if self.include_ignored {
            walker_builder
                .ignore(false)
                .git_ignore(false)
                .git_exclude(false);
        }
        walker_builder.max_depth(self.max_depth.map(|d| d - usize::from(self.collection)));

        Ok(walker_builder.build().filter_map(move |dent_res| {
            let dent = match dent_res {
                Ok(d) => d,
                Err(error) => {
                    skipped.walk_error(root, &error);
                    return None;
                }
            };
            if dent.depth() == 0 && !self.collection {
                return None;
            }
            let ft = dent.file_type()?;
            if !(ft.is_file() || ft.is_dir() || self.max_depth == Some(1) && ft.is_symlink()) {
                return None;
            }

            let path = dent.path();
            if self.after.as_deref().is_some_and(|key| path <= key)
                || !self
                    .globs
                    .matches(path.strip_prefix(self.start).ok()?, ft.is_dir(), &mut hits)
            {
                return None;
            }
            if ft.is_symlink() {
                return Some(FileMatch {
                    kind: symlink_kind(root, path),
                    path: dent.into_path(),
                    hits: std::mem::take(&mut hits),
                });
            }
            let meta = match root.metadata(path) {
                Ok(meta) if meta.file_type() == ft => meta,
                _ => {
                    skipped.record(root, Some(path));
                    return None;
                }
            };
            let kind = if ft.is_dir() {
                EntryKind::Dir
            } else {
                EntryKind::File(meta.len())
            };

            Some(FileMatch {
                path: dent.into_path(),
                kind,
                hits: std::mem::take(&mut hits),
            })
        }))
    }
}
