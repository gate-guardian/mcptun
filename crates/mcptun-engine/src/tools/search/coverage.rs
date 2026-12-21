use std::io::Read;
use std::path::Path;

use serde::Serialize;

use super::MAX_FILE_SEARCH_BYTES;
use crate::tools::discovery::Unreadable;
use crate::workspace::WorkspaceRoot;

pub(super) enum Skip {
    Binary,
    Oversized,
    Unreadable,
}

#[derive(Debug, Default, Serialize)]
pub(super) struct Skipped {
    binary: usize,
    oversized: usize,
    #[serde(flatten)]
    pub(super) errors: Unreadable,
}

impl Skipped {
    pub(super) fn is_empty(&self) -> bool {
        self.binary == 0 && self.oversized == 0 && self.errors.unreadable == 0
    }

    pub(super) fn record(&mut self, reason: Skip, root: &WorkspaceRoot, path: Option<&Path>) {
        match reason {
            Skip::Binary => self.binary += 1,
            Skip::Oversized => self.oversized += 1,
            Skip::Unreadable => self.errors.record(root, path),
        }
    }

    pub(super) fn render(&self, text: &mut String) {
        if self.is_empty() {
            return;
        }
        let counts = [
            (self.binary, "binary"),
            (self.oversized, "oversized"),
            (self.errors.unreadable, "unreadable"),
        ];
        let labels: Vec<_> = counts
            .into_iter()
            .filter(|(n, _)| *n != 0)
            .map(|(n, label)| format!("{n} {label}"))
            .collect();
        text.push_str("\n# skipped: ");
        text.push_str(&labels.join(", "));
        self.errors.render_samples(text);
    }
}

// Classify the same bytes we search, before a hit can consume any result budget.
pub(super) fn read_candidate(
    root: &WorkspaceRoot,
    path: &Path,
    bytes: &mut Vec<u8>,
) -> Result<(), Skip> {
    let file = root.open_file(path).map_err(|_| Skip::Unreadable)?;
    if file.metadata().map_err(|_| Skip::Unreadable)?.len() > MAX_FILE_SEARCH_BYTES {
        return Err(Skip::Oversized);
    }
    bytes.clear();
    let n = file
        .take(MAX_FILE_SEARCH_BYTES + 1)
        .read_to_end(bytes)
        .map_err(|_| Skip::Unreadable)?;
    if n as u64 > MAX_FILE_SEARCH_BYTES {
        return Err(Skip::Oversized);
    }
    // grep-searcher decodes BOM-marked UTF-16. Only a whole zero code unit is NUL.
    let binary = match bytes.as_slice() {
        [0xff, 0xfe, ..] | [0xfe, 0xff, ..] => bytes.as_chunks::<2>().0.contains(&[0, 0]),
        _ => bytes.contains(&0),
    };
    if binary {
        return Err(Skip::Binary);
    }
    Ok(())
}
