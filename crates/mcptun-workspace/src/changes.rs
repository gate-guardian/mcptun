use crate::{FileVersion, WorkspaceError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::num::NonZeroUsize;

pub mod preflight;
mod replace;

pub struct ChangeSet {
    pub writes: Vec<Write>,
    pub edits: Vec<Edit>,
    pub moves: Vec<Move>,
    pub deletes: Vec<Delete>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Write {
    pub path: String,
    pub content: String,
    /// Omit to create. To overwrite, pass the version from read_files.
    pub version: Option<FileVersion>,
}

fn one() -> NonZeroUsize {
    NonZeroUsize::MIN
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Replacement {
    /// Exact text in the original file. Include enough context for a unique match.
    #[schemars(length(min = 1))]
    pub old_string: String,
    pub new_string: String,
    /// Require exactly this many matches and replace them all.
    #[serde(default = "one")]
    pub expected_count: NonZeroUsize,
    /// Inclusive [first, last] line numbers in the original. Requires version.
    pub line_range: Option<[NonZeroUsize; 2]>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Edit {
    pub path: String,
    pub version: Option<FileVersion>,
    /// Non-overlapping replacements, all matched before any substitution.
    #[schemars(length(min = 1, max = 50))]
    pub replacements: Vec<Replacement>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Move {
    /// File or directory. To edit and move, use the original path in both groups.
    pub from: String,
    /// Must not exist.
    pub to: String,
    /// Optional for a file. When editing too, supply the version on the edit only.
    pub version: Option<FileVersion>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Delete {
    pub path: String,
    /// Required file version from read_files.
    pub version: FileVersion,
}

const MAX_DIAGNOSTICS: usize = 32;
const MAX_DIAGNOSTIC_BYTES: usize = 8192;

#[derive(Default)]
pub struct Diagnostics {
    pub first: Option<WorkspaceError>,
    pub shown: Vec<(String, WorkspaceError)>,
    pub omitted: usize,
    pub first_omitted: Option<String>,
    pub last_omitted: Option<String>,
    pub unchecked: Vec<String>,
    bytes: usize,
}

impl Diagnostics {
    pub fn count(&self) -> usize {
        self.shown.len() + self.omitted
    }

    pub fn invalid(&mut self, input: impl Into<String>, message: impl Into<String>) {
        self.push(input, WorkspaceError::InvalidInput(message.into()));
    }

    pub fn unchecked(&mut self, input: String, reason: &str) {
        self.unchecked.push(input.clone());
        self.invalid(input, reason);
    }

    fn push(&mut self, input: impl Into<String>, error: WorkspaceError) {
        let input = input.into();
        let size = input.len() + error.message_len() + 3;
        if self.shown.len() >= MAX_DIAGNOSTICS || self.bytes + size > MAX_DIAGNOSTIC_BYTES {
            if self.count() == 0 {
                self.first = Some(error.with_message(String::new()));
            }
            self.omitted += 1;
            self.first_omitted.get_or_insert_with(|| input.clone());
            self.last_omitted = Some(input);
            return;
        }
        self.bytes += size;
        self.shown.push((input, error));
    }
}
