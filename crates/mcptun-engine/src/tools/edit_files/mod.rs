mod tx;

use std::borrow::Cow;

use mcptun_protocol::Capabilities;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::WorkspaceEngine;
use crate::error::ToolError;
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};

/// How many times a patch hunk's `old_string` may occur.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpectedCount {
    /// Require exactly this many occurrences.
    Exactly(u64),
    /// Replace every occurrence (at least one must exist).
    All,
}

impl<'de> Deserialize<'de> for ExpectedCount {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            N(u64),
            S(String),
        }
        match Repr::deserialize(deserializer)? {
            Repr::N(n) if n >= 1 => Ok(Self::Exactly(n)),
            Repr::N(_) => Err(serde::de::Error::custom(
                "expected_replacements must be >= 1",
            )),
            Repr::S(s) if s == "all" => Ok(Self::All),
            Repr::S(_) => Err(serde::de::Error::custom(
                "expected_replacements must be a positive integer or \"all\"",
            )),
        }
    }
}

impl JsonSchema for ExpectedCount {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("ExpectedCount")
    }

    fn inline_schema() -> bool {
        true
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "anyOf": [
                { "type": "integer", "minimum": 1, "description": "Require exactly this many occurrences." },
                { "type": "string", "enum": ["all"], "description": "Replace every occurrence." }
            ]
        })
    }
}

/// 1-based inclusive line window used to scope where a hunk may match.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct LineRange {
    #[schemars(range(min = 1))]
    pub start_line: usize,
    #[schemars(range(min = 1))]
    pub end_line: usize,
}

/// One search/replace hunk inside a `patch` change.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PatchHunk {
    /// Exact text to find.
    pub old_string: String,
    /// Replacement text (may be empty to delete text).
    pub new_string: String,
    /// Occurrences required: a number, or "all" (default: exactly 1).
    #[serde(default)]
    pub expected_replacements: Option<ExpectedCount>,
    /// Optional 1-based inclusive line window the match must lie fully inside.
    #[serde(default)]
    pub line_range: Option<LineRange>,
}

/// One atomic file change inside an `edit_files` transaction.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum FileChange {
    /// Write full file content: creates the file (omit expected_sha256 or use "empty")
    /// or atomically overwrites an existing file (expected_sha256 = its current sha256).
    Write {
        path: String,
        content: String,
        /// Overwrite lock: current sha256 of the existing file; "empty" = file must not exist.
        #[serde(default)]
        expected_sha256: Option<String>,
    },
    /// Sequential old_string/new_string hunks applied in memory, then committed atomically.
    Patch {
        path: String,
        /// Current file sha256 from read output (required).
        expected_sha256: String,
        #[schemars(length(min = 1, max = 50))]
        edits: Vec<PatchHunk>,
    },
    /// Move/rename a file or directory (auto-creates destination parents).
    Move {
        from: String,
        to: String,
        /// Optional precondition on the moved file's sha256.
        #[serde(default)]
        expected_sha256: Option<String>,
        /// Required to overwrite an existing destination (its current sha256).
        #[serde(default)]
        to_sha256: Option<String>,
    },
    /// Delete a regular file (requires delete capability).
    Delete {
        path: String,
        /// Current file sha256 from read output (required).
        expected_sha256: String,
    },
}

/// `edit_files` arguments.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct EditFilesArgs {
    /// Ordered changes; every precondition is validated before anything is written,
    /// and each path may appear in at most one change.
    #[schemars(length(min = 1, max = 50))]
    pub changes: Vec<FileChange>,
    /// Validate and return diffs without writing anything (default false).
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MovedKind {
    File,
    Dir,
}

impl MovedKind {
    fn as_str(&self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "dir",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EditChangeOutput {
    Patch {
        path: String,
        edits_applied: usize,
        replacements: usize,
        new_sha256: String,
        diff: String,
        diff_truncated: bool,
    },
    Write {
        path: String,
        created: bool,
        bytes_written: usize,
        new_sha256: String,
        diff: String,
        diff_truncated: bool,
    },
    Move {
        from: String,
        to: String,
        moved: MovedKind,
        overwrote: bool,
        sha256: Option<String>,
    },
    Delete {
        path: String,
        size_bytes: usize,
        previous_sha256: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EditFilesOutput {
    pub dry_run: bool,
    pub changes: Vec<EditChangeOutput>,
}

fn description(caps: &Capabilities) -> String {
    match (caps.edit, caps.delete) {
        (true, true) => {
            "Apply ordered file changes (write|patch|move|delete) as one transaction: every precondition is validated before anything is written. write/patch/delete take expected_sha256 (\"empty\" = file must not exist); patch hunks use old_string/new_string with expected_replacements (default 1, or \"all\") and optional line_range; dry_run previews diffs without writing."
                .into()
        }
        (true, false) => {
            "Apply ordered file changes (write|patch|move; delete disabled) as one transaction: every precondition is validated before anything is written. write/patch take expected_sha256 (\"empty\" = file must not exist); patch hunks use old_string/new_string with expected_replacements (default 1, or \"all\") and optional line_range; dry_run previews diffs without writing."
                .into()
        }
        (false, true) => {
            "Delete workspace files (delete only; write/patch/move disabled without --allow-edit) as one transaction: every precondition is validated before anything is written. delete takes expected_sha256; dry_run previews diffs without writing."
                .into()
        }
        (false, false) => "Apply ordered file changes (disabled: workspace mounted read-only).".into(),
    }
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_sync(
        ToolMeta {
            name: "edit_files",
            capability: ToolCapability::Mutate,
            allow_in_job: true,
            description: ToolDescription::Dynamic(description),
            annotations: ToolAnnotations::Static(|| {
                json!({ "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false })
            }),
        },
        execute,
        render,
    );
}

pub(crate) fn execute(
    engine: &WorkspaceEngine,
    args: EditFilesArgs,
) -> Result<EditFilesOutput, ToolError> {
    let _guard = engine
        .edit_lock
        .lock()
        .map_err(|_| ToolError::Internal("edit transaction lock poisoned".into()))?;
    tx::edit_files(&engine.root, &engine.capabilities(), args)
}

pub(crate) fn render(out: &EditFilesOutput) -> String {
    let suffix = if out.dry_run { ", dry run" } else { "" };
    let mut text = format!("# edit_files ({} changes{suffix})", out.changes.len());
    for change in &out.changes {
        match change {
            EditChangeOutput::Patch {
                path,
                edits_applied,
                replacements,
                new_sha256,
                diff,
                diff_truncated,
            } => {
                let trunc = if *diff_truncated {
                    ", diff_truncated"
                } else {
                    ""
                };
                text.push_str(&format!(
                    "\n## patched {path} (edits: {edits_applied}, replacements: {replacements}, sha256: {new_sha256}{trunc})"
                ));
                if !diff.is_empty() {
                    text.push('\n');
                    text.push_str(diff);
                }
            }
            EditChangeOutput::Write {
                path,
                created,
                bytes_written,
                new_sha256,
                diff,
                diff_truncated,
            } => {
                let verb = if *created { "created" } else { "overwrote" };
                let trunc = if *diff_truncated {
                    ", diff_truncated"
                } else {
                    ""
                };
                text.push_str(&format!(
                    "\n## {verb} {path} ({bytes_written} bytes, sha256: {new_sha256}{trunc})"
                ));
                if !diff.is_empty() {
                    text.push('\n');
                    text.push_str(diff);
                }
            }
            EditChangeOutput::Move {
                from,
                to,
                moved,
                overwrote,
                sha256,
            } => {
                let mut line = format!("\n## moved {from} -> {to} ({}", moved.as_str());
                if *overwrote {
                    line.push_str(", overwrote");
                }
                if let Some(sha) = sha256 {
                    line.push_str(&format!(", sha256: {sha}"));
                }
                line.push(')');
                text.push_str(&line);
            }
            EditChangeOutput::Delete {
                path,
                size_bytes,
                previous_sha256,
            } => {
                text.push_str(&format!(
                    "\n## deleted {path} ({size_bytes} bytes, previous_sha256: {previous_sha256})"
                ));
            }
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    use mcptun_protocol::Capabilities;
    use sha2::{Digest, Sha256};
    use uuid::Uuid;

    use super::{
        EditChangeOutput, EditFilesArgs, EditFilesOutput, ExpectedCount, FileChange, LineRange,
        MovedKind, PatchHunk, execute, render,
    };
    use crate::WorkspaceEngine;
    use crate::error::ToolError;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-ef-{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sha(text: &str) -> String {
        hex::encode(Sha256::digest(text.as_bytes()))
    }

    #[test]
    fn edit_files_patch_hunks_range_and_git_block() {
        let ws = TempDir::new("patch");
        let src = "use a;\n\nfn main() {\n    old();\n}\n";
        fs::write(ws.0.join("lib.rs"), src).unwrap();
        fs::write(
            ws.0.join("dup.rs"),
            "fn a() { x(); }\nfn b() { x(); }\nfn c() { x(); }\n",
        )
        .unwrap();
        fs::create_dir_all(ws.0.join(".git")).unwrap();
        fs::write(ws.0.join(".git/config"), "[core]\n").unwrap();

        let rw = WorkspaceEngine::open(&ws.0, Capabilities::read_write()).unwrap();

        // Multi-hunk failure keeps file unchanged
        let fail = execute(
            &rw,
            EditFilesArgs {
                changes: vec![FileChange::Patch {
                    path: "lib.rs".into(),
                    expected_sha256: sha(src),
                    edits: vec![
                        PatchHunk {
                            old_string: "use a;".into(),
                            new_string: "use b;".into(),
                            expected_replacements: None,
                            line_range: None,
                        },
                        PatchHunk {
                            old_string: "missing();".into(),
                            new_string: "x();".into(),
                            expected_replacements: None,
                            line_range: None,
                        },
                    ],
                }],
                dry_run: false,
            },
        );
        assert!(matches!(fail, Err(ToolError::InvalidInput(_))));
        assert_eq!(fs::read_to_string(ws.0.join("lib.rs")).unwrap(), src);

        // Multi-hunk atomic success
        let ok = execute(
            &rw,
            EditFilesArgs {
                changes: vec![FileChange::Patch {
                    path: "lib.rs".into(),
                    expected_sha256: sha(src),
                    edits: vec![
                        PatchHunk {
                            old_string: "use a;".into(),
                            new_string: "use b;".into(),
                            expected_replacements: None,
                            line_range: None,
                        },
                        PatchHunk {
                            old_string: "old();".into(),
                            new_string: "new();".into(),
                            expected_replacements: None,
                            line_range: None,
                        },
                    ],
                }],
                dry_run: false,
            },
        )
        .unwrap();
        match &ok.changes[0] {
            EditChangeOutput::Patch {
                edits_applied,
                replacements,
                diff_truncated,
                diff,
                ..
            } => {
                assert_eq!(*edits_applied, 2);
                assert_eq!(*replacements, 2);
                assert!(!*diff_truncated);
                assert!(diff.contains("-use a;") && diff.contains("+use b;"));
            }
            other => panic!("expected Patch, got {other:?}"),
        }

        // Line range + expected_replacements "all"
        let dup_src = fs::read_to_string(ws.0.join("dup.rs")).unwrap();
        let scoped = execute(
            &rw,
            EditFilesArgs {
                changes: vec![FileChange::Patch {
                    path: "dup.rs".into(),
                    expected_sha256: sha(&dup_src),
                    edits: vec![PatchHunk {
                        old_string: "x()".into(),
                        new_string: "y()".into(),
                        expected_replacements: None,
                        line_range: Some(LineRange {
                            start_line: 2,
                            end_line: 2,
                        }),
                    }],
                }],
                dry_run: false,
            },
        )
        .unwrap();
        assert!(matches!(
            &scoped.changes[0],
            EditChangeOutput::Patch {
                replacements: 1,
                ..
            }
        ));

        let dup_src2 = fs::read_to_string(ws.0.join("dup.rs")).unwrap();
        let outside = execute(
            &rw,
            EditFilesArgs {
                changes: vec![FileChange::Patch {
                    path: "dup.rs".into(),
                    expected_sha256: sha(&dup_src2),
                    edits: vec![PatchHunk {
                        old_string: "x()".into(),
                        new_string: "z()".into(),
                        expected_replacements: None,
                        line_range: Some(LineRange {
                            start_line: 2,
                            end_line: 2,
                        }),
                    }],
                }],
                dry_run: false,
            },
        )
        .unwrap_err();
        assert!(outside.to_string().contains("2 occurrences exist outside"));

        let all = execute(
            &rw,
            EditFilesArgs {
                changes: vec![FileChange::Patch {
                    path: "dup.rs".into(),
                    expected_sha256: sha(&dup_src2),
                    edits: vec![PatchHunk {
                        old_string: "x()".into(),
                        new_string: "y()".into(),
                        expected_replacements: Some(ExpectedCount::All),
                        line_range: None,
                    }],
                }],
                dry_run: false,
            },
        )
        .unwrap();
        assert!(matches!(
            &all.changes[0],
            EditChangeOutput::Patch {
                replacements: 2,
                ..
            }
        ));

        let git_edit = execute(
            &rw,
            EditFilesArgs {
                changes: vec![FileChange::Patch {
                    path: ".git/config".into(),
                    expected_sha256: "deadbeef".into(),
                    edits: vec![PatchHunk {
                        old_string: "core".into(),
                        new_string: "bad".into(),
                        expected_replacements: None,
                        line_range: None,
                    }],
                }],
                dry_run: false,
            },
        );
        assert!(matches!(git_edit, Err(ToolError::PermissionDenied(_))));
    }

    #[test]
    fn edit_files_write_move_delete_dry_run_and_render() {
        let ws = TempDir::new("batch");
        let outside = TempDir::new("outside");
        fs::write(outside.0.join("ext.txt"), "ext").unwrap();
        symlink(outside.0.join("ext.txt"), ws.0.join("ext_link.txt")).unwrap();
        fs::write(ws.0.join("a.rs"), "fn a() {}\n").unwrap();
        fs::write(ws.0.join("b.rs"), "fn b() {}\n").unwrap();

        let rw = WorkspaceEngine::open(&ws.0, Capabilities::read_write()).unwrap();

        let dry = execute(
            &rw,
            EditFilesArgs {
                changes: vec![FileChange::Write {
                    path: "c.rs".into(),
                    content: "fn c() {}\n".into(),
                    expected_sha256: Some("empty".into()),
                }],
                dry_run: true,
            },
        )
        .unwrap();
        assert!(dry.dry_run);
        assert!(matches!(
            &dry.changes[0],
            EditChangeOutput::Write { created: true, .. }
        ));
        assert!(!ws.0.join("c.rs").exists());

        // Atomic cross-change precondition failure
        let atomic_fail = execute(
            &rw,
            EditFilesArgs {
                changes: vec![
                    FileChange::Patch {
                        path: "a.rs".into(),
                        expected_sha256: sha("fn a() {}\n"),
                        edits: vec![PatchHunk {
                            old_string: "fn a()".into(),
                            new_string: "fn alpha()".into(),
                            expected_replacements: None,
                            line_range: None,
                        }],
                    },
                    FileChange::Patch {
                        path: "b.rs".into(),
                        expected_sha256: "wrong".into(),
                        edits: vec![PatchHunk {
                            old_string: "fn b()".into(),
                            new_string: "fn beta()".into(),
                            expected_replacements: None,
                            line_range: None,
                        }],
                    },
                ],
                dry_run: false,
            },
        );
        assert!(matches!(atomic_fail, Err(ToolError::Conflict(_))));
        assert_eq!(
            fs::read_to_string(ws.0.join("a.rs")).unwrap(),
            "fn a() {}\n"
        );

        // Move + write + delete capability check
        let del_denied = execute(
            &rw,
            EditFilesArgs {
                changes: vec![FileChange::Delete {
                    path: "a.rs".into(),
                    expected_sha256: sha("fn a() {}\n"),
                }],
                dry_run: false,
            },
        );
        assert!(matches!(del_denied, Err(ToolError::PermissionDenied(_))));

        let rwd = WorkspaceEngine::open(&ws.0, Capabilities::read_edit_delete()).unwrap();
        let batch = execute(
            &rwd,
            EditFilesArgs {
                changes: vec![
                    FileChange::Move {
                        from: "a.rs".into(),
                        to: "renamed.rs".into(),
                        expected_sha256: Some(sha("fn a() {}\n")),
                        to_sha256: None,
                    },
                    FileChange::Delete {
                        path: "b.rs".into(),
                        expected_sha256: sha("fn b() {}\n"),
                    },
                ],
                dry_run: false,
            },
        )
        .unwrap();
        assert_eq!(batch.changes.len(), 2);
        assert!(matches!(
            &batch.changes[0],
            EditChangeOutput::Move {
                from,
                to,
                moved: MovedKind::File,
                overwrote: false,
                ..
            } if from == "a.rs" && to == "renamed.rs"
        ));
        assert!(matches!(
            &batch.changes[1],
            EditChangeOutput::Delete { size_bytes: 10, .. }
        ));

        let rendered = render(&EditFilesOutput {
            dry_run: false,
            changes: vec![
                EditChangeOutput::Patch {
                    path: "a.rs".into(),
                    edits_applied: 2,
                    replacements: 2,
                    new_sha256: "dead".into(),
                    diff: "--- a\n+++ b\n".into(),
                    diff_truncated: false,
                },
                EditChangeOutput::Write {
                    path: "n.rs".into(),
                    created: true,
                    bytes_written: 3,
                    new_sha256: "beef".into(),
                    diff: "+hi\n".into(),
                    diff_truncated: false,
                },
                EditChangeOutput::Move {
                    from: "a.rs".into(),
                    to: "b.rs".into(),
                    moved: MovedKind::File,
                    overwrote: true,
                    sha256: Some("cafe".into()),
                },
                EditChangeOutput::Delete {
                    path: "old.rs".into(),
                    size_bytes: 9,
                    previous_sha256: "f00d".into(),
                },
            ],
        });
        assert!(rendered.starts_with("# edit_files (4 changes)"));
        assert!(rendered.contains(
            "\n## patched a.rs (edits: 2, replacements: 2, sha256: dead)\n--- a\n+++ b\n"
        ));
        assert!(rendered.contains("\n## created n.rs (3 bytes, sha256: beef)\n+hi\n"));
        assert!(rendered.contains("\n## moved a.rs -> b.rs (file, overwrote, sha256: cafe)"));
        assert!(rendered.contains("\n## deleted old.rs (9 bytes, previous_sha256: f00d)"));
    }
}
