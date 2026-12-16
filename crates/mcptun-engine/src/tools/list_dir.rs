use std::fs;

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::WorkspaceEngine;
use crate::boundary::{WorkspaceRoot, ensure_directory};
use crate::error::ToolError;
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};

const DEFAULT_MAX_ENTRIES: usize = 200;
const HARD_MAX_ENTRIES: usize = 500;

fn default_dot() -> String {
    ".".to_string()
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ListDirArgs {
    /// Relative dir (default '.').
    #[serde(default = "default_dot")]
    pub path: String,
    /// Default 200.
    #[serde(default)]
    #[schemars(range(min = 1, max = 500))]
    pub max_entries: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryKind {
    File,
    Dir,
    SymlinkDir,
    SymlinkFile,
    SymlinkSpecial,
    SymlinkExternal,
    Special,
}

impl EntryKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "dir",
            Self::SymlinkDir => "symlink_dir",
            Self::SymlinkFile => "symlink_file",
            Self::SymlinkSpecial => "symlink_special",
            Self::SymlinkExternal => "symlink_external",
            Self::Special => "special",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ListDirEntry {
    pub name: String,
    pub kind: EntryKind,
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ListDirOutput {
    pub path: String,
    pub entries: Vec<ListDirEntry>,
    pub truncated: bool,
    pub total_seen: usize,
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_sync(
        ToolMeta {
            name: "list_dir",
            capability: ToolCapability::Read,
            allow_in_job: true,
            description: ToolDescription::Static("List entries in a workspace directory."),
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
    args: ListDirArgs,
) -> Result<ListDirOutput, ToolError> {
    list_dir(&engine.root, args)
}

pub(crate) fn list_dir(
    root: &WorkspaceRoot,
    args: ListDirArgs,
) -> Result<ListDirOutput, ToolError> {
    let max_entries = args
        .max_entries
        .unwrap_or(DEFAULT_MAX_ENTRIES)
        .clamp(1, HARD_MAX_ENTRIES);

    let dir_path = root.resolve_existing(&args.path)?;
    ensure_directory(&dir_path)?;

    let mut entries = Vec::new();
    for entry_res in fs::read_dir(&dir_path)? {
        let entry = entry_res?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let file_type = entry.file_type()?;
        let (kind, size_bytes): (EntryKind, Option<u64>) = if file_type.is_symlink() {
            // Check resolved target stays inside workspace root before reporting type
            let link_path = entry.path();
            let resolved_ok = fs::canonicalize(&link_path)
                .ok()
                .filter(|c| c.starts_with(root.root()));
            if let Some(target) = resolved_ok {
                let meta = fs::metadata(&target).ok();
                if meta.as_ref().is_some_and(fs::Metadata::is_dir) {
                    (EntryKind::SymlinkDir, None)
                } else if meta.as_ref().is_some_and(fs::Metadata::is_file) {
                    (EntryKind::SymlinkFile, Some(meta.map_or(0, |m| m.len())))
                } else {
                    (EntryKind::SymlinkSpecial, None)
                }
            } else {
                (EntryKind::SymlinkExternal, None)
            }
        } else if file_type.is_dir() {
            (EntryKind::Dir, None)
        } else if file_type.is_file() {
            let sz = entry.metadata().map_or(0, |m| m.len());
            (EntryKind::File, Some(sz))
        } else {
            (EntryKind::Special, None)
        };
        entries.push(ListDirEntry {
            name,
            kind,
            size_bytes,
        });
    }

    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let total_seen = entries.len();
    let truncated = total_seen > max_entries;
    entries.truncate(max_entries);

    Ok(ListDirOutput {
        path: root.display_rel(&dir_path),
        entries,
        truncated,
        total_seen,
    })
}

pub(crate) fn render(out: &ListDirOutput) -> String {
    let trunc = if out.truncated { ", truncated" } else { "" };
    let mut text = format!(
        "# {} ({}/{} entries{trunc})",
        out.path,
        out.entries.len(),
        out.total_seen
    );
    for entry in &out.entries {
        let kind = entry.kind.as_str();
        let size_str = if entry.kind == EntryKind::Dir {
            "-".to_string()
        } else {
            entry
                .size_bytes
                .map_or_else(|| "-".to_string(), |s| s.to_string())
        };
        let suffix = if entry.kind == EntryKind::Dir {
            "/"
        } else {
            ""
        };
        text.push_str(&format!("\n{kind}\t{size_str}\t{}{suffix}", entry.name));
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

    use super::{EntryKind, ListDirArgs, ListDirEntry, ListDirOutput, execute, render};
    use crate::WorkspaceEngine;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-ld-{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn list_dir_collects_entries_symlinks_and_renders() {
        let ws = TempDir::new("ws");
        let outside = TempDir::new("out");
        fs::write(outside.0.join("secret.txt"), "x").unwrap();
        fs::create_dir_all(ws.0.join("src")).unwrap();
        fs::write(ws.0.join("Cargo.toml"), "[workspace]\n").unwrap();
        fs::write(ws.0.join(".gitignore"), "target/\n").unwrap();
        symlink(ws.0.join("Cargo.toml"), ws.0.join("link.toml")).unwrap();
        symlink(outside.0.join("secret.txt"), ws.0.join("escape.txt")).unwrap();

        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();
        let out = execute(
            &engine,
            ListDirArgs {
                path: ".".into(),
                max_entries: None,
            },
        )
        .unwrap();
        assert!(!out.truncated);
        let src_entry = out.entries.iter().find(|e| e.name == "src").unwrap();
        assert_eq!(src_entry.kind, EntryKind::Dir);
        assert!(src_entry.size_bytes.is_none());

        let gitignore_entry = out.entries.iter().find(|e| e.name == ".gitignore").unwrap();
        assert_eq!(gitignore_entry.kind, EntryKind::File);
        assert!(gitignore_entry.size_bytes.is_some());

        let int_link = out.entries.iter().find(|e| e.name == "link.toml").unwrap();
        assert_eq!(int_link.kind, EntryKind::SymlinkFile);
        let ext_link = out.entries.iter().find(|e| e.name == "escape.txt").unwrap();
        assert_eq!(ext_link.kind, EntryKind::SymlinkExternal);

        let limited = execute(
            &engine,
            ListDirArgs {
                path: ".".into(),
                max_entries: Some(2),
            },
        )
        .unwrap();
        assert!(limited.truncated);
        assert_eq!(limited.entries.len(), 2);
        assert_eq!(limited.total_seen, out.total_seen);

        let rendered = render(&ListDirOutput {
            path: ".".into(),
            entries: vec![
                ListDirEntry {
                    name: "src".into(),
                    kind: EntryKind::Dir,
                    size_bytes: None,
                },
                ListDirEntry {
                    name: "Cargo.toml".into(),
                    kind: EntryKind::File,
                    size_bytes: Some(42),
                },
            ],
            truncated: false,
            total_seen: 2,
        });
        assert_eq!(
            rendered,
            "# . (2/2 entries)\ndir\t-\tsrc/\nfile\t42\tCargo.toml"
        );
    }
}
