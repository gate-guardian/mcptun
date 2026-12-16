use std::fs;

use ignore::WalkBuilder;
use ignore::overrides::OverrideBuilder;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::WorkspaceEngine;
use crate::boundary::{WorkspaceRoot, ensure_directory};
use crate::error::ToolError;
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};

const DEFAULT_FIND_RESULTS: usize = 200;
const HARD_FIND_RESULTS: usize = 1000;
const MAX_FIND_OUTPUT_BYTES: usize = 64 * 1024;
const HARD_MAX_DEPTH: usize = 20;

fn default_dot() -> String {
    ".".to_string()
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct FindFilesArgs {
    /// Relative start dir (default '.').
    #[serde(default = "default_dot")]
    pub path: String,
    /// Gitignore-style glob.
    #[serde(default)]
    pub glob: Option<String>,
    #[serde(default)]
    #[schemars(range(min = 1, max = 20))]
    pub max_depth: Option<usize>,
    /// Default true when max_depth set without glob.
    #[serde(default)]
    pub include_dirs: Option<bool>,
    /// Default 200.
    #[serde(default)]
    #[schemars(range(min = 1, max = 1000))]
    pub max_results: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FindKind {
    File,
    Dir,
}

impl FindKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "dir",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FindFileEntry {
    pub path: String,
    pub kind: FindKind,
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FindFilesOutput {
    pub path: String,
    pub entries: Vec<FindFileEntry>,
    pub truncated: bool,
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_sync(
        ToolMeta {
            name: "find_files",
            capability: ToolCapability::Read,
            allow_in_job: true,
            description: ToolDescription::Static(
                "Recursively find workspace files/dirs (respects .gitignore).",
            ),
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
    args: FindFilesArgs,
) -> Result<FindFilesOutput, ToolError> {
    find_files(&engine.root, args)
}

pub(crate) fn find_files(
    root: &WorkspaceRoot,
    args: FindFilesArgs,
) -> Result<FindFilesOutput, ToolError> {
    let max_depth = match args.max_depth {
        Some(0) => {
            return Err(ToolError::InvalidInput("max_depth must be >= 1".into()));
        }
        Some(d) => Some(d.clamp(1, HARD_MAX_DEPTH)),
        None => None,
    };

    let max_results = args
        .max_results
        .unwrap_or(DEFAULT_FIND_RESULTS)
        .clamp(1, HARD_FIND_RESULTS);

    let start_dir = root.resolve_existing(&args.path)?;
    ensure_directory(&start_dir)?;

    let glob_opt = args
        .glob
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let include_dirs = args
        .include_dirs
        .unwrap_or(args.max_depth.is_some() && glob_opt.is_none());

    let mut walker_builder = WalkBuilder::new(&start_dir);
    walker_builder
        .follow_links(false)
        .hidden(false)
        .require_git(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .sort_by_file_name(|a, b| a.cmp(b))
        .filter_entry(|entry| entry.file_name() != ".git");

    if let Some(depth) = max_depth {
        walker_builder.max_depth(Some(depth));
    }

    let dir_override_matcher = if let Some(glob_pat) = glob_opt {
        let mut overrides = OverrideBuilder::new(&start_dir);
        overrides
            .add(glob_pat)
            .map_err(|e| ToolError::InvalidInput(format!("invalid glob '{glob_pat}': {e}")))?;
        let built = overrides
            .build()
            .map_err(|e| ToolError::InvalidInput(format!("invalid glob '{glob_pat}': {e}")))?;
        walker_builder.overrides(built);

        let mut dir_overrides = OverrideBuilder::new(&start_dir);
        dir_overrides
            .add(glob_pat)
            .map_err(|e| ToolError::InvalidInput(format!("invalid glob '{glob_pat}': {e}")))?;
        Some(
            dir_overrides
                .build()
                .map_err(|e| ToolError::InvalidInput(format!("invalid glob '{glob_pat}': {e}")))?,
        )
    } else {
        None
    };

    let mut entries = Vec::new();
    let mut output_bytes = 0usize;
    let mut truncated = false;

    for dent_res in walker_builder.build() {
        let dent = match dent_res {
            Ok(d) => d,
            Err(_) => continue,
        };
        if dent.depth() == 0 {
            continue;
        }
        let Some(ft) = dent.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if !ft.is_file() && !(include_dirs && ft.is_dir()) {
            continue;
        }

        let path = dent.path();
        let Ok(canonical) = fs::canonicalize(path) else {
            continue;
        };
        if !canonical.starts_with(root.root()) {
            continue;
        }

        if ft.is_dir()
            && let Some(matcher) = &dir_override_matcher
        {
            let rel_from_start = canonical.strip_prefix(&start_dir).unwrap_or(path);
            if !matcher.matched(rel_from_start, true).is_whitelist() {
                continue;
            }
        }

        let (kind, size_bytes) = if ft.is_dir() {
            (FindKind::Dir, None)
        } else {
            let sz = dent.metadata().map_or(0, |m| m.len());
            (FindKind::File, Some(sz))
        };

        let rel_display = root.display_rel(&canonical);
        let approx_len = rel_display.len() + 48;
        if entries.len() >= max_results
            || (!entries.is_empty() && output_bytes + approx_len > MAX_FIND_OUTPUT_BYTES)
        {
            truncated = true;
            break;
        }

        output_bytes += approx_len;
        entries.push(FindFileEntry {
            path: rel_display,
            kind,
            size_bytes,
        });
    }

    Ok(FindFilesOutput {
        path: root.display_rel(&start_dir),
        entries,
        truncated,
    })
}

pub(crate) fn render(out: &FindFilesOutput) -> String {
    let trunc = if out.truncated { ", truncated" } else { "" };
    let mut text = format!("# {} ({} entries{trunc})", out.path, out.entries.len());
    for entry in &out.entries {
        let kind = entry.kind.as_str();
        let size_str = if entry.kind == FindKind::Dir {
            "-".to_string()
        } else {
            entry
                .size_bytes
                .map_or_else(|| "-".to_string(), |s| s.to_string())
        };
        let suffix = if entry.kind == FindKind::Dir { "/" } else { "" };
        text.push_str(&format!("\n{kind}\t{size_str}\t{}{suffix}", entry.path));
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

    use super::{FindFileEntry, FindFilesArgs, FindFilesOutput, FindKind, execute, render};
    use crate::WorkspaceEngine;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-ff-{prefix}-{}", Uuid::new_v4()));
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
    fn find_files_respects_gitignore_depth_glob_limits_symlinks_and_renders() {
        let ws = TempDir::new("find");
        let outside = TempDir::new("find-outside");
        fs::write(outside.0.join("secret.rs"), "fn secret() {}").unwrap();

        fs::write(ws.0.join(".gitignore"), "target/\n*.log\n").unwrap();
        fs::create_dir_all(ws.0.join(".git")).unwrap();
        fs::write(ws.0.join(".git/config"), "[core]\n").unwrap();
        fs::create_dir_all(ws.0.join("target/debug")).unwrap();
        fs::write(ws.0.join("target/debug/out.rs"), "ignored").unwrap();
        fs::write(ws.0.join("debug.log"), "ignored").unwrap();
        fs::create_dir_all(ws.0.join("crates/a/src")).unwrap();
        fs::write(ws.0.join("crates/a/Cargo.toml"), "[package]\nname=\"a\"\n").unwrap();
        fs::write(ws.0.join("crates/a/src/lib.rs"), "pub fn a() {}\n").unwrap();
        fs::write(ws.0.join("Cargo.toml"), "[workspace]\n").unwrap();
        symlink(outside.0.join("secret.rs"), ws.0.join("leak.rs")).unwrap();

        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();

        let all = execute(
            &engine,
            FindFilesArgs {
                path: ".".into(),
                glob: None,
                max_depth: None,
                include_dirs: None,
                max_results: None,
            },
        )
        .unwrap();
        let all_paths: Vec<&str> = all.entries.iter().map(|e| e.path.as_str()).collect();
        assert!(all_paths.contains(&"Cargo.toml"));
        assert!(all_paths.contains(&"crates/a/Cargo.toml"));
        assert!(all_paths.contains(&"crates/a/src/lib.rs"));
        assert!(!all_paths.iter().any(|p| p.contains("target")));
        assert!(
            !all_paths
                .iter()
                .any(|p| *p == ".git" || p.starts_with(".git/"))
        );
        assert!(!all_paths.iter().any(|p| p.contains("debug.log")));
        assert!(!all_paths.iter().any(|p| p.contains("leak.rs")));

        let depth1 = execute(
            &engine,
            FindFilesArgs {
                path: ".".into(),
                glob: None,
                max_depth: Some(1),
                include_dirs: None,
                max_results: None,
            },
        )
        .unwrap();
        let dir_ent = depth1.entries.iter().find(|e| e.path == "crates").unwrap();
        assert_eq!(dir_ent.kind, FindKind::Dir);
        assert!(dir_ent.size_bytes.is_none());
        let file_ent = depth1
            .entries
            .iter()
            .find(|e| e.path == "Cargo.toml")
            .unwrap();
        assert_eq!(file_ent.kind, FindKind::File);
        assert!(file_ent.size_bytes.is_some());
        assert!(
            !depth1
                .entries
                .iter()
                .any(|e| e.path == "crates/a/Cargo.toml")
        );

        let gl = execute(
            &engine,
            FindFilesArgs {
                path: ".".into(),
                glob: Some("*.rs".into()),
                max_depth: None,
                include_dirs: None,
                max_results: None,
            },
        )
        .unwrap();
        let gl_paths: Vec<&str> = gl.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(gl_paths, vec!["crates/a/src/lib.rs"]);

        let lim = execute(
            &engine,
            FindFilesArgs {
                path: ".".into(),
                glob: None,
                max_depth: None,
                include_dirs: None,
                max_results: Some(2),
            },
        )
        .unwrap();
        assert_eq!(lim.entries.len(), 2);
        assert!(lim.truncated);

        let rendered = render(&FindFilesOutput {
            path: ".".into(),
            entries: vec![
                FindFileEntry {
                    path: "crates".into(),
                    kind: FindKind::Dir,
                    size_bytes: None,
                },
                FindFileEntry {
                    path: "Cargo.toml".into(),
                    kind: FindKind::File,
                    size_bytes: Some(120),
                },
            ],
            truncated: false,
        });
        assert_eq!(
            rendered,
            "# . (2 entries)\ndir\t-\tcrates/\nfile\t120\tCargo.toml"
        );
    }
}
