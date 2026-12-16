//! `project_context`: one-call session orientation — manifests, README head,
//! git facts, and top-level layout.

use std::fs;
use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::WorkspaceEngine;
use crate::boundary::WorkspaceRoot;
use crate::error::ToolError;
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};

const README_HEAD_BYTES: usize = 4 * 1024;
const MAX_TOP_ENTRIES: usize = 40;

const MANIFEST_NAMES: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lockb",
    "deno.json",
    "deno.jsonc",
    "pyproject.toml",
    "requirements.txt",
    "setup.py",
    "Pipfile",
    "poetry.lock",
    "go.mod",
    "go.sum",
    "Makefile",
    "justfile",
    "CMakeLists.txt",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "mix.exs",
    "Gemfile",
    "composer.json",
    "flake.nix",
    "Dockerfile",
    "docker-compose.yml",
    "compose.yml",
    ".tool-versions",
    "rust-toolchain.toml",
    ".nvmrc",
    "AGENTS.md",
    "CLAUDE.md",
];

const README_CANDIDATES: &[&str] = &[
    "AGENTS.md",
    "CLAUDE.md",
    "README.md",
    "README.rst",
    "README.txt",
    "README",
    "readme.md",
    "Readme.md",
];

/// `project_context` takes no arguments.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProjectContextArgs {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReadmeHead {
    pub path: String,
    pub head_bytes: usize,
    pub truncated: bool,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GitFacts {
    pub is_repo: bool,
    pub is_worktree_link: bool,
    pub branch: Option<String>,
    pub detached: bool,
    pub remote: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProjectContextOutput {
    pub manifests: Vec<String>,
    pub top_dirs: Vec<String>,
    pub readme: Option<ReadmeHead>,
    pub git: GitFacts,
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_sync(
        ToolMeta {
            name: "project_context",
            capability: ToolCapability::Read,
            allow_in_job: true,
            description: ToolDescription::Static(
                "One-call orientation for a fresh session: detected manifests, README/AGENTS head, git branch+remote, top-level directory layout.",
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
    _args: ProjectContextArgs,
) -> Result<ProjectContextOutput, ToolError> {
    project_context(&engine.root)
}

pub(crate) fn project_context(root: &WorkspaceRoot) -> Result<ProjectContextOutput, ToolError> {
    let root_path = root.root();

    let mut manifests: Vec<String> = Vec::new();
    let mut dirs: Vec<String> = Vec::new();
    if let Ok(entries) = fs::read_dir(root_path) {
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() && !ft.is_symlink() {
                if name != ".git" && dirs.len() < MAX_TOP_ENTRIES {
                    dirs.push(name);
                }
            } else if ft.is_file() && MANIFEST_NAMES.contains(&name.as_str()) {
                manifests.push(name);
            }
        }
    }

    // README/AGENTS head.
    let mut readme: Option<ReadmeHead> = None;
    for name in README_CANDIDATES {
        let p = root_path.join(name);
        if p.is_file()
            && let Ok(mut f) = fs::File::open(&p)
        {
            use std::io::Read;
            let mut buf = vec![0u8; README_HEAD_BYTES];
            let n = f.read(&mut buf).unwrap_or(0);
            buf.truncate(n);
            readme = Some(ReadmeHead {
                path: (*name).to_string(),
                head_bytes: n,
                truncated: n == README_HEAD_BYTES,
                content: String::from_utf8_lossy(&buf).into_owned(),
            });
            break;
        }
    }

    // Git facts read straight from .git (no subprocess).
    let git = git_facts(root_path);

    Ok(ProjectContextOutput {
        manifests,
        top_dirs: dirs,
        readme,
        git,
    })
}

pub(crate) fn render(out: &ProjectContextOutput) -> String {
    let mut text = String::from("# project_context");
    if out.git.is_repo {
        let branch = out.git.branch.as_deref().unwrap_or("?");
        text.push_str(&format!(" git:{branch}"));
    }
    text.push_str(&format!(
        "\nmanifests ({}): {}",
        out.manifests.len(),
        out.manifests.join(", ")
    ));
    if let Some(r) = &out.readme {
        text.push_str(&format!("\n## {} (head)\n{}", r.path, r.content));
    }
    text.push_str("\n## dirs\n");
    for d in &out.top_dirs {
        text.push_str(d);
        text.push('\n');
    }
    text
}

fn git_facts(root: &Path) -> GitFacts {
    let dot_git = root.join(".git");
    let (git_dir, is_worktree) = if dot_git.is_dir() {
        (dot_git, false)
    } else if let Ok(content) = fs::read_to_string(&dot_git)
        && let Some(target) = content.trim().strip_prefix("gitdir: ")
    {
        let p = PathBuf::from(target);
        let p = if p.is_absolute() { p } else { root.join(p) };
        (p, true)
    } else {
        return GitFacts {
            is_repo: false,
            is_worktree_link: false,
            branch: None,
            detached: false,
            remote: None,
        };
    };

    let head = fs::read_to_string(git_dir.join("HEAD")).ok();
    let (branch, detached) = match head.as_deref().map(str::trim) {
        Some(h) if h.starts_with("ref: refs/heads/") => (
            Some(h.trim_start_matches("ref: refs/heads/").to_string()),
            false,
        ),
        Some(h) => (Some(h.chars().take(12).collect()), true),
        None => (None, false),
    };

    // remote.origin.url from .git/config (worktrees share commondir config).
    let config_dir = fs::read_to_string(git_dir.join("commondir"))
        .ok()
        .map(|c| git_dir.join(c.trim()))
        .unwrap_or_else(|| git_dir.clone());
    let remote = fs::read_to_string(config_dir.join("config"))
        .ok()
        .and_then(|c| extract_remote_url(&c));

    GitFacts {
        is_repo: true,
        is_worktree_link: is_worktree,
        branch,
        detached,
        remote,
    }
}

fn extract_remote_url(config: &str) -> Option<String> {
    let mut in_remote_origin = false;
    for line in config.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_remote_origin = t == "[remote \"origin\"]";
            continue;
        }
        if in_remote_origin && let Some(v) = t.strip_prefix("url") {
            return Some(v.trim_start_matches([' ', '=']).trim().to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use mcptun_protocol::Capabilities;
    use uuid::Uuid;

    use super::{ProjectContextArgs, execute, render};
    use crate::WorkspaceEngine;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-ctx-{prefix}-{}", Uuid::new_v4()));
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
    fn project_context_collects_manifests_git_and_renders() {
        let ws = TempDir::new("ctx");
        fs::write(ws.0.join("Cargo.toml"), "[package]\nname='x'\n").unwrap();
        fs::write(ws.0.join("README.md"), "# Hello\nworld\n").unwrap();
        fs::create_dir_all(ws.0.join("src")).unwrap();
        fs::create_dir_all(ws.0.join(".git")).unwrap();
        fs::write(ws.0.join(".git/HEAD"), "ref: refs/heads/dev\n").unwrap();
        fs::write(
            ws.0.join(".git/config"),
            "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = git@example.com:x/y.git\n",
        )
        .unwrap();

        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();
        let out = execute(&engine, ProjectContextArgs {}).unwrap();
        assert!(out.manifests.iter().any(|m| m == "Cargo.toml"));
        assert!(out.git.is_repo);
        assert_eq!(out.git.branch.as_deref(), Some("dev"));
        assert_eq!(out.git.remote.as_deref(), Some("git@example.com:x/y.git"));
        assert!(out.top_dirs.iter().any(|d| d == "src"));
        assert!(out.readme.as_ref().unwrap().content.contains("# Hello"));

        let rendered = render(&out);
        assert!(rendered.starts_with("# project_context git:dev\nmanifests (1): Cargo.toml"));
        assert!(rendered.contains("## README.md (head)\n# Hello\nworld\n"));
        assert!(rendered.contains("## dirs\nsrc\n"));
    }
}
