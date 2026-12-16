//! `worktrees`: list/create linked git worktrees, same hardened `git`
//! environment as the git tool. `create` requires the edit capability.

use std::process::Stdio;

use mcptun_protocol::Capabilities;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::WorkspaceEngine;
use crate::boundary::WorkspaceRoot;
use crate::error::ToolError;
use crate::exec::build_sanitized_path;
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};

/// `worktrees` action union.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum WorktreesArgs {
    /// List linked worktrees (path, head, branch).
    List,
    /// Create `to` as a new worktree inside the workspace. `ref` picks the start revision (default HEAD); `new_branch` creates a branch for it.
    Create {
        /// Workspace-relative destination directory (must not exist yet).
        to: String,
        #[serde(rename = "ref", default)]
        rev: Option<String>,
        #[serde(default)]
        new_branch: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorktreeEntry {
    pub path: String,
    pub head: Option<String>,
    pub branch: Option<String>,
    pub detached: bool,
    pub bare: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WorktreesOutput {
    List {
        worktrees: Vec<WorktreeEntry>,
    },
    Created {
        created: String,
        branch: Option<String>,
        rev: String,
        stdout: String,
    },
}

fn description(caps: &Capabilities) -> String {
    if caps.edit {
        "Git worktree management: \"list\" linked worktrees; \"create\" adds one rooted inside the workspace."
            .into()
    } else {
        "Git worktree management: \"list\" linked worktrees (\"create\" disabled without --allow-edit)."
            .into()
    }
}

fn annotations(caps: &Capabilities) -> Value {
    json!({
        "readOnlyHint": !caps.edit,
        "destructiveHint": false,
        "idempotentHint": !caps.edit
    })
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_sync(
        ToolMeta {
            name: "worktrees",
            capability: ToolCapability::Mutate,
            allow_in_job: true,
            description: ToolDescription::Dynamic(description),
            annotations: ToolAnnotations::Dynamic(annotations),
        },
        execute,
        render,
    );
}

pub(crate) fn execute(
    engine: &WorkspaceEngine,
    args: WorktreesArgs,
) -> Result<WorktreesOutput, ToolError> {
    worktrees(&engine.root, &engine.capabilities(), args)
}

pub(crate) fn worktrees(
    root: &WorkspaceRoot,
    caps: &Capabilities,
    args: WorktreesArgs,
) -> Result<WorktreesOutput, ToolError> {
    let root_path = root.root();
    if !root_path.join(".git").exists() {
        return Err(ToolError::InvalidInput(
            "workspace is not a git repository (no .git)".into(),
        ));
    }
    match args {
        WorktreesArgs::List => list(root_path),
        WorktreesArgs::Create {
            to,
            rev,
            new_branch,
        } => create(root, root_path, caps, &to, rev, new_branch),
    }
}

pub(crate) fn render(out: &WorktreesOutput) -> String {
    match out {
        WorktreesOutput::List { worktrees } => {
            let mut text = String::from("# worktrees\n");
            for w in worktrees {
                text.push_str(&format!(
                    "{}{}{}\n",
                    w.path,
                    w.branch
                        .as_deref()
                        .map(|b| format!(" [{b}]"))
                        .unwrap_or_default(),
                    if w.detached { " (detached)" } else { "" }
                ));
            }
            text
        }
        WorktreesOutput::Created { created, .. } => {
            format!("# worktree created\n{created}")
        }
    }
}

fn git_cmd(root: &std::path::Path) -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    cmd.current_dir(root)
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-c")
        .arg("credential.helper=")
        .env_clear()
        .env("PATH", build_sanitized_path())
        .env("HOME", "/nonexistent")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn run(cmd: &mut std::process::Command) -> Result<(String, String, Option<i32>), ToolError> {
    let out = cmd.output().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ToolError::Internal("git not found on the sanitized PATH".into())
        } else {
            ToolError::Io(e)
        }
    })?;
    Ok((
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code(),
    ))
}

fn list(root: &std::path::Path) -> Result<WorktreesOutput, ToolError> {
    let mut cmd = git_cmd(root);
    cmd.args(["worktree", "list", "--porcelain", "-z"]);
    let (stdout, stderr, code) = run(&mut cmd)?;
    if code != Some(0) {
        return Err(ToolError::Internal(format!(
            "git worktree list failed: {}",
            stderr.trim()
        )));
    }
    // Records are blocks of `key value` lines separated by blank lines.
    let mut trees = Vec::new();
    let mut cur: Option<WorktreeEntry> = None;
    for line in stdout.replace('\0', "\n").lines() {
        if line.is_empty() {
            if let Some(entry) = cur.take() {
                trees.push(entry);
            }
            continue;
        }
        let entry = cur.get_or_insert_with(|| WorktreeEntry {
            path: String::new(),
            head: None,
            branch: None,
            detached: false,
            bare: false,
        });
        if let Some(v) = line.strip_prefix("worktree ") {
            entry.path = v.to_string();
        } else if let Some(v) = line.strip_prefix("HEAD ") {
            entry.head = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("branch ") {
            entry.branch = Some(v.strip_prefix("refs/heads/").unwrap_or(v).to_string());
        } else if line == "detached" {
            entry.detached = true;
        } else if line == "bare" {
            entry.bare = true;
        }
    }
    if let Some(entry) = cur {
        trees.push(entry);
    }
    Ok(WorktreesOutput::List { worktrees: trees })
}

fn create(
    root: &WorkspaceRoot,
    root_path: &std::path::Path,
    caps: &Capabilities,
    to: &str,
    rev: Option<String>,
    new_branch: Option<String>,
) -> Result<WorktreesOutput, ToolError> {
    if !caps.edit {
        return Err(ToolError::PermissionDenied(
            "worktree creation needs the edit capability (workspace is read-only)".into(),
        ));
    }
    // Destination must be a fresh path inside the workspace boundary.
    let dest = root.resolve_for_write(to)?.target_path;
    if dest.exists() {
        return Err(ToolError::Conflict(format!(
            "destination '{to}' already exists; pick an unused path"
        )));
    }
    if dest.join(".git").exists()
        || dest
            .ancestors()
            .any(|a| a != root_path && a.starts_with(root_path) && a.join(".git").exists())
    {
        return Err(ToolError::Conflict(format!(
            "destination '{to}' nests inside an existing worktree/repo"
        )));
    }
    if let Some(b) = &new_branch
        && (b.starts_with('-') || b.is_empty())
    {
        return Err(ToolError::InvalidInput("invalid branch name".into()));
    }
    if let Some(r) = &rev
        && (r.starts_with('-')
            || r.is_empty()
            || !r.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, '.' | '_' | '/' | '-' | '~' | '^' | '@' | '{' | '}')
            }))
    {
        return Err(ToolError::InvalidInput(format!(
            "ref '{r}' is not a safe revision expression"
        )));
    }

    let mut cmd = git_cmd(root_path);
    cmd.args(["worktree", "add"]);
    if let Some(b) = &new_branch {
        cmd.args(["-b", b]);
    }
    cmd.arg(&dest);
    if let Some(r) = &rev {
        cmd.arg(r);
    }
    let (stdout, stderr, code) = run(&mut cmd)?;
    if code != Some(0) {
        return Err(ToolError::Internal(format!(
            "git worktree add failed: {}",
            stderr.trim()
        )));
    }
    Ok(WorktreesOutput::Created {
        created: dest.display().to_string(),
        branch: new_branch,
        rev: rev.unwrap_or_else(|| "HEAD".into()),
        stdout: stdout.trim().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;

    use mcptun_protocol::Capabilities;
    use uuid::Uuid;

    use super::{WorktreesArgs, WorktreesOutput, execute, render};
    use crate::WorkspaceEngine;
    use crate::error::ToolError;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-wt-{prefix}-{}", Uuid::new_v4()));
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
    fn worktrees_list_create_capability_and_render() {
        let ws = TempDir::new("wt");
        Command::new("git")
            .args(["init", "-b", "main"])
            .current_dir(&ws.0)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        for args in [
            vec!["config", "user.email", "t@t"],
            vec!["config", "user.name", "t"],
            vec!["config", "commit.gpgsign", "false"],
        ] {
            Command::new("git")
                .args(&args)
                .current_dir(&ws.0)
                .output()
                .unwrap();
        }
        fs::write(ws.0.join("a.txt"), "hi\n").unwrap();
        Command::new("git")
            .args(["add", "a.txt"])
            .current_dir(&ws.0)
            .output()
            .unwrap();
        Command::new("git")
            .args(["commit", "-m", "init"])
            .current_dir(&ws.0)
            .output()
            .unwrap();

        let rw = WorkspaceEngine::open(&ws.0, Capabilities::read_edit_exec()).unwrap();
        let l1 = execute(&rw, WorktreesArgs::List).unwrap();
        assert!(matches!(&l1, WorktreesOutput::List { worktrees } if worktrees.len() == 1));
        assert!(render(&l1).contains("[main]"));

        let created = execute(
            &rw,
            WorktreesArgs::Create {
                to: "wt-one".into(),
                rev: None,
                new_branch: Some("wt-branch".into()),
            },
        )
        .unwrap();
        assert!(matches!(
            &created,
            WorktreesOutput::Created {
                branch: Some(b),
                ..
            } if b == "wt-branch"
        ));
        assert!(render(&created).starts_with("# worktree created\n"));

        let l2 = execute(&rw, WorktreesArgs::List).unwrap();
        assert!(matches!(&l2, WorktreesOutput::List { worktrees } if worktrees.len() == 2));

        let ro = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();
        let denied = execute(
            &ro,
            WorktreesArgs::Create {
                to: "wt-two".into(),
                rev: None,
                new_branch: None,
            },
        );
        assert!(matches!(denied, Err(ToolError::PermissionDenied(_))));
    }
}
