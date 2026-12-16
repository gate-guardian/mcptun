//! `git`: read-only inspection (status/diff/log) via a hardened `git`
//! subprocess — no sandbox (read-only, `.git` stays on the host) but the
//! environment is locked down so repo-controlled hooks, fsmonitor commands,
//! external diff drivers and textconv filters can never execute.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::WorkspaceEngine;
use crate::boundary::WorkspaceRoot;
use crate::error::ToolError;
use crate::exec::build_sanitized_path;
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};

const GIT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_STATUS_ENTRIES: usize = 500;
const MAX_LOG_COUNT: usize = 200;
const DIFF_MAX_BYTES: usize = 64 * 1024;

/// `git` action union — read-only inspection of the repository.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum GitArgs {
    /// Working-tree status: branch, ahead/behind, per-path index/worktree state.
    Status,
    /// Unified diff. Default: unstaged; staged=true diffs the index; `ref` diffs against that revision (e.g. "HEAD~3").
    Diff {
        #[serde(default)]
        staged: Option<bool>,
        #[serde(rename = "ref", default)]
        rev: Option<String>,
        #[serde(default)]
        paths: Option<Vec<String>>,
        /// Max diff bytes, default 65536.
        #[serde(default)]
        max_bytes: Option<usize>,
    },
    /// Recent commits (newest first).
    Log {
        /// Default 20, max 200.
        #[serde(default)]
        count: Option<usize>,
        #[serde(default)]
        paths: Option<Vec<String>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GitStatusEntry {
    pub path: String,
    pub status: char,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GitCommit {
    pub commit: String,
    pub author: String,
    pub date: String,
    pub subject: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GitOutput {
    Status {
        branch: Option<String>,
        head_oid: Option<String>,
        ahead: Option<i64>,
        behind: Option<i64>,
        staged: Vec<GitStatusEntry>,
        unstaged: Vec<GitStatusEntry>,
        untracked: Vec<String>,
        truncated: bool,
    },
    Diff {
        diff: String,
        truncated: bool,
        bytes_total: usize,
    },
    Log {
        commits: Vec<GitCommit>,
    },
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_sync(
        ToolMeta {
            name: "git",
            capability: ToolCapability::Read,
            allow_in_job: true,
            description: ToolDescription::Static(
                "Read-only git inspection: \"status\" (porcelain), \"diff\" (unified, capped; staged/ref/paths filters), \"log\" (recent commits).",
            ),
            annotations: ToolAnnotations::Static(|| {
                json!({ "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true })
            }),
        },
        execute,
        render,
    );
}

pub(crate) fn execute(engine: &WorkspaceEngine, args: GitArgs) -> Result<GitOutput, ToolError> {
    git(&engine.root, args)
}

pub(crate) fn git(root: &WorkspaceRoot, args: GitArgs) -> Result<GitOutput, ToolError> {
    let root_path = root.root();
    require_repo(root_path)?;

    match args {
        GitArgs::Status => status(root_path),
        GitArgs::Diff {
            staged,
            rev,
            paths,
            max_bytes,
        } => diff(
            root_path,
            staged.unwrap_or(false),
            rev.as_deref(),
            paths,
            max_bytes,
        ),
        GitArgs::Log { count, paths } => log(root_path, count, paths),
    }
}

pub(crate) fn render(out: &GitOutput) -> String {
    match out {
        GitOutput::Diff {
            diff, truncated, ..
        } => {
            let mut text = String::from("# git diff");
            if *truncated {
                text.push_str(" (truncated)");
            }
            text.push('\n');
            text.push_str(diff);
            text
        }
        GitOutput::Log { commits } => {
            let mut text = String::from("# git log\n");
            for c in commits {
                text.push_str(&format!(
                    "{} {} {}\n",
                    c.commit.chars().take(12).collect::<String>(),
                    c.date,
                    c.subject
                ));
            }
            text
        }
        GitOutput::Status {
            branch,
            staged,
            unstaged,
            untracked,
            ..
        } => {
            let mut text = String::from("# git status");
            if let Some(b) = branch {
                text.push_str(&format!(" branch={b}"));
            }
            let section = |text: &mut String, title: &str, arr: &[GitStatusEntry]| {
                if arr.is_empty() {
                    return;
                }
                text.push_str(&format!("\n[{title}]"));
                for e in arr {
                    text.push_str(&format!("\n{} {}", e.status, e.path));
                }
            };
            section(&mut text, "staged", staged);
            section(&mut text, "unstaged", unstaged);
            if !untracked.is_empty() {
                text.push_str("\n[untracked]");
                for p in untracked {
                    text.push_str(&format!("\n{p}"));
                }
            }
            text
        }
    }
}

fn require_repo(root: &Path) -> Result<(), ToolError> {
    if root.join(".git").exists() {
        Ok(())
    } else {
        Err(ToolError::InvalidInput(
            "workspace is not a git repository (no .git); use list_dir/find_files to browse".into(),
        ))
    }
}

/// A `git` invocation with every repo-controlled execution vector off:
/// hooks, fsmonitor, external diff, textconv, ssh, prompts, lazy fetching.
fn git_cmd(root: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(root)
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-c")
        .arg("diff.external=")
        .arg("-c")
        .arg("credential.helper=")
        .env_clear()
        .env("PATH", build_sanitized_path())
        .env("HOME", "/nonexistent")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn run_git(cmd: &mut Command) -> Result<(String, String, Option<i32>), ToolError> {
    use std::io::Read;
    let mut child = cmd.spawn().map_err(|e| git_spawn_error("git", e))?;
    let mut out_pipe = child.stdout.take().unwrap();
    let mut err_pipe = child.stderr.take().unwrap();
    // Drain both pipes concurrently — waiting first deadlocks once output
    // exceeds the pipe buffer.
    let out_t = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = out_pipe.read_to_end(&mut v);
        v
    });
    let err_t = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = err_pipe.read_to_end(&mut v);
        v
    });
    let deadline = std::time::Instant::now() + GIT_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Err(e) => return Err(ToolError::Io(e)),
        }
    };
    if status.is_none() {
        return Err(ToolError::Internal(
            "git command exceeded 30s; retry with narrower paths or a smaller count".into(),
        ));
    }
    let stdout = out_t.join().unwrap_or_default();
    let stderr = err_t.join().unwrap_or_default();
    Ok((
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
        status.and_then(|s| s.code()),
    ))
}

fn git_spawn_error(prog: &str, e: std::io::Error) -> ToolError {
    if e.kind() == std::io::ErrorKind::NotFound {
        ToolError::Internal(format!(
            "'{prog}' not found on the sanitized PATH; install git or check the agent's sandbox"
        ))
    } else {
        ToolError::Io(std::io::Error::other(format!(
            "failed to spawn {prog}: {e}"
        )))
    }
}

fn status(root: &Path) -> Result<GitOutput, ToolError> {
    let mut cmd = git_cmd(root);
    cmd.args([
        "status",
        "--porcelain=v2",
        "--branch",
        "-z",
        "--untracked-files=normal",
    ]);
    let (stdout, stderr, code) = run_git(&mut cmd)?;
    if code != Some(0) {
        return Err(ToolError::Internal(format!(
            "git status failed: {}",
            stderr.trim()
        )));
    }

    let mut branch: Option<String> = None;
    let mut oid: Option<String> = None;
    let mut ahead: Option<i64> = None;
    let mut behind: Option<i64> = None;
    let mut staged: Vec<GitStatusEntry> = Vec::new();
    let mut unstaged: Vec<GitStatusEntry> = Vec::new();
    let mut untracked: Vec<String> = Vec::new();
    let mut truncated = false;

    for rec in stdout.split('\0') {
        if rec.is_empty() {
            continue;
        }
        if let Some(rest) = rec.strip_prefix("# branch.head ") {
            branch = Some(rest.trim().to_string());
        } else if let Some(rest) = rec.strip_prefix("# branch.oid ") {
            oid = Some(rest.trim().to_string());
        } else if let Some(rest) = rec.strip_prefix("# branch.ab ") {
            for part in rest.split_whitespace() {
                if let Some(v) = part.strip_prefix('+') {
                    ahead = v.parse().ok();
                } else if let Some(v) = part.strip_prefix('-') {
                    behind = v.parse().ok();
                }
            }
        } else if rec.starts_with("1 ") || rec.starts_with("2 ") {
            // porcelain v2:
            //   `1 <XY> <sub> <mH> <mI> <mW> <hH> <hI> <path>`
            //   `2 <XY> <sub> <mH> <mI> <mW> <hH> <hI> <X><score> <path>` (origPath follows in its own NUL record)
            let fixed_fields = if rec.starts_with("1 ") { 7 } else { 8 };
            let mut it = rec[2..].splitn(fixed_fields + 1, ' ');
            let xy = it.next().unwrap_or("..");
            for _ in 1..fixed_fields {
                it.next();
            }
            let path = it.next().unwrap_or("");
            if staged.len() + unstaged.len() >= MAX_STATUS_ENTRIES {
                truncated = true;
                break;
            }
            let x = xy.as_bytes().first().copied().unwrap_or(b'.') as char;
            let y = xy.as_bytes().get(1).copied().unwrap_or(b'.') as char;
            if x != '.' {
                staged.push(GitStatusEntry {
                    path: path.to_string(),
                    status: x,
                });
            }
            if y != '.' {
                unstaged.push(GitStatusEntry {
                    path: path.to_string(),
                    status: y,
                });
            }
        } else if let Some(path) = rec.strip_prefix("? ") {
            if untracked.len() < MAX_STATUS_ENTRIES {
                untracked.push(path.to_string());
            } else {
                truncated = true;
                break;
            }
        }
    }

    Ok(GitOutput::Status {
        branch,
        head_oid: oid,
        ahead,
        behind,
        staged,
        unstaged,
        untracked,
        truncated,
    })
}

fn diff(
    root: &Path,
    staged: bool,
    rev: Option<&str>,
    paths: Option<Vec<String>>,
    max_bytes: Option<usize>,
) -> Result<GitOutput, ToolError> {
    let cap = max_bytes
        .unwrap_or(DIFF_MAX_BYTES)
        .clamp(1024, DIFF_MAX_BYTES);
    let mut cmd = git_cmd(root);
    cmd.args(["diff", "--no-textconv", "--no-ext-diff"]);
    if staged {
        cmd.arg("--cached");
    }
    if let Some(rev) = rev {
        validate_rev(rev)?;
        cmd.arg(rev);
    }
    if let Some(paths) = paths {
        cmd.arg("--");
        for p in paths {
            cmd.arg(p);
        }
    }
    let (stdout, stderr, code) = run_git(&mut cmd)?;
    if code != Some(0) {
        return Err(ToolError::Internal(format!(
            "git diff failed: {}",
            stderr.trim()
        )));
    }
    let mut buf = crate::capbuf::CappedBuffer::new(cap);
    buf.push(stdout.as_bytes());
    Ok(GitOutput::Diff {
        diff: buf.render_string(),
        truncated: buf.is_truncated(),
        bytes_total: buf.total_written(),
    })
}

fn log(
    root: &Path,
    count: Option<usize>,
    paths: Option<Vec<String>>,
) -> Result<GitOutput, ToolError> {
    let count = count.unwrap_or(20).clamp(1, MAX_LOG_COUNT);
    let mut cmd = git_cmd(root);
    cmd.args([
        "log",
        "--no-decorate",
        "-z",
        &format!("--max-count={count}"),
        "--format=%H%x1f%aN%x1f%aI%x1f%s%x1f%b%x1e",
    ]);
    if let Some(paths) = paths {
        cmd.arg("--");
        for p in paths {
            cmd.arg(p);
        }
    }
    let (stdout, stderr, code) = run_git(&mut cmd)?;
    if code != Some(0) {
        return Err(ToolError::Internal(format!(
            "git log failed: {}",
            stderr.trim()
        )));
    }
    let commits = stdout
        .split('\x1e')
        .filter(|e| !e.trim_matches('\0').trim().is_empty())
        .filter_map(|e| {
            let mut f = e.trim_start_matches('\0').splitn(5, '\x1f');
            Some(GitCommit {
                commit: f.next()?.to_string(),
                author: f.next()?.to_string(),
                date: f.next()?.to_string(),
                subject: f.next()?.to_string(),
                body: f.next().unwrap_or("").trim_end().to_string(),
            })
        })
        .collect();
    Ok(GitOutput::Log { commits })
}

/// Guard against option injection (`ref` lands before `--` in argv).
fn validate_rev(rev: &str) -> Result<(), ToolError> {
    let safe = !rev.is_empty()
        && !rev.starts_with('-')
        && rev.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '.' | '_' | '/' | '-' | '~' | '^' | '@' | '{' | '}')
        });
    if safe {
        Ok(())
    } else {
        Err(ToolError::InvalidInput(format!(
            "ref '{rev}' is not a safe revision expression"
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;

    use mcptun_protocol::Capabilities;
    use uuid::Uuid;

    use super::{GitArgs, GitOutput, execute, render};
    use crate::WorkspaceEngine;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-git-{prefix}-{}", Uuid::new_v4()));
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
    fn git_status_diff_log_and_render() {
        let ws = TempDir::new("repo");
        assert!(
            Command::new("git")
                .args(["init", "-b", "main"])
                .current_dir(&ws.0)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .expect("git must exist")
                .status
                .success()
        );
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
        fs::write(ws.0.join("tracked.txt"), "v1\n").unwrap();
        Command::new("git")
            .args(["add", "tracked.txt"])
            .current_dir(&ws.0)
            .output()
            .unwrap();
        Command::new("git")
            .args(["commit", "-m", "initial"])
            .current_dir(&ws.0)
            .output()
            .unwrap();
        fs::write(ws.0.join("tracked.txt"), "v2\n").unwrap();
        fs::write(ws.0.join("new.txt"), "new\n").unwrap();

        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();

        let st = execute(&engine, GitArgs::Status).unwrap();
        match &st {
            GitOutput::Status {
                branch,
                unstaged,
                untracked,
                ..
            } => {
                assert_eq!(branch.as_deref(), Some("main"));
                assert!(unstaged.iter().any(|e| e.path == "tracked.txt"));
                assert!(untracked.iter().any(|p| p == "new.txt"));
            }
            other => panic!("expected Status, got {other:?}"),
        }
        assert!(render(&st).contains("# git status branch=main"));

        let df = execute(
            &engine,
            GitArgs::Diff {
                staged: None,
                rev: None,
                paths: None,
                max_bytes: None,
            },
        )
        .unwrap();
        match &df {
            GitOutput::Diff {
                diff, truncated, ..
            } => {
                assert!(!*truncated);
                assert!(diff.contains("-v1") && diff.contains("+v2"));
            }
            other => panic!("expected Diff, got {other:?}"),
        }
        assert!(render(&df).starts_with("# git diff\n"));

        let lg = execute(
            &engine,
            GitArgs::Log {
                count: Some(5),
                paths: None,
            },
        )
        .unwrap();
        match &lg {
            GitOutput::Log { commits } => {
                assert_eq!(commits.len(), 1);
                assert_eq!(commits[0].subject, "initial");
            }
            other => panic!("expected Log, got {other:?}"),
        }
        assert!(render(&lg).contains("initial"));
    }
}
