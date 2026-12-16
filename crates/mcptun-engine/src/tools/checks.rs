//! `checks`: discover project-declared verification commands from manifests,
//! preview their argv, and run them inside the sandbox (exec capability).

use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use mcptun_protocol::Capabilities;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::WorkspaceEngine;
use crate::capbuf::CappedBuffer;
use crate::error::ToolError;
use crate::exec::{
    ChildWait, join_drain, render_sink, sandbox_program_command, spawn_drain, wait_for_child,
};
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};

const CHECK_DEFAULT_TIMEOUT_MS: u64 = 300_000;
const CHECK_MAX_TIMEOUT_MS: u64 = 600_000;
const CHECK_OUT_CAP: usize = 64 * 1024;

/// `checks` action union — project-declared verification commands.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ChecksArgs {
    /// List check recipes detected from project manifests (Cargo.toml, package.json, Makefile, go.mod, pyproject.toml).
    Discover,
    /// Show the argv a check id resolves to.
    Preview { id: String },
    /// Run a check inside the sandbox (requires exec capability). Default timeout 300000, max 600000.
    Run {
        id: String,
        #[serde(default)]
        #[schemars(range(min = 1000, max = 600000))]
        timeout_ms: Option<u64>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CheckSummary {
    pub id: String,
    pub description: String,
    pub source: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckRunStatus {
    Ok,
    Failed,
    Timeout,
    Cancelled,
}

impl CheckRunStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChecksOutput {
    Discover {
        checks: Vec<CheckSummary>,
    },
    Preview {
        id: String,
        description: String,
        argv: Vec<String>,
        source: String,
    },
    Run {
        id: String,
        argv: Vec<String>,
        backend: &'static str,
        status: CheckRunStatus,
        exit_code: Option<i32>,
        output: String,
        truncated: bool,
    },
}

#[derive(Debug, Clone)]
struct Recipe {
    id: String,
    description: String,
    argv: Vec<String>,
    /// Manifest file the recipe was derived from.
    source: String,
}

fn description(caps: &Capabilities) -> String {
    if caps.exec {
        "Discover and run project-declared checks (cargo check/test, npm scripts, make targets, go vet/test, pytest). \"discover\", \"preview\", and \"run\" (sandboxed) are enabled."
            .into()
    } else {
        "Discover and preview project-declared checks (cargo check/test, npm scripts, make targets, go vet/test, pytest). \"discover\" and \"preview\" are enabled (\"run\" disabled without exec capability)."
            .into()
    }
}

fn annotations(caps: &Capabilities) -> Value {
    json!({
        "readOnlyHint": !caps.exec,
        "destructiveHint": false,
        "idempotentHint": !caps.exec
    })
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    registry.register_async(
        ToolMeta {
            name: "checks",
            capability: ToolCapability::Read,
            allow_in_job: true,
            description: ToolDescription::Dynamic(description),
            annotations: ToolAnnotations::Dynamic(annotations),
        },
        execute,
        render,
    );
}

pub(crate) async fn execute(
    engine: Arc<WorkspaceEngine>,
    args: ChecksArgs,
) -> Result<ChecksOutput, ToolError> {
    let recipes = discover_recipes(engine.root.root());
    match args {
        ChecksArgs::Discover => Ok(ChecksOutput::Discover {
            checks: recipes
                .into_iter()
                .map(|r| CheckSummary {
                    id: r.id,
                    description: r.description,
                    source: r.source,
                })
                .collect(),
        }),
        ChecksArgs::Preview { id } => {
            let r = find(&recipes, &id)?;
            Ok(ChecksOutput::Preview {
                id: r.id,
                description: r.description,
                argv: r.argv,
                source: r.source,
            })
        }
        ChecksArgs::Run { id, timeout_ms } => {
            if !engine.capabilities().exec {
                return Err(ToolError::PermissionDenied(
                    "checks run needs the exec capability".into(),
                ));
            }
            let r = find(&recipes, &id)?;
            run_recipe(&engine, r, timeout_ms).await
        }
    }
}

pub(crate) fn render(out: &ChecksOutput) -> String {
    match out {
        ChecksOutput::Discover { checks } => {
            let mut text = String::from("# checks\n");
            for c in checks {
                text.push_str(&format!("{}  {}  ({})\n", c.id, c.description, c.source));
            }
            text
        }
        ChecksOutput::Preview { id, argv, .. } => {
            format!("# check {id}\n{}\n", argv.join(" "))
        }
        ChecksOutput::Run {
            id,
            backend,
            status,
            exit_code,
            output,
            ..
        } => {
            let mut text = format!("# check {id} [{backend}] status={}", status.as_str());
            if let Some(code) = exit_code {
                text.push_str(&format!(" exit={code}"));
            }
            if !output.is_empty() {
                text.push('\n');
                text.push_str(output);
            }
            text
        }
    }
}

fn find(recipes: &[Recipe], id: &str) -> Result<Recipe, ToolError> {
    recipes.iter().find(|r| r.id == id).cloned().ok_or_else(|| {
        let known = recipes
            .iter()
            .map(|r| r.id.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        ToolError::InvalidInput(format!(
            "unknown check id '{id}'; known: [{}] (run checks action=\"discover\" first)",
            known
        ))
    })
}

fn discover_recipes(root: &Path) -> Vec<Recipe> {
    let mut out = Vec::new();

    if root.join("Cargo.toml").is_file() {
        out.push(recipe(
            "cargo:check",
            "cargo check",
            &["cargo", "check"],
            "Cargo.toml",
        ));
        out.push(recipe(
            "cargo:test",
            "cargo test",
            &["cargo", "test"],
            "Cargo.toml",
        ));
    }
    if root.join("go.mod").is_file() {
        out.push(recipe(
            "go:vet",
            "go vet ./...",
            &["go", "vet", "./..."],
            "go.mod",
        ));
        out.push(recipe(
            "go:test",
            "go test ./...",
            &["go", "test", "./..."],
            "go.mod",
        ));
    }
    if root.join("package.json").is_file() {
        let pm = detect_package_manager(root);
        if let Ok(text) = fs::read_to_string(root.join("package.json"))
            && let Ok(pkg) = serde_json::from_str::<Value>(&text)
            && let Some(scripts) = pkg.get("scripts").and_then(|s| s.as_object())
        {
            for name in scripts.keys() {
                if matches!(
                    name.as_str(),
                    "test" | "lint" | "check" | "typecheck" | "type-check" | "build" | "ci"
                ) {
                    out.push(Recipe {
                        id: format!("{pm}:{name}"),
                        description: format!("{pm} run {name}"),
                        argv: vec![pm.to_string(), "run".into(), name.clone()],
                        source: "package.json".into(),
                    });
                }
            }
        }
    }
    if root.join("Makefile").is_file()
        && let Ok(text) = fs::read_to_string(root.join("Makefile"))
    {
        for line in text.lines() {
            // Target lines: `name:` (not `.PHONY`, not recipes).
            if line.starts_with('\t') || line.starts_with('.') {
                continue;
            }
            if let Some(name) = line.split(':').next()
                && matches!(name.trim(), "test" | "check" | "lint" | "build" | "ci")
            {
                out.push(Recipe {
                    id: format!("make:{}", name.trim()),
                    description: format!("make {}", name.trim()),
                    argv: vec!["make".into(), name.trim().into()],
                    source: "Makefile".into(),
                });
            }
        }
    }
    if root.join("pyproject.toml").is_file() {
        let text = fs::read_to_string(root.join("pyproject.toml")).unwrap_or_default();
        if text.contains("pytest") || root.join("tests").is_dir() {
            out.push(recipe(
                "pytest",
                "python -m pytest",
                &["python", "-m", "pytest"],
                "pyproject.toml",
            ));
        }
    }
    out
}

fn recipe(id: &str, description: &str, argv: &[&str], source: &str) -> Recipe {
    Recipe {
        id: id.into(),
        description: description.into(),
        argv: argv.iter().map(|s| s.to_string()).collect(),
        source: source.into(),
    }
}

fn detect_package_manager(root: &Path) -> &'static str {
    if root.join("pnpm-lock.yaml").is_file() {
        "pnpm"
    } else if root.join("yarn.lock").is_file() {
        "yarn"
    } else if root.join("bun.lockb").is_file() || root.join("bun.lock").is_file() {
        "bun"
    } else {
        "npm"
    }
}

async fn run_recipe(
    engine: &Arc<WorkspaceEngine>,
    r: Recipe,
    timeout_ms: Option<u64>,
) -> Result<ChecksOutput, ToolError> {
    let _permit = engine
        .exec_semaphore
        .acquire()
        .await
        .map_err(|_| ToolError::Internal("exec semaphore closed".into()))?;

    let timeout = std::time::Duration::from_millis(
        timeout_ms
            .unwrap_or(CHECK_DEFAULT_TIMEOUT_MS)
            .clamp(1_000, CHECK_MAX_TIMEOUT_MS),
    );

    let mut prepared =
        sandbox_program_command(engine, &r.argv[0], &r.argv[1..], engine.root.root()).await?;
    let backend = prepared.backend;
    prepared.cmd.stdin(Stdio::null());
    prepared.cmd.stdout(Stdio::piped());
    prepared.cmd.stderr(Stdio::piped());
    prepared.cmd.kill_on_drop(true);

    let mut child = prepared
        .cmd
        .spawn()
        .map_err(|e| ToolError::Io(std::io::Error::other(format!("failed to spawn check: {e}"))))?;
    let group = prepared.process_group(&child);
    let guards = prepared.guards;

    let sink = Arc::new(Mutex::new(CappedBuffer::new(CHECK_OUT_CAP)));
    let mut tasks = Vec::new();
    if let Some(out) = child.stdout.take() {
        tasks.push(spawn_drain(out, Arc::clone(&sink)));
    }
    if let Some(err) = child.stderr.take() {
        tasks.push(spawn_drain(err, Arc::clone(&sink)));
    }

    let wait = wait_for_child(&mut child, timeout, Some(&engine.root_cancel), group).await?;
    for t in tasks {
        join_drain(t).await;
    }
    drop(guards);
    if matches!(wait, ChildWait::Cancelled) && engine.is_root_replaced() {
        return Err(ToolError::Conflict(
            "workspace root was replaced; re-register workspace".into(),
        ));
    }
    let (output, truncated) = render_sink(&sink);

    let (status, exit_code) = match wait {
        ChildWait::Exited(Some(0)) => (CheckRunStatus::Ok, Some(0)),
        ChildWait::Exited(c) => (CheckRunStatus::Failed, c),
        ChildWait::TimedOut => (CheckRunStatus::Timeout, None),
        ChildWait::Cancelled => (CheckRunStatus::Cancelled, None),
    };
    Ok(ChecksOutput::Run {
        id: r.id,
        argv: r.argv,
        backend,
        status,
        exit_code,
        output,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;

    use mcptun_protocol::Capabilities;
    use uuid::Uuid;

    use super::{CheckRunStatus, ChecksArgs, ChecksOutput, execute, render};
    use crate::WorkspaceEngine;
    use crate::error::ToolError;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-chk-{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn checks_discover_preview_run_and_render() {
        let ws = TempDir::new("checks");
        fs::write(
            ws.0.join("Makefile"),
            "test:\n\t@echo make-test-ok\nlint:\n\t@exit 3\n",
        )
        .unwrap();

        let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_exec()).unwrap());
        if !engine.capabilities().exec {
            eprintln!(
                "skipping checks run assertions (effective exec disabled: {:?})",
                engine.capability_resolution().restrictions
            );
            return;
        }
        let disc = execute(Arc::clone(&engine), ChecksArgs::Discover)
            .await
            .unwrap();
        match &disc {
            ChecksOutput::Discover { checks } => {
                assert!(checks.iter().any(|c| c.id == "make:test"));
                assert!(checks.iter().any(|c| c.id == "make:lint"));
            }
            other => panic!("expected Discover, got {other:?}"),
        }
        assert!(render(&disc).starts_with("# checks\n"));

        let prev = execute(
            Arc::clone(&engine),
            ChecksArgs::Preview {
                id: "make:test".into(),
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            &prev,
            ChecksOutput::Preview { argv, .. } if argv == &vec!["make".to_string(), "test".to_string()]
        ));
        assert_eq!(render(&prev), "# check make:test\nmake test\n");

        let run = execute(
            Arc::clone(&engine),
            ChecksArgs::Run {
                id: "make:test".into(),
                timeout_ms: Some(60_000),
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            &run,
            ChecksOutput::Run {
                status: CheckRunStatus::Ok,
                exit_code: Some(0),
                output,
                ..
            } if output.contains("make-test-ok")
        ));
        assert!(render(&run).contains("status=ok exit=0"));

        let fail = execute(
            Arc::clone(&engine),
            ChecksArgs::Run {
                id: "make:lint".into(),
                timeout_ms: Some(60_000),
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            fail,
            ChecksOutput::Run {
                status: CheckRunStatus::Failed,
                exit_code: Some(2),
                ..
            }
        ));

        let ro = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap());
        assert!(execute(Arc::clone(&ro), ChecksArgs::Discover).await.is_ok());
        let denied = execute(
            ro,
            ChecksArgs::Run {
                id: "make:test".into(),
                timeout_ms: None,
            },
        )
        .await;
        assert!(matches!(denied, Err(ToolError::PermissionDenied(_))));
    }
}
