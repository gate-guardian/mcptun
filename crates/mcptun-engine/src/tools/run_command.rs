//! `run_command` action dispatch: one-shot exec + persistent shell sessions.

use std::sync::Arc;

use mcptun_protocol::Capabilities;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::WorkspaceEngine;
use crate::error::ToolError;
use crate::exec::{self, ExecArgs, ExecOutput};
use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};
use crate::session::{self, SessionClosed, SessionCommandOutput, SessionStarted};

/// `run_command` action union. `"run"` is a one-shot execve; the other three
/// actions manage persistent shell sessions.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum RunCommandArgs {
    /// Run `program` with `args` once via execve — there is no shell, so pipes/globs do not expand. For shell syntax use program="sh", args=["-c", "<command>"].
    Run {
        /// Command name on PATH or workspace-relative path (no absolute paths).
        program: String,
        #[serde(default)]
        args: Vec<String>,
        /// Relative subdir (default '.').
        #[serde(default)]
        cwd: Option<String>,
        /// Default 15000, max 60000.
        #[serde(default)]
        #[schemars(range(min = 100, max = 60000))]
        timeout_ms: Option<u64>,
    },
    /// Start a persistent sandboxed `sh` session and return its session_id. Commands share cwd/env across calls.
    StartSession {
        /// Relative subdir for the session's initial cwd (default '.').
        #[serde(default)]
        cwd: Option<String>,
    },
    /// Run a shell command string inside an existing session (sh syntax; cd/export persist). If the command exceeds timeout_ms the session is killed — start a new one with start_session.
    SessionCommand {
        session_id: String,
        command: String,
        /// Default 60000, max 300000.
        #[serde(default)]
        #[schemars(range(min = 100, max = 300000))]
        timeout_ms: Option<u64>,
    },
    /// Terminate a session (idempotent).
    CloseSession { session_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RunCommandOutput {
    Exec(ExecOutput),
    SessionStarted(SessionStarted),
    SessionCommand(SessionCommandOutput),
    SessionClosed(SessionClosed),
}

fn description(caps: &Capabilities) -> String {
    let rw_mode = if caps.edit { "read-write" } else { "read-only" };
    let net_mode = if caps.net { "enabled" } else { "disabled" };
    format!(
        "Run commands in sandbox (mode: {rw_mode}, network: {net_mode}). action=\"run\": execve only, no shell — for shell syntax use program=\"sh\", args=[\"-c\",\"<command>\"], max timeout 60s. Sessions run `sh` and share cwd/env; a timed-out session command kills the session."
    )
}

fn annotations(caps: &Capabilities) -> Value {
    json!({
        "readOnlyHint": !caps.edit,
        "destructiveHint": caps.edit,
        "idempotentHint": false
    })
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    let entry = registry.register_async(
        ToolMeta {
            name: "run_command",
            capability: ToolCapability::Exec,
            allow_in_job: true,
            description: ToolDescription::Dynamic(description),
            annotations: ToolAnnotations::Dynamic(annotations),
        },
        execute,
        render,
    );
    entry.on_job_rejection = Some(|engine, arguments| {
        Box::pin(async move {
            if let Ok(RunCommandArgs::SessionCommand { session_id, .. }) =
                serde_json::from_value(arguments)
            {
                let _ = session::close_session(&engine.sessions, &session_id).await;
            }
        })
    });
}

pub(crate) async fn execute(
    engine: Arc<WorkspaceEngine>,
    args: RunCommandArgs,
) -> Result<RunCommandOutput, ToolError> {
    match args {
        RunCommandArgs::Run {
            program,
            args,
            cwd,
            timeout_ms,
        } => {
            let _permit = engine
                .exec_semaphore
                .acquire()
                .await
                .map_err(|_| ToolError::Internal("exec semaphore closed".into()))?;
            engine.check_root_live()?;
            let out = exec::run_command(
                &engine,
                ExecArgs {
                    program,
                    args,
                    cwd,
                    timeout_ms,
                },
            )
            .await?;
            Ok(RunCommandOutput::Exec(out))
        }
        RunCommandArgs::StartSession { cwd } => {
            engine.check_root_live()?;
            // Lazily start the idle reaper on first session.
            let _ = engine
                .session_reaper
                .get_or_init(|| session::spawn_idle_reaper(Arc::clone(&engine.sessions)));
            let started = session::start_session(&engine, cwd.as_deref()).await?;
            Ok(RunCommandOutput::SessionStarted(started))
        }
        RunCommandArgs::SessionCommand {
            session_id,
            command,
            timeout_ms,
        } => {
            let out = session::session_command(&engine, &session_id, &command, timeout_ms).await?;
            Ok(RunCommandOutput::SessionCommand(out))
        }
        RunCommandArgs::CloseSession { session_id } => {
            let closed = session::close_session(&engine.sessions, &session_id).await?;
            Ok(RunCommandOutput::SessionClosed(closed))
        }
    }
}

pub(crate) fn render(out: &RunCommandOutput) -> String {
    match out {
        RunCommandOutput::SessionStarted(s) => format!("# session {} cwd={}", s.session_id, s.cwd),
        RunCommandOutput::SessionCommand(s) => {
            let mut text = format!("# session {}", s.session_id);
            if let Some(cwd) = &s.cwd {
                text.push_str(&format!(" cwd={cwd}"));
            }
            if s.timed_out {
                text.push_str(" timed_out=true");
            }
            if s.session_dead {
                text.push_str(" session_dead=true");
            }
            if s.truncated {
                text.push_str(" truncated=true");
            }
            if let Some(code) = s.exit_code {
                text.push_str(&format!(" exit={code}"));
            }
            if let Some(note) = s.note {
                text.push_str(&format!("\nnote: {note}"));
            }
            if !s.output.is_empty() {
                text.push('\n');
                text.push_str(&s.output);
            }
            text
        }
        RunCommandOutput::SessionClosed(s) => {
            let mut text = format!("# session {}", s.session_id);
            if s.closed {
                text.push_str(" closed");
            }
            text
        }
        RunCommandOutput::Exec(val) => {
            let exit = val
                .exit_code
                .map_or_else(|| "none".to_string(), |c| c.to_string());
            let mut text = format!("# exec [{}] exit={exit}", val.backend);
            if val.timed_out {
                text.push_str(" timed_out=true");
            }
            if val.truncated {
                text.push_str(" truncated=true");
            }
            if let Some(w) = &val.warning
                && !w.is_empty()
            {
                text.push_str(&format!("\nwarning: {w}"));
            }
            match (!val.stdout.is_empty(), !val.stderr.is_empty()) {
                (true, false) => {
                    text.push('\n');
                    text.push_str(&val.stdout);
                }
                (true, true) => {
                    text.push_str("\n[stdout]\n");
                    text.push_str(&val.stdout);
                    text.push_str("\n[stderr]\n");
                    text.push_str(&val.stderr);
                }
                (false, true) => {
                    text.push_str("\n[stderr]\n");
                    text.push_str(&val.stderr);
                }
                (false, false) => {}
            }
            text
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;

    use mcptun_protocol::Capabilities;
    use uuid::Uuid;

    use super::{RunCommandArgs, RunCommandOutput, execute, render};
    use crate::WorkspaceEngine;
    use crate::error::ToolError;
    use crate::exec::ExecOutput;
    use crate::session::SessionCommandOutput;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-rc-{prefix}-{}", Uuid::new_v4()));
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
    async fn session_output_is_complete_and_stays_with_its_command() {
        use crate::session::{SESSION_OUT_CAP, session_command, start_session};

        let ws = TempDir::new("byte-output");
        let engine = WorkspaceEngine::open(
            &ws.0,
            Capabilities {
                net: true,
                ..Capabilities::read_exec()
            },
        )
        .unwrap();
        if !engine.capabilities().exec {
            eprintln!("skipping byte-output test (no working read-only sandbox)");
            return;
        }
        let id = start_session(&engine, None).await.unwrap().session_id;
        for (command, expected) in [
            ("printf first", "first"),
            ("echo second", "second\n"),
            (
                "printf 'a\\000\\000b\\r\\n'; printf err >&2",
                "a\0\0b\r\nerr",
            ),
        ] {
            let result = session_command(&engine, &id, command, None).await.unwrap();
            assert_eq!(result.output, expected);
            assert!(!result.truncated);
            assert_eq!(result.exit_code, Some(0));
        }
        let large = session_command(&engine, &id, "printf '%090000d' 1", None)
            .await
            .unwrap();
        assert!(large.truncated);
        assert!(
            large
                .output
                .contains(&format!("{} bytes truncated", 90000 - SESSION_OUT_CAP))
        );
        assert!(large.output.ends_with("0001"));
        let exit = session_command(&engine, &id, "printf last; exit 7", None)
            .await
            .unwrap();
        assert!(exit.session_dead);
        assert_eq!(exit.output, "last");
    }

    #[tokio::test]
    async fn concurrent_session_starts_respect_the_workspace_limit() {
        use crate::session::{MAX_SESSIONS, start_session, terminate_all};

        let ws = TempDir::new("session-limit");
        let caps = Capabilities {
            net: true,
            ..Capabilities::read_exec()
        };
        let engine = Arc::new(WorkspaceEngine::open(&ws.0, caps).unwrap());
        if !engine.capabilities().exec {
            eprintln!("skipping concurrent session test (no working read-only sandbox)");
            return;
        }

        let mut starts = tokio::task::JoinSet::new();
        for _ in 0..=MAX_SESSIONS {
            let engine = Arc::clone(&engine);
            starts.spawn(async move { start_session(&engine, None).await });
        }
        let mut refused = 0;
        while let Some(result) = starts.join_next().await {
            match result.unwrap() {
                Ok(_) => {}
                Err(ToolError::Internal(msg)) if msg.contains("session limit") => refused += 1,
                Err(err) => panic!("unexpected session error: {err}"),
            }
        }
        let live = engine.sessions.lock().unwrap().len();
        terminate_all(&engine.sessions).await;
        assert_eq!((live, refused), (MAX_SESSIONS, 1));
    }

    #[tokio::test]
    async fn run_command_exec_session_and_render() {
        let ws = TempDir::new("sess");
        let engine =
            Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_edit_exec()).unwrap());
        if !engine.capabilities().exec {
            eprintln!(
                "skipping run_command writable session test (effective exec disabled: {:?})",
                engine.capability_resolution().restrictions
            );
            return;
        }

        let started = execute(
            Arc::clone(&engine),
            RunCommandArgs::StartSession { cwd: None },
        )
        .await
        .unwrap();
        let session_id = match &started {
            RunCommandOutput::SessionStarted(s) => s.session_id.clone(),
            other => panic!("expected SessionStarted, got {other:?}"),
        };

        let set = execute(
            Arc::clone(&engine),
            RunCommandArgs::SessionCommand {
                session_id: session_id.clone(),
                command: "export MCPTUN_T=42 && mkdir -p sub".into(),
                timeout_ms: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            &set,
            RunCommandOutput::SessionCommand(SessionCommandOutput {
                exit_code: Some(0),
                ..
            })
        ));

        let get = execute(
            Arc::clone(&engine),
            RunCommandArgs::SessionCommand {
                session_id: session_id.clone(),
                command: "cd sub && pwd && echo V=$MCPTUN_T".into(),
                timeout_ms: None,
            },
        )
        .await
        .unwrap();
        match &get {
            RunCommandOutput::SessionCommand(s) => {
                assert_eq!(s.exit_code, Some(0));
                assert!(s.output.contains("V=42"));
                assert!(s.cwd.as_deref().unwrap().ends_with("/sub"));
            }
            other => panic!("expected SessionCommand, got {other:?}"),
        }

        let dead_out = execute(
            Arc::clone(&engine),
            RunCommandArgs::SessionCommand {
                session_id: session_id.clone(),
                command: "exit 7".into(),
                timeout_ms: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            dead_out,
            RunCommandOutput::SessionCommand(SessionCommandOutput {
                session_dead: true,
                ..
            })
        ));

        let conflict = execute(
            Arc::clone(&engine),
            RunCommandArgs::SessionCommand {
                session_id: session_id.clone(),
                command: "echo hi".into(),
                timeout_ms: None,
            },
        )
        .await;
        assert!(matches!(conflict, Err(ToolError::Conflict(_))));

        let closed = execute(
            Arc::clone(&engine),
            RunCommandArgs::CloseSession { session_id },
        )
        .await
        .unwrap();
        assert!(matches!(closed, RunCommandOutput::SessionClosed(_)));

        assert_eq!(
            render(&RunCommandOutput::Exec(ExecOutput {
                exit_code: Some(0),
                timed_out: false,
                backend: "bwrap",
                stdout: "ok\n".into(),
                stderr: String::new(),
                truncated: false,
                warning: None,
            })),
            "# exec [bwrap] exit=0\nok\n"
        );
        assert_eq!(
            render(&RunCommandOutput::SessionCommand(SessionCommandOutput {
                session_id: "sess_x".into(),
                timed_out: false,
                session_dead: false,
                exit_code: Some(0),
                output: "hi\n".into(),
                truncated: false,
                cwd: Some("/ws".into()),
                cwd_outside_workspace: false,
                note: None,
            })),
            "# session sess_x cwd=/ws exit=0\nhi\n"
        );
    }
}
