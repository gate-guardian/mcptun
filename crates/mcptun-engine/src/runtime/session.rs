//! Persistent sandboxed `sh` sessions behind `run_command`.
//!
//! During eval, stdin is closed to commands and stderr joins stdout.
//! The resident shell uses its own stderr for completion records.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use mcptun_runtime::session::{SessionLease, SessionSlot};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};

use crate::ToolError;
use crate::WorkspaceEngine;
use crate::runtime::capbuf::CappedBuffer;
use crate::runtime::command_output::OutputMode;
use crate::runtime::context::{EventEmitter, ExecutionContext};
use crate::runtime::events::{StreamKind, Utf8StreamDecoder};
use crate::runtime::process::{ManagedChild, spawn_tokio};
use crate::sandbox::MaskedEntries;
use crate::sandbox::exec::{CommandSandbox, sandbox_program_command};
use crate::sandbox::linux::SHELL_PROGRAM;
use mcptun_runtime::artifact::ArtifactRef;

pub(crate) const SESSION_OUT_CAP: usize = 64 * 1024;
pub(crate) const MAX_SESSIONS: usize = 8;
pub(crate) const SESSION_IDLE_TTL: Duration = Duration::from_secs(300);
const SESSION_CMD_DEFAULT_MS: u64 = 60_000;
const SESSION_CMD_MAX_MS: u64 = 300_000;

pub(crate) fn command_timeout_ms(timeout_ms: Option<u64>) -> u64 {
    timeout_ms
        .unwrap_or(SESSION_CMD_DEFAULT_MS)
        .clamp(100, SESSION_CMD_MAX_MS)
}

type Sessions = std::collections::HashMap<String, Arc<Mutex<Session>>>;

/// All live sessions of one workspace engine.
pub(crate) type SessionMap = Arc<Mutex<Sessions>>;

#[derive(Debug)]
enum DoneMsg {
    Done {
        rc: i32,
        cwd: PathBuf,
    },
    /// Reader hit EOF: the shell exited (e.g. command ran `exit`) or died.
    ShellExited,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("backend", &self.backend)
            .field("cwd", &self.cwd)
            .field("alive", &self.shell.is_some())
            .finish()
    }
}

pub(crate) struct Session {
    pub id: String,
    shell: Option<Shell>,
    cwd: PathBuf,
    last_active: Instant,
    masked_entries: MaskedEntries,
    backend: &'static str,
    slot: SessionSlot,
}

struct Shell {
    stdin: ChildStdin,
    stdout: ChildStdout,
    control: BufReader<ChildStderr>,
    process: ManagedChild,
    _sandbox: CommandSandbox,
}

impl Shell {
    async fn terminate(mut self) {
        self.process.terminate_and_reap().await;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StartSessionOutcome {
    Started(SessionStarted),
    Cancelled,
    TimedOut,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionStarted {
    pub session_id: String,
    pub backend: &'static str,
    pub cwd: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionCommandOutput {
    pub session_id: String,
    pub timed_out: bool,
    pub cancelled: bool,
    pub session_dead: bool,
    pub exit_code: Option<i32>,
    pub output: String,
    pub artifacts: Vec<ArtifactRef>,
    pub truncated: bool,
    pub cwd: Option<String>,
    pub cwd_outside_workspace: bool,
    pub note: Option<&'static str>,
    pub job_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionClosed {
    pub session_id: String,
}

const SESSION_LOOP: &str = r#"
while IFS= read -r mcptun_line; do
    mcptun_cmd=$(printf %s "$mcptun_line" | base64 -d 2>/dev/null) || exit 98
    eval "$mcptun_cmd" </dev/null 2>&1
    printf '%s %s\000' "$?" "$PWD" >&2
done
"#;

async fn read_output(
    stdout: &mut ChildStdout,
    control: &mut BufReader<ChildStderr>,
    output: &mut CappedBuffer,
    emitter: Option<&EventEmitter>,
) -> std::io::Result<DoneMsg> {
    let mut chunk = [0; 8192];
    let mut record = Vec::new();
    let mut limited = control.take(16 * 1024);
    let mut eof = false;
    let mut decoder = Utf8StreamDecoder::default();
    loop {
        tokio::select! {
            n = limited.read_until(0, &mut record) => { n?; break; }
            n = stdout.read(&mut chunk), if !eof => {
                let n = n?;
                eof = n == 0;
                let slice = &chunk[..n];
                output.push(slice);
                if let Some(emitter) = emitter {
                    let text = decoder.push(slice);
                    if !text.is_empty() {
                        emitter.emit_output(StreamKind::Combined, &text);
                    }
                }
            }
        }
    }
    // The control pipe may become readable first. Drain the bytes already
    // written by the command without waiting for a resident shell to send EOF.
    let mut remaining = rustix::io::ioctl_fionread(&*stdout)? as usize;
    while remaining > 0 {
        let count = remaining.min(chunk.len());
        stdout.read_exact(&mut chunk[..count]).await?;
        let slice = &chunk[..count];
        output.push(slice);
        if let Some(emitter) = emitter {
            let text = decoder.push(slice);
            if !text.is_empty() {
                emitter.emit_output(StreamKind::Combined, &text);
            }
        }
        remaining -= count;
    }
    if let Some(emitter) = emitter {
        let tail = decoder.finish();
        if !tail.is_empty() {
            emitter.emit_output(StreamKind::Combined, &tail);
        }
    }
    if record.is_empty() {
        return Ok(DoneMsg::ShellExited);
    }
    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid session completion record",
        )
    };
    let record = String::from_utf8_lossy(&record);
    let (code, cwd) = record
        .strip_suffix('\0')
        .and_then(|s| s.split_once(' '))
        .ok_or_else(invalid)?;
    Ok(DoneMsg::Done {
        rc: code.parse().map_err(|_| invalid())?,
        cwd: cwd.into(),
    })
}

/// Spawn a resident `sh` under the workspace sandbox within `ctx`.
/// Checks cancellation and deadline across async preparation and right before
/// acquiring the session slot / spawning.
pub(crate) async fn start_session_in_context(
    engine: &WorkspaceEngine,
    cwd_rel: Option<&str>,
    ctx: &ExecutionContext,
) -> Result<StartSessionOutcome, ToolError> {
    let abort_cancelled = || {
        if engine.is_root_replaced() {
            Err(ToolError::Conflict(
                "workspace root was replaced; re-register workspace".into(),
            ))
        } else {
            Ok(StartSessionOutcome::Cancelled)
        }
    };
    if ctx.is_cancelled() {
        return abort_cancelled();
    }
    if ctx.is_expired() {
        return Ok(StartSessionOutcome::TimedOut);
    }

    let cwd = engine.root.resolve_existing(cwd_rel.unwrap_or("."))?;
    engine.root.open_dir(&cwd)?;

    let id = format!("sess_{}", uuid::Uuid::new_v4().simple());
    let shell_args = [String::from("-c"), SESSION_LOOP.into()];
    let mut prepared = tokio::select! {
        biased;
        _ = ctx.cancel.notified() => return abort_cancelled(),
        _ = ctx.sleep_until_deadline() => return Ok(StartSessionOutcome::TimedOut),
        res = sandbox_program_command(
            engine,
            SHELL_PROGRAM,
            &shell_args,
            &cwd,
        ) => res?,
    };
    if ctx.is_cancelled() {
        return abort_cancelled();
    }
    if ctx.is_expired() {
        return Ok(StartSessionOutcome::TimedOut);
    }

    let backend_name = prepared.sandbox.name();
    let masked_entries = std::mem::take(&mut prepared.masked_entries);
    prepared.cmd.stdin(std::process::Stdio::piped());
    prepared.cmd.stdout(std::process::Stdio::piped());
    prepared.cmd.stderr(std::process::Stdio::piped());

    // Serialize admission and insertion after the asynchronous scan, including
    // against the session drain on root replacement. No awaits under this lock.
    let mut sessions = engine
        .sessions
        .lock()
        .map_err(|_| ToolError::Internal("session map poisoned".into()))?;
    engine.check_root_live()?;
    // Final check right before side effects: cancelled/expired parent jobs must
    // never spawn a new resident shell.
    if ctx.is_cancelled() {
        return Ok(StartSessionOutcome::Cancelled);
    }
    if ctx.is_expired() {
        return Ok(StartSessionOutcome::TimedOut);
    }
    if sessions.len() >= MAX_SESSIONS {
        remove_dead(&mut sessions);
    }
    if sessions.len() >= MAX_SESSIONS {
        return Err(ToolError::Busy(format!(
            "session limit reached ({MAX_SESSIONS}); close idle sessions via run_command action=\"close_session\""
        )));
    }

    let is_landlock = matches!(prepared.sandbox, CommandSandbox::Landlock { .. });
    let child = spawn_tokio(prepared.cmd).map_err(|e| {
        ToolError::Io(std::io::Error::other(format!(
            "failed to spawn session shell: {e}"
        )))
    })?;
    // Landlock children get their own pgid (setpgid in pre_exec) so the whole
    // session tree can be killed; bwrap kills via the namespace init.
    let mut process = ManagedChild::from_child(child, is_landlock);
    let stdout = process
        .take_stdout()
        .ok_or_else(|| ToolError::Io(std::io::Error::other("missing session stdout")))?;
    let stdin = process
        .take_stdin()
        .ok_or_else(|| ToolError::Io(std::io::Error::other("missing session stdin")))?;
    let stderr = process
        .take_stderr()
        .ok_or_else(|| ToolError::Io(std::io::Error::other("missing session control stderr")))?;

    let session = Arc::new(Mutex::new(Session {
        id: id.clone(),
        shell: Some(Shell {
            stdin,
            stdout,
            control: BufReader::new(stderr),
            process,
            _sandbox: prepared.sandbox,
        }),
        cwd: cwd.clone(),
        last_active: Instant::now(),
        masked_entries,
        backend: backend_name,
        slot: SessionSlot::default(),
    }));

    sessions.insert(id.clone(), session);
    drop(sessions);

    // Lazily start the idle reaper once a session is actually created.
    let _ = engine
        .session_reaper
        .get_or_init(|| spawn_idle_reaper(Arc::clone(&engine.sessions)));

    Ok(StartSessionOutcome::Started(SessionStarted {
        session_id: id,
        backend: backend_name,
        cwd: cwd.display().to_string(),
    }))
}

#[cfg(test)]
pub(crate) async fn start_session(
    engine: &WorkspaceEngine,
    cwd_rel: Option<&str>,
) -> Result<SessionStarted, ToolError> {
    let ctx = ExecutionContext::top_level(engine.root_cancel.clone());
    match start_session_in_context(engine, cwd_rel, &ctx).await? {
        StartSessionOutcome::Started(started) => Ok(started),
        StartSessionOutcome::Cancelled => Err(ToolError::Conflict(
            "session start cancelled before execution".into(),
        )),
        StartSessionOutcome::TimedOut => Err(ToolError::Internal("session start timed out".into())),
    }
}

/// Exclusive ownership of a session's active slot for one job.
pub(crate) struct SessionClaim {
    session: Arc<Mutex<Session>>,
    session_id: String,
    pub(crate) lease: SessionLease,
}

pub(crate) fn claim_for_job(
    map: &SessionMap,
    session_id: &str,
    job_id: &str,
) -> Result<SessionClaim, ToolError> {
    let session = lookup(map, session_id)?;
    let s = session
        .lock()
        .map_err(|_| ToolError::Internal("session state poisoned".into()))?;
    let lease = s.slot.claim(session_id, job_id)?;
    if s.shell.is_none() {
        return Err(ToolError::Conflict(format!(
            "session '{session_id}' is dead; start a new one with action=\"start_session\""
        )));
    }
    Ok(SessionClaim {
        session: Arc::clone(&session),
        session_id: session_id.to_string(),
        lease,
    })
}

async fn abort_before_write(
    engine: &WorkspaceEngine,
    shell: Shell,
    claim: &SessionClaim,
    cancelled: bool,
) -> Result<SessionCommandOutput, ToolError> {
    if engine.is_root_replaced() {
        shell.terminate().await;
        if let Ok(mut map) = engine.sessions.lock() {
            map.remove(&claim.session_id);
        }
        return Err(ToolError::Conflict(
            "workspace root was replaced; re-register workspace".into(),
        ));
    }
    if let Ok(mut s) = claim.session.lock() {
        s.shell = Some(shell);
    }
    Ok(SessionCommandOutput {
        session_id: claim.session_id.clone(),
        timed_out: !cancelled,
        cancelled,
        session_dead: false,
        exit_code: None,
        output: String::new(),
        artifacts: Vec::new(),
        truncated: false,
        cwd: None,
        cwd_outside_workspace: false,
        note: Some(if cancelled {
            "command cancelled before execution"
        } else {
            "job deadline reached before command execution"
        }),
        job_id: None,
    })
}

pub(crate) async fn run_claimed_command(
    engine: &WorkspaceEngine,
    claim: SessionClaim,
    command: &str,
    timeout_ms: Option<u64>,
    ctx: &ExecutionContext,
    mode: OutputMode,
) -> Result<SessionCommandOutput, ToolError> {
    let requested = Duration::from_millis(command_timeout_ms(timeout_ms));
    let cmd_ctx = ctx.with_timeout(requested);
    let (mut shell, masked_entries) = {
        let mut s = claim
            .session
            .lock()
            .map_err(|_| ToolError::Internal("session state poisoned".into()))?;
        let Some(shell) = s.shell.take() else {
            return Err(ToolError::Conflict(format!(
                "session '{}' is dead; start a new one with action=\"start_session\"",
                s.id
            )));
        };
        (shell, s.masked_entries.clone())
    };

    if cmd_ctx.is_cancelled() {
        return abort_before_write(engine, shell, &claim, true).await;
    }
    if cmd_ctx.is_expired() {
        return abort_before_write(engine, shell, &claim, false).await;
    }

    let verify = tokio::select! {
        biased;
        _ = cmd_ctx.cancel.notified() => return abort_before_write(engine, shell, &claim, true).await,
        _ = cmd_ctx.sleep_until_deadline() => return abort_before_write(engine, shell, &claim, false).await,
        res = engine.verify_execution(Some(&masked_entries)) => res,
    };
    if let Err(err) = verify {
        shell.terminate().await;
        if let Ok(mut map) = engine.sessions.lock() {
            map.remove(&claim.session_id);
        }
        return Err(err);
    }
    if cmd_ctx.is_cancelled() {
        return abort_before_write(engine, shell, &claim, true).await;
    }
    if cmd_ctx.is_expired() {
        return abort_before_write(engine, shell, &claim, false).await;
    }

    let mut output = mode.capture(SESSION_OUT_CAP);
    let line = format!("{}\n", B64.encode(command.as_bytes()));
    let run = async {
        shell.stdin.write_all(line.as_bytes()).await?;
        read_output(
            &mut shell.stdout,
            &mut shell.control,
            &mut output,
            cmd_ctx.output.as_ref(),
        )
        .await
    };

    enum Race {
        Done(std::io::Result<DoneMsg>),
        TimedOut,
        Cancelled,
    }
    let race = tokio::select! {
        biased;
        _ = cmd_ctx.cancel.notified() => Race::Cancelled,
        _ = cmd_ctx.sleep_until_deadline() => Race::TimedOut,
        res = run => Race::Done(res),
    };

    let (output, truncated, artifact) = if matches!(race, Race::Done(Ok(_))) {
        mode.finish(output, SESSION_OUT_CAP, "session.log", &engine.artifacts)
            .await
    } else {
        output.shrink_limit(SESSION_OUT_CAP);
        (output.render_string(), output.is_truncated(), None)
    };
    let artifacts = artifact.into_iter().collect();
    let result = match race {
        Race::Done(Ok(done)) => done,
        Race::Done(Err(err)) => {
            shell.terminate().await;
            return Err(ToolError::Conflict(format!(
                "session '{}' failed: {err}; start a new one with start_session",
                claim.session_id
            )));
        }
        Race::Cancelled => {
            shell.terminate().await;
            if engine.is_root_replaced() {
                if let Ok(mut map) = engine.sessions.lock() {
                    map.remove(&claim.session_id);
                }
                return Err(ToolError::Conflict(
                    "workspace root was replaced; re-register workspace".into(),
                ));
            }
            return Ok(SessionCommandOutput {
                session_id: claim.session_id.clone(),
                timed_out: false,
                cancelled: true,
                session_dead: true,
                exit_code: None,
                output,
                truncated,
                artifacts,
                cwd: None,
                cwd_outside_workspace: false,
                note: Some(
                    "command cancelled; the session was killed — start a new one with start_session",
                ),
                job_id: None,
            });
        }
        Race::TimedOut => {
            // POSIX sh cannot timeout an in-shell eval without killing the
            // shell — the session dies with the command.
            shell.terminate().await;
            return Ok(SessionCommandOutput {
                session_id: claim.session_id.clone(),
                timed_out: true,
                cancelled: false,
                session_dead: true,
                exit_code: None,
                output,
                truncated,
                artifacts,
                cwd: None,
                cwd_outside_workspace: false,
                note: Some(
                    "command exceeded timeout; the session was killed — start a new one with start_session",
                ),
                job_id: None,
            });
        }
    };

    match result {
        DoneMsg::Done { rc, cwd } => {
            let cwd_display = cwd.display().to_string();
            let cwd_outside_workspace = !cwd.starts_with(engine.root.root());
            if let Ok(mut s) = claim.session.lock() {
                s.last_active = Instant::now();
                s.shell = Some(shell);
                s.cwd = cwd;
            }
            Ok(SessionCommandOutput {
                session_id: claim.session_id.clone(),
                timed_out: false,
                cancelled: false,
                session_dead: false,
                exit_code: Some(rc),
                output,
                truncated,
                artifacts,
                cwd: Some(cwd_display),
                cwd_outside_workspace,
                note: None,
                job_id: None,
            })
        }
        DoneMsg::ShellExited => {
            shell.terminate().await;
            Ok(SessionCommandOutput {
                session_id: claim.session_id.clone(),
                timed_out: false,
                cancelled: false,
                session_dead: true,
                exit_code: None,
                output,
                truncated,
                artifacts,
                cwd: None,
                cwd_outside_workspace: false,
                note: Some("the session shell exited; start a new one with start_session"),
                job_id: None,
            })
        }
    }
}

/// Run one shell command directly in a top-level context (used by unit tests).
#[cfg(test)]
pub(crate) async fn session_command(
    engine: &WorkspaceEngine,
    session_id: &str,
    command: &str,
    timeout_ms: Option<u64>,
) -> Result<SessionCommandOutput, ToolError> {
    let claim = claim_for_job(&engine.sessions, session_id, "direct")?;
    run_claimed_command(
        engine,
        claim,
        command,
        timeout_ms,
        &ExecutionContext::top_level(engine.root_cancel.clone()),
        OutputMode::Auto,
    )
    .await
}

/// Terminate an idle session (idempotent — closing a dead/missing session is a no-op).
/// Busy sessions fail immediately without waiting on execution locks.
pub(crate) async fn close_session(
    map: &SessionMap,
    session_id: &str,
) -> Result<SessionClosed, ToolError> {
    let shell = {
        let mut sessions = map
            .lock()
            .map_err(|_| ToolError::Internal("session map poisoned".into()))?;
        if let Some(session) = sessions.get(session_id) {
            let mut s = session
                .lock()
                .map_err(|_| ToolError::Internal("session state poisoned".into()))?;
            if let Some(active) = s.slot.active_job() {
                return Err(ToolError::Busy(format!(
                    "session '{session_id}' is busy with job '{active}'; cancel the active job first via jobs action=\"cancel\""
                )));
            }
            let shell = s.shell.take();
            drop(s);
            sessions.remove(session_id);
            shell
        } else {
            None
        }
    };
    if let Some(shell) = shell {
        shell.terminate().await;
    }
    Ok(SessionClosed {
        session_id: session_id.into(),
    })
}

/// Look up a live session entry by id.
pub(crate) fn lookup(map: &SessionMap, session_id: &str) -> Result<Arc<Mutex<Session>>, ToolError> {
    map.lock()
        .map_err(|_| ToolError::Internal("session map poisoned".into()))?
        .get(session_id)
        .cloned()
        .ok_or_else(|| {
            ToolError::InvalidInput(format!(
                "unknown session '{session_id}'; start one with action=\"start_session\""
            ))
        })
}

/// Close all live sessions immediately (used on root replacement or teardown).
pub(crate) async fn terminate_all(map: &SessionMap) {
    let sessions: Vec<Arc<Mutex<Session>>> = match map.lock() {
        Ok(mut g) => g.drain().map(|(_, sess)| sess).collect(),
        Err(_) => return,
    };
    for session in sessions {
        let shell = session.lock().ok().and_then(|mut s| s.shell.take());
        if let Some(shell) = shell {
            shell.terminate().await;
        }
    }
}

fn remove_dead(sessions: &mut Sessions) {
    sessions.retain(|_, sess| {
        sess.try_lock()
            .map(|s| s.shell.is_some() || s.slot.active_job().is_some())
            .unwrap_or(true)
    });
}

pub(crate) fn reap_idle_once(map: &SessionMap, ttl: Duration) -> Vec<tokio::task::JoinHandle<()>> {
    let sessions: Vec<Arc<Mutex<Session>>> = match map.lock() {
        Ok(g) => g.values().cloned().collect(),
        Err(_) => return Vec::new(),
    };
    let mut terminated = Vec::new();
    for session in sessions {
        let shell = session.lock().ok().and_then(|mut s| {
            if s.slot.active_job().is_none() && s.last_active.elapsed() > ttl {
                s.shell.take()
            } else {
                None
            }
        });
        if let Some(shell) = shell {
            terminated.push(tokio::spawn(shell.terminate()));
        }
    }
    if let Ok(mut g) = map.lock() {
        remove_dead(&mut g);
    }
    terminated
}

/// Close sessions idle longer than [`SESSION_IDLE_TTL`]; runs every 60s
/// until the session map is dropped.
pub(crate) fn spawn_idle_reaper(map: SessionMap) -> tokio::task::JoinHandle<()> {
    let weak = Arc::downgrade(&map);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let Some(map) = weak.upgrade() else { return };
            for handle in reap_idle_once(&map, SESSION_IDLE_TTL) {
                let _ = handle.await;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{
        MAX_SESSIONS, SESSION_OUT_CAP, close_session, session_command, start_session, terminate_all,
    };
    use crate::ToolError;
    use crate::test_support::TempDir;

    #[tokio::test]
    async fn closing_a_session_twice_is_a_noop() {
        let ws = TempDir::new("session-close");
        let Some(engine) = ws.read_exec_engine() else {
            return;
        };
        let id = start_session(&engine, None).await.unwrap().session_id;
        let first = close_session(&engine.sessions, &id).await.unwrap();
        assert_eq!(first, close_session(&engine.sessions, &id).await.unwrap());
        assert!(engine.sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn session_output_is_complete_and_stays_with_its_command() {
        let ws = TempDir::new("byte-output");
        let Some(engine) = ws.read_exec_engine() else {
            return;
        };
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
        let ws = TempDir::new("session-limit");
        let Some(engine) = ws.read_exec_engine() else {
            return;
        };

        let mut starts = tokio::task::JoinSet::new();
        for _ in 0..=MAX_SESSIONS {
            let engine = Arc::clone(&engine);
            starts.spawn(async move { start_session(&engine, None).await });
        }
        let mut refused = 0;
        while let Some(result) = starts.join_next().await {
            match result.unwrap() {
                Ok(_) => {}
                Err(ToolError::Busy(msg)) if msg.contains("session limit") => refused += 1,
                Err(err) => panic!("unexpected session error: {err}"),
            }
        }
        let live = engine.sessions.lock().unwrap().len();
        terminate_all(&engine.sessions).await;
        assert_eq!((live, refused), (MAX_SESSIONS, 1));
    }
}
