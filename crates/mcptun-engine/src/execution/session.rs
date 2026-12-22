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

use super::ExecutionBinding;
use crate::Mount;
use crate::ToolError;
use crate::execution::command_output::OutputMode;

use mcptun_runtime::context::{EventEmitter, ExecutionContext};
use mcptun_runtime::events::{StreamKind, Utf8StreamDecoder};
use mcptun_runtime::process::{ManagedChild, spawn_tokio};

use super::command_output::{Capture, SavedOutput};

pub(crate) const SESSION_OUT_CAP: usize = 64 * 1024;
pub(crate) const MAX_SESSIONS: usize = 8;
pub(crate) const SESSION_IDLE_TTL: Duration = Duration::from_secs(300);
const SESSION_CMD_DEFAULT_MS: u64 = 60_000;
pub(crate) const SESSION_CMD_MAX_MS: u64 = 300_000;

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
    workspace: Arc<mcptun_workspace::WorkspaceHandle>,
    pub id: String,
    shell: Option<Shell>,
    cwd: String,
    last_active: Instant,
    git: Option<(u64, u64)>,
    home_grants: mcptun_sandbox::HomeGrants,
    backend: &'static str,
    slot: SessionSlot,
}

struct Shell {
    stdin: ChildStdin,
    stdout: ChildStdout,
    control: BufReader<ChildStderr>,
    process: ManagedChild,
    _resources: mcptun_sandbox::LaunchResources,
    _slot: tokio::sync::OwnedSemaphorePermit,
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
    pub outputs: Vec<SavedOutput>,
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
printf '0 %s\000' "$PWD" >&2
while IFS= read -r mcptun_line; do
    mcptun_cmd=$(printf %s "$mcptun_line" | base64 -d 2>/dev/null) || exit 98
    eval "$mcptun_cmd" </dev/null 2>&1
    printf '%s %s\000' "$?" "$PWD" >&2
done
"#;

async fn read_output(
    stdout: &mut ChildStdout,
    control: &mut BufReader<ChildStderr>,
    output: &mut Capture,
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
                output.push(slice).await;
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
        output.push(slice).await;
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
    engine: &Mount,
    cwd_rel: Option<&str>,
    read_dirs: &[String],
    write_dirs: &[String],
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

    let binding = ExecutionBinding::resolve(engine, cwd_rel)?;
    let id = format!("sess_{}", uuid::Uuid::new_v4().simple());
    let shell_args = [String::from("-c"), SESSION_LOOP.into()];
    let mut prepared = tokio::select! {
        biased;
        _ = ctx.cancel.notified() => return abort_cancelled(),
        _ = ctx.sleep_until_deadline() => return Ok(StartSessionOutcome::TimedOut),
        res = binding.prepare(engine,"sh",&shell_args,super::Launch::Session(&id),read_dirs,write_dirs) => res?,
    };
    let ExecutionBinding { workspace, cwd } = binding;
    if ctx.is_cancelled() {
        return abort_cancelled();
    }
    if ctx.is_expired() {
        return Ok(StartSessionOutcome::TimedOut);
    }

    let backend_name = engine.backend_name();
    prepared.cmd.stdin(std::process::Stdio::piped());
    prepared.cmd.stdout(std::process::Stdio::piped());
    prepared.cmd.stderr(std::process::Stdio::piped());

    // Reserve capacity before running project hooks. Publish only ready shells.
    let slot = engine.execution.session_slots.clone().try_acquire_owned()
        .map_err(|_| ToolError::Busy(format!(
            "session limit reached ({MAX_SESSIONS}); close idle sessions via shell action=\"close\""
        )))?;
    engine.check_root_live()?;
    let child = spawn_tokio(prepared.cmd).map_err(|e| {
        ToolError::Io(std::io::Error::other(format!(
            "failed to spawn session shell: {e}"
        )))
    })?;
    let mut process = ManagedChild::from_child(child, engine.capabilities().is_full_access());
    let stdout = process
        .take_stdout()
        .ok_or_else(|| ToolError::Io(std::io::Error::other("missing session stdout")))?;
    let stdin = process
        .take_stdin()
        .ok_or_else(|| ToolError::Io(std::io::Error::other("missing session stdin")))?;
    let stderr = process
        .take_stderr()
        .ok_or_else(|| ToolError::Io(std::io::Error::other("missing session control stderr")))?;

    let mut shell = Shell {
        stdin,
        stdout,
        control: BufReader::new(stderr),
        process,
        _resources: prepared.resources,
        _slot: slot,
    };
    let mut startup = Capture::new(4096);
    let ready = tokio::select! {
        biased;
        _ = ctx.cancel.notified() => return abort_cancelled(),
        _ = ctx.sleep_until_deadline() => return Ok(StartSessionOutcome::TimedOut),
        err = super::environment::invalidated(&workspace) => return Err(err),
        result = read_output(&mut shell.stdout, &mut shell.control, &mut startup, None) => result?,
    };
    if !matches!(ready, DoneMsg::Done { rc: 0, .. }) {
        startup.end_stream();
        let (details, _, _) = startup
            .finish(OutputMode::Auto, "startup.log", &engine.tasks.outputs)
            .await;
        return Err(ToolError::InvalidInput(format!(
            "shell startup failed; check the project environment: {details}"
        )));
    }
    let mut sessions = engine
        .execution
        .sessions
        .lock()
        .map_err(|_| ToolError::Internal("session map poisoned".into()))?;
    engine.check_root_live()?;
    if sessions.len() >= MAX_SESSIONS {
        remove_dead(&mut sessions);
    }
    let logical_cwd = workspace.display(&cwd);
    let session = Arc::new(Mutex::new(Session {
        workspace,
        id: id.clone(),
        shell: Some(shell),
        cwd: logical_cwd.clone(),
        last_active: Instant::now(),
        git: prepared.git,
        home_grants: prepared.home_grants,
        backend: backend_name,
        slot: SessionSlot::default(),
    }));

    sessions.insert(id.clone(), session);
    drop(sessions);

    engine.execution.start_reaper();

    Ok(StartSessionOutcome::Started(SessionStarted {
        session_id: id,
        backend: backend_name,
        cwd: logical_cwd,
    }))
}

#[cfg(test)]
pub(crate) async fn start_session(
    engine: &Mount,
    cwd_rel: Option<&str>,
) -> Result<SessionStarted, ToolError> {
    let ctx = ExecutionContext::top_level(engine.lifecycle.root_cancel.clone());
    match start_session_in_context(engine, cwd_rel, &[], &[], &ctx).await? {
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
    pub(crate) cwd: String,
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
            "session '{session_id}' is dead; start a new one with shell action=\"start\""
        )));
    }
    Ok(SessionClaim {
        cwd: s.cwd.clone(),
        session: Arc::clone(&session),
        session_id: session_id.to_string(),
        lease,
    })
}

async fn abort_before_write(
    engine: &Mount,
    shell: Shell,
    claim: &SessionClaim,
    cancelled: bool,
) -> Result<SessionCommandOutput, ToolError> {
    if engine.is_root_replaced() {
        shell.terminate().await;
        if let Ok(mut map) = engine.execution.sessions.lock() {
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
        outputs: Vec::new(),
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
    engine: &Mount,
    claim: SessionClaim,
    command: &str,
    timeout_ms: Option<u64>,
    ctx: &ExecutionContext,
    mode: OutputMode,
) -> Result<SessionCommandOutput, ToolError> {
    let requested = Duration::from_millis(command_timeout_ms(timeout_ms));
    let cmd_ctx = ctx.with_timeout(requested);
    let (mut shell, git, home_grants, workspace) = {
        let mut s = claim
            .session
            .lock()
            .map_err(|_| ToolError::Internal("session state poisoned".into()))?;
        let Some(shell) = s.shell.take() else {
            return Err(ToolError::Conflict(format!(
                "session '{}' is dead; start a new one with shell action=\"start\"",
                s.id
            )));
        };
        (shell, s.git, s.home_grants.clone(), s.workspace.clone())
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
        res = async {
            home_grants.verify().map_err(crate::isolation::sandbox_error)?;
            let verified = engine.verify_execution(&workspace).await?;
            if git != verified.and_then(|v|v.git_identity()) {
                return Err(ToolError::PermissionDenied("Git metadata changed; restart the shell".into()));
            }
            Ok(())
        } => res,
    };
    if let Err(err) = verify {
        shell.terminate().await;
        if let Ok(mut map) = engine.execution.sessions.lock() {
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

    let mut output = Capture::new(SESSION_OUT_CAP);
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
        _ = super::environment::invalidated(&workspace)=>Race::Cancelled,
        res = run => Race::Done(res),
    };

    if matches!(race, Race::Done(Ok(_))) {
        output.end_stream();
    }
    let (output, truncated, log) = output
        .finish(mode, "session.log", &engine.tasks.outputs)
        .await;
    let mut result = SessionCommandOutput {
        session_id: claim.session_id.clone(),
        timed_out: false,
        cancelled: false,
        session_dead: true,
        exit_code: None,
        output,
        truncated,
        outputs: log.into_iter().collect(),
        cwd: None,
        cwd_outside_workspace: false,
        note: None,
        job_id: None,
    };
    // After sending the command, only a completion record allows shell reuse.
    result.note = Some(match race {
        Race::Done(Ok(DoneMsg::Done { rc, cwd })) => {
            result.exit_code = Some(rc);
            result.session_dead = false;
            let logical = if cwd.starts_with(workspace.root.root()) {
                workspace.display(&cwd)
            } else {
                result.cwd_outside_workspace = true;
                cwd.display().to_string()
            };
            result.cwd = Some(logical.clone());
            if let Ok(mut session) = claim.session.lock() {
                session.last_active = Instant::now();
                session.shell = Some(shell);
                session.cwd = logical;
            }
            return Ok(result);
        }
        Race::Done(Err(err)) => {
            shell.terminate().await;
            return Err(ToolError::Conflict(format!(
                "session '{}' failed: {err}; start a new one with shell start",
                claim.session_id
            )));
        }
        Race::Done(Ok(DoneMsg::ShellExited)) => {
            "the session shell exited; start a new one with shell start"
        }
        Race::Cancelled => {
            result.cancelled = true;
            "command cancelled; the session was killed — start a new one with shell start"
        }
        Race::TimedOut => {
            result.timed_out = true;
            "command exceeded timeout; the session was killed — start a new one with shell start"
        }
    });
    shell.terminate().await;
    if result.cancelled && engine.is_root_replaced() {
        if let Ok(mut map) = engine.execution.sessions.lock() {
            map.remove(&claim.session_id);
        }
        return Err(ToolError::Conflict(
            "workspace root was replaced; re-register workspace".into(),
        ));
    }
    Ok(result)
}

/// Run one shell command directly in a top-level context (used by unit tests).
#[cfg(test)]
pub(crate) async fn session_command(
    engine: &Mount,
    session_id: &str,
    command: &str,
    timeout_ms: Option<u64>,
) -> Result<SessionCommandOutput, ToolError> {
    let claim = claim_for_job(&engine.execution.sessions, session_id, "direct")?;
    run_claimed_command(
        engine,
        claim,
        command,
        timeout_ms,
        &ExecutionContext::top_level(engine.lifecycle.root_cancel.clone()),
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
                "unknown session '{session_id}'; start one with shell action=\"start\""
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

#[derive(serde::Serialize)]
pub(crate) struct SessionInfo {
    pub session_id: String,
    pub cwd: String,
    pub state: &'static str,
    pub idle_ms: u64,
    pub job_id: Option<String>,
}

pub(crate) fn list(map: &SessionMap) -> Result<Vec<SessionInfo>, ToolError> {
    let sessions = map
        .lock()
        .map_err(|_| ToolError::Internal("session map poisoned".into()))?;
    let mut rows = Vec::new();
    for session in sessions.values() {
        let s = session
            .lock()
            .map_err(|_| ToolError::Internal("session state poisoned".into()))?;
        let job_id = s.slot.active_job().map(|id| id.to_string());
        let busy = job_id.is_some();
        if busy || s.shell.is_some() {
            rows.push(SessionInfo {
                session_id: s.id.clone(),
                cwd: s.cwd.clone(),
                state: if busy { "busy" } else { "idle" },
                idle_ms: if busy {
                    0
                } else {
                    s.last_active.elapsed().as_millis() as u64
                },
                job_id,
            });
        }
    }
    rows.sort_by(|a, b| a.session_id.cmp(&b.session_id));
    Ok(rows)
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
            if s.slot.active_job().is_none()
                && (s.last_active.elapsed() > ttl || s.workspace.verify().is_err())
            {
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
        let first = close_session(&engine.execution.sessions, &id)
            .await
            .unwrap();
        assert_eq!(
            first,
            close_session(&engine.execution.sessions, &id)
                .await
                .unwrap()
        );
        assert!(engine.execution.sessions.lock().unwrap().is_empty());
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
        let live = engine.execution.sessions.lock().unwrap().len();
        terminate_all(&engine.execution.sessions).await;
        assert_eq!((live, refused), (MAX_SESSIONS, 1));
    }
}
