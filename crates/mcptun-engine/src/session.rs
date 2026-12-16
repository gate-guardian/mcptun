//! Persistent sandboxed `sh` sessions behind `run_command`.
//!
//! A resident shell evaluates base64-encoded commands and merges stderr into
//! stdout. The completion record follows the last output byte on the same
//! pipe, so it cannot overtake a partial line or a slow output reader.

use std::any::Any;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout};

use crate::WorkspaceEngine;
use crate::boundary::{ToolError, ensure_directory};
use crate::capbuf::CappedBuffer;
use crate::exec::{ProcessGroup, sandbox_program_command};
use crate::sandbox::MaskedEntries;
use crate::sandbox::linux::SHELL_PROGRAM;

pub(crate) const SESSION_OUT_CAP: usize = 64 * 1024;
pub(crate) const MAX_SESSIONS: usize = 8;
pub(crate) const SESSION_IDLE_TTL: Duration = Duration::from_secs(300);
const SESSION_CMD_DEFAULT_MS: u64 = 60_000;
const SESSION_CMD_MAX_MS: u64 = 300_000;

type Sessions = std::collections::HashMap<String, Arc<tokio::sync::Mutex<Session>>>;

/// All live sessions of one workspace engine.
pub(crate) type SessionMap = Arc<Mutex<Sessions>>;

#[derive(Debug)]
enum DoneMsg {
    /// Marker received: exit code + base64 cwd (empty = decode-free default).
    Done { rc: i32, cwd_b64: String },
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
}

struct Shell {
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    marker: Vec<u8>,
    group: ProcessGroup,
    child: Child,
    _guards: Vec<Box<dyn Any + Send>>,
}

impl Shell {
    async fn terminate(mut self) {
        self.group.terminate();
        let _ = self.child.kill().await;
    }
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
    pub session_dead: bool,
    pub exit_code: Option<i32>,
    pub output: String,
    pub truncated: bool,
    pub cwd: Option<String>,
    pub cwd_outside_workspace: bool,
    pub note: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionClosed {
    pub session_id: String,
    pub closed: bool,
    pub was_alive: bool,
}

fn session_loop_script(marker: &str) -> String {
    format!(
        "while IFS= read -r mcptun_line; do\n\
         \x20 mcptun_cmd=$(printf %s \"$mcptun_line\" | base64 -d 2>/dev/null)\n\
         \x20 if [ $? -ne 0 ]; then printf '\\000{marker} 98 \\n'; continue; fi\n\
         \x20 eval \"$mcptun_cmd\" 2>&1\n\
         \x20 mcptun_rc=$?\n\
         \x20 mcptun_cwd64=$(pwd | base64 | tr -d '\\n')\n\
         \x20 printf '\\000{marker} %s %s\\n' \"$mcptun_rc\" \"$mcptun_cwd64\"\n\
         done\n"
    )
}

async fn read_output(
    reader: &mut (impl AsyncBufRead + Unpin),
    marker: &[u8],
    output: &mut CappedBuffer,
) -> std::io::Result<DoneMsg> {
    // Only the initial byte of the per-shell marker is NUL. Retain a possible
    // prefix across reads and release it as data on a mismatch.
    let mut matched = 0;
    while matched < marker.len() {
        let bytes = reader.fill_buf().await?;
        if bytes.is_empty() {
            output.push(&marker[..matched]);
            return Ok(DoneMsg::ShellExited);
        }
        if matched == 0 && bytes[0] != 0 {
            let n = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            output.push(&bytes[..n]);
            reader.consume(n);
            continue;
        }
        let n = bytes
            .iter()
            .zip(&marker[matched..])
            .take_while(|(a, b)| a == b)
            .count();
        if n == 0 {
            output.push(&marker[..matched]);
            matched = 0;
        } else {
            matched += n;
            reader.consume(n);
        }
    }
    let mut record = String::new();
    reader.take(16 * 1024).read_line(&mut record).await?;
    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid session completion record",
        )
    };
    let (code, cwd) = record
        .strip_suffix('\n')
        .and_then(|s| s.split_once(' '))
        .ok_or_else(invalid)?;
    Ok(DoneMsg::Done {
        rc: code.parse().map_err(|_| invalid())?,
        cwd_b64: cwd.into(),
    })
}

/// Spawn a resident `sh` under the workspace sandbox. Requires exec
/// capability (checked by the tool's spec gate and runtime scan before spawn).
pub(crate) async fn start_session(
    engine: &WorkspaceEngine,
    cwd_rel: Option<&str>,
) -> Result<SessionStarted, ToolError> {
    let cwd = engine.root.resolve_existing(cwd_rel.unwrap_or("."))?;
    ensure_directory(&cwd)?;

    let id = format!("sess_{}", uuid::Uuid::new_v4().simple());
    let marker = format!("__MCPTUN_DONE_{}", uuid::Uuid::new_v4().simple());
    let script = session_loop_script(&marker);

    let mut prepared =
        sandbox_program_command(engine, SHELL_PROGRAM, &[String::from("-c"), script], &cwd).await?;
    let backend_name = prepared.backend;
    let masked_entries = std::mem::take(&mut prepared.masked_entries);
    prepared.cmd.stdin(std::process::Stdio::piped());
    prepared.cmd.stdout(std::process::Stdio::piped());
    prepared.cmd.stderr(std::process::Stdio::null());
    prepared.cmd.kill_on_drop(true);

    // Serialize admission and insertion after the asynchronous scan, including
    // against the session drain on root replacement. No awaits under this lock.
    let mut sessions = engine
        .sessions
        .lock()
        .map_err(|_| ToolError::Internal("session map poisoned".into()))?;
    if engine.is_root_replaced() {
        return Err(ToolError::Conflict(
            "workspace root was replaced; re-register workspace".into(),
        ));
    }
    if sessions.len() >= MAX_SESSIONS {
        remove_dead(&mut sessions);
    }
    if sessions.len() >= MAX_SESSIONS {
        return Err(ToolError::Internal(format!(
            "session limit reached ({MAX_SESSIONS}); close idle sessions via run_command action=\"close_session\""
        )));
    }

    let mut child = prepared.cmd.spawn().map_err(|e| {
        ToolError::Io(std::io::Error::other(format!(
            "failed to spawn session shell: {e}"
        )))
    })?;
    // Landlock children get their own pgid (setpgid in pre_exec) so the whole
    // session tree can be killed; bwrap kills via the namespace init.
    let group = prepared.process_group(&child);

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| ToolError::Io(std::io::Error::other("missing session stdout")))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| ToolError::Io(std::io::Error::other("missing session stdin")))?;

    let session = Arc::new(tokio::sync::Mutex::new(Session {
        id: id.clone(),
        shell: Some(Shell {
            stdin,
            stdout: BufReader::new(stdout),
            marker: format!("\0{marker} ").into_bytes(),
            child,
            group,
            _guards: prepared.guards,
        }),
        cwd: cwd.clone(),
        last_active: Instant::now(),
        masked_entries,
        backend: backend_name,
    }));

    sessions.insert(id.clone(), session);

    Ok(SessionStarted {
        session_id: id,
        backend: backend_name,
        cwd: cwd.display().to_string(),
    })
}

/// Run one shell command inside a session; the session mutex serializes
/// re-verification and stdin writes so stale sessions die before executing.
pub(crate) async fn session_command(
    engine: &WorkspaceEngine,
    session_id: &str,
    command: &str,
    timeout_ms: Option<u64>,
) -> Result<SessionCommandOutput, ToolError> {
    let timeout = Duration::from_millis(
        timeout_ms
            .unwrap_or(SESSION_CMD_DEFAULT_MS)
            .clamp(100, SESSION_CMD_MAX_MS),
    );
    let session = lookup(&engine.sessions, session_id)?;
    let mut s = session.lock().await;
    // Return the shell to the session only after its completion record. A
    // cancelled future drops the in-flight shell instead of reusing stale I/O.
    let mut shell = s.shell.take().ok_or_else(|| {
        ToolError::Conflict(format!(
            "session '{}' is dead; start a new one with action=\"start_session\"",
            s.id
        ))
    })?;

    if let Err(err) = engine.verify_execution(Some(&s.masked_entries)).await {
        shell.terminate().await;
        let dead_id = s.id.clone();
        drop(s);
        if let Ok(mut map) = engine.sessions.lock() {
            map.remove(&dead_id);
        }
        return Err(err);
    }

    let mut output = CappedBuffer::new(SESSION_OUT_CAP);
    let line = format!("{}\n", B64.encode(command.as_bytes()));
    let run = async {
        shell.stdin.write_all(line.as_bytes()).await?;
        read_output(&mut shell.stdout, &shell.marker, &mut output).await
    };
    let result = match tokio::time::timeout(timeout, run).await {
        Ok(Ok(done)) => done,
        Ok(Err(err)) => {
            shell.terminate().await;
            return Err(ToolError::Conflict(format!(
                "session '{}' failed: {err}; start a new one with start_session",
                s.id
            )));
        }
        Err(_) => {
            // POSIX sh cannot timeout an in-shell eval without killing the
            // shell — the session dies with the command.
            shell.terminate().await;
            return Ok(SessionCommandOutput {
                session_id: s.id.clone(),
                timed_out: true,
                session_dead: true,
                exit_code: None,
                output: output.render_string(),
                truncated: output.is_truncated(),
                cwd: None,
                cwd_outside_workspace: false,
                note: Some(
                    "command exceeded timeout; the session was killed — start a new one with start_session",
                ),
            });
        }
    };

    s.last_active = Instant::now();
    match result {
        DoneMsg::Done { rc, cwd_b64 } => {
            s.shell = Some(shell);
            let cwd_outside = match B64.decode(cwd_b64.as_bytes()) {
                Ok(bytes) => {
                    // `pwd` emits a trailing newline that base64 round-trips.
                    let cwd = PathBuf::from(
                        String::from_utf8_lossy(bytes.strip_suffix(b"\n").unwrap_or(&bytes))
                            .into_owned(),
                    );
                    s.cwd = cwd.clone();
                    !cwd.starts_with(engine.root.root())
                }
                Err(_) => false,
            };
            Ok(SessionCommandOutput {
                session_id: s.id.clone(),
                timed_out: false,
                session_dead: false,
                exit_code: Some(rc),
                output: output.render_string(),
                truncated: output.is_truncated(),
                cwd: Some(s.cwd.display().to_string()),
                cwd_outside_workspace: cwd_outside,
                note: None,
            })
        }
        DoneMsg::ShellExited => {
            shell.terminate().await;
            Ok(SessionCommandOutput {
                session_id: s.id.clone(),
                timed_out: false,
                session_dead: true,
                exit_code: None,
                output: output.render_string(),
                truncated: output.is_truncated(),
                cwd: None,
                cwd_outside_workspace: false,
                note: Some("the session shell exited; start a new one with start_session"),
            })
        }
    }
}

/// Terminate a session (idempotent — closing a dead session is a no-op).
pub(crate) async fn close_session(
    map: &SessionMap,
    session_id: &str,
) -> Result<SessionClosed, ToolError> {
    let session = lookup(map, session_id)?;
    let mut s = session.lock().await;
    let id = s.id.clone();
    let was_alive = s.shell.is_some();
    if let Some(shell) = s.shell.take() {
        shell.terminate().await;
    }
    drop(s);
    if let Ok(mut sessions) = map.lock() {
        sessions.remove(&id);
    }
    Ok(SessionClosed {
        session_id: id,
        closed: true,
        was_alive,
    })
}

/// Look up a live session entry by id.
pub(crate) fn lookup(
    map: &SessionMap,
    session_id: &str,
) -> Result<Arc<tokio::sync::Mutex<Session>>, ToolError> {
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
    let sessions: Vec<Arc<tokio::sync::Mutex<Session>>> = match map.lock() {
        Ok(mut g) => g.drain().map(|(_, sess)| sess).collect(),
        Err(_) => return,
    };
    for session in sessions {
        let mut s = session.lock().await;
        if let Some(shell) = s.shell.take() {
            shell.terminate().await;
        }
    }
}

fn remove_dead(sessions: &mut Sessions) {
    sessions.retain(|_, sess| sess.try_lock().map(|s| s.shell.is_some()).unwrap_or(true));
}

/// Close sessions idle longer than [`SESSION_IDLE_TTL`]; runs every 60s
/// until the session map is dropped.
pub(crate) fn spawn_idle_reaper(map: SessionMap) -> tokio::task::JoinHandle<()> {
    let weak = Arc::downgrade(&map);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let Some(map) = weak.upgrade() else { return };
            let sessions: Vec<Arc<tokio::sync::Mutex<Session>>> = match map.lock() {
                Ok(g) => g.values().cloned().collect(),
                Err(_) => return,
            };
            for session in sessions {
                let mut s = session.lock().await;
                if s.last_active.elapsed() > SESSION_IDLE_TTL
                    && let Some(shell) = s.shell.take()
                {
                    shell.terminate().await;
                }
            }
            // Remove dead entries so the map stays small.
            if let Ok(mut g) = map.lock() {
                remove_dead(&mut g);
            }
        }
    })
}

#[tokio::test]
async fn completion_marker_may_span_reads_without_eating_output() {
    let bytes = b"a\0part\0\0partial!\0partial 7 Lwo=\nnext\0part";
    for size in 1..=bytes.len() {
        let mut reader = BufReader::with_capacity(size, &bytes[..]);
        let mut output = CappedBuffer::new(100);
        let done = read_output(&mut reader, b"\0partial ", &mut output)
            .await
            .unwrap();
        assert!(matches!(done, DoneMsg::Done {rc: 7, cwd_b64} if cwd_b64 == "Lwo="));
        assert_eq!(output.render(), b"a\0part\0\0partial!");
        let mut next = CappedBuffer::new(100);
        let done = read_output(&mut reader, b"\0partial ", &mut next)
            .await
            .unwrap();
        assert!(matches!(done, DoneMsg::ShellExited));
        assert_eq!(next.render(), b"next\0part");
    }
}
