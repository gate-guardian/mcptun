//! One ACP process per conversation. The owner drains idle messages and reaps on exit.

mod acp;

use std::path::Path;
use std::time::Duration;

use mcptun_engine::ToolError;
use mcptun_engine::harness::{Conversation, Harness, HarnessCapabilities, HarnessFuture};
use mcptun_runtime::admission::ScopedPermit;
use mcptun_runtime::context::ExecutionContext;
use mcptun_runtime::process::{ManagedChild, ProcessSpec, spawn_managed};
use mcptun_runtime::report::{Outcome, Report};
use tokio::sync::{mpsc, oneshot};

pub(crate) struct Acp(pub ProcessSpec);

impl Harness for Acp {
    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            adapter: "acp",
            resume: false,
            steer: false,
            cancel: true,
            incremental: true,
        }
    }

    fn open(&self, root: &Path, permit: ScopedPermit) -> Result<Box<dyn Conversation>, ToolError> {
        let cwd = root
            .to_str()
            .ok_or_else(|| ToolError::InvalidInput("ACP requires a UTF-8 workspace path".into()))?;
        let mut spec = self.0.clone();
        spec.cwd = root.to_owned();
        let mut child = spawn_managed(&spec).map_err(|_| {
            ToolError::Internal(
                "could not launch ACP agent; check the local preset and executable".into(),
            )
        })?;
        let client = acp::Client::new(&mut child, cwd.to_owned());
        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(serve(child, client, rx, permit));
        Ok(Box::new(Session(tx)))
    }
}

struct Session(mpsc::Sender<Request>);

enum Request {
    Turn(ExecutionContext, String, oneshot::Sender<Report>),
    Close(oneshot::Sender<()>),
}

impl Conversation for Session {
    fn turn(&self, ctx: ExecutionContext, prompt: String) -> HarnessFuture<'_, Report> {
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            if self.0.send(Request::Turn(ctx, prompt, tx)).await.is_err() {
                return failure("ACP process exited before this turn; start a new agent");
            }
            rx.await.unwrap_or_else(|_| {
                unknown("ACP process lost during turn; inspect changes before retrying")
            })
        })
    }

    fn is_alive(&self) -> bool {
        !self.0.is_closed()
    }

    fn close(&self) -> HarnessFuture<'_, ()> {
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            let _ = self.0.send(Request::Close(tx)).await;
            let _ = rx.await;
        })
    }
}

async fn serve(
    mut child: ManagedChild,
    mut client: acp::Client,
    mut rx: mpsc::Receiver<Request>,
    permit: ScopedPermit,
) {
    let mut closed = None;
    let mut last_turn = None;
    loop {
        tokio::select! {
            biased;
            _ = child.wait() => break,
            request = rx.recv() => match request {
                Some(Request::Turn(ctx, prompt, done)) => {
                    let turn = client.turn(&ctx, prompt);
                    tokio::pin!(turn);
                    let report = tokio::select! {
                        biased;
                        report = &mut turn => report,
                        _ = child.wait() => {
                            // Drain a final response, even if a descendant kept stdout open.
                            let result = tokio::time::timeout(Duration::from_millis(250), turn).await
                                .unwrap_or_else(|_| unknown(acp::LOST));
                            last_turn = Some((done, result));
                            break;
                        }
                    };
                    if !matches!(report.outcome, Outcome::Ok { .. }) {
                        last_turn = Some((done, report));
                        break;
                    }
                    let _ = done.send(report);
                }
                Some(Request::Close(done)) => {
                    closed = Some(done);
                    break;
                }
                None => break,
            },
            result = client.idle() => if result.is_err() { break; },
        }
    }
    rx.close();
    child.terminate_and_reap().await;
    drop(permit);
    if let Some((done, report)) = last_turn {
        let _ = done.send(report);
    }
    if let Some(done) = closed {
        let _ = done.send(());
    }
}

fn failure(reason: &str) -> Report {
    let outcome = Outcome::Error {
        error: reason.into(),
        error_code: None,
        exit_code: None,
    };
    Report::execution(reason.into(), outcome, None, None)
}

fn unknown(reason: &str) -> Report {
    Report::execution(
        reason.into(),
        Outcome::Unknown {
            error: reason.into(),
        },
        None,
        None,
    )
}

#[cfg(test)]
mod tests;
