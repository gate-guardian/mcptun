//! ACP v1 over newline-delimited JSON-RPC. Only public text and tool progress leave the adapter.

use std::time::Duration;

use mcptun_runtime::capbuf::CappedBuffer;
use mcptun_runtime::context::ExecutionContext;
use mcptun_runtime::events::StreamKind;
use mcptun_runtime::process::ManagedChild;
use mcptun_runtime::report::{Outcome, Report};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStdin, ChildStdout};
use tokio::time::timeout;

use super::{failure, unknown};

const MAX_LINE: usize = 1024 * 1024;
const HANDSHAKE: Duration = Duration::from_secs(15);
const CANCEL_GRACE: Duration = Duration::from_secs(2);
pub(super) const LOST: &str =
    "ACP result unconfirmed; inspect shared changes before retrying with a new agent";

pub(super) enum Error {
    Lost,
    Rejected,
    Authentication,
}

type Result<T> = std::result::Result<T, Error>;

pub(super) struct Client {
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    line: Vec<u8>,
    cwd: String,
    session: Option<String>,
    id: u64,
}

struct Progress<'a> {
    ctx: &'a ExecutionContext,
    text: CappedBuffer,
    denied: bool,
}

impl Progress<'_> {
    fn emit(&self, stream: StreamKind, text: &str) {
        if let Some(output) = &self.ctx.output {
            output.emit(stream, text);
        }
    }

    fn update(&mut self, update: &Value) {
        match update["sessionUpdate"].as_str() {
            Some("agent_message_chunk") if update["content"]["type"] == "text" => {
                if let Some(text) = update["content"]["text"].as_str() {
                    self.text.push(text.as_bytes());
                    if let Some(output) = &self.ctx.output {
                        output.emit_output(StreamKind::Combined, text);
                    }
                }
            }
            Some("tool_call" | "tool_call_update") => {
                let field = |key: &str| {
                    update[key]
                        .as_str()
                        .unwrap_or("")
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(256)
                        .collect::<String>()
                };
                self.emit(
                    StreamKind::System,
                    &format!(
                        "tool={} status={} {}\n",
                        field("toolCallId"),
                        field("status"),
                        field("title")
                    ),
                );
            }
            _ => {}
        }
    }

    fn finish(self, mut report: Report) -> Report {
        if self.text.is_truncated() {
            report.facts.insert("truncated".into(), json!(true));
        }
        let output = self.text.render_string();
        if !output.is_empty() {
            if report.text.is_empty() {
                report.text = output;
            } else {
                report.text.push('\n');
                report.text.push_str(&output);
            }
        }
        report
    }
}

impl Client {
    pub(super) fn new(child: &mut ManagedChild, cwd: String) -> Self {
        Self {
            input: child.take_stdin().expect("piped ACP input"),
            output: BufReader::new(child.take_stdout().expect("piped ACP output")),
            line: Vec::new(),
            cwd,
            session: None,
            id: 0,
        }
    }

    async fn send(&mut self, message: Value) -> Result<()> {
        let mut bytes = serde_json::to_vec(&message).map_err(|_| Error::Lost)?;
        bytes.push(b'\n');
        self.input.write_all(&bytes).await.map_err(|_| Error::Lost)
    }

    async fn request(&mut self, method: &str, params: Value) -> Result<()> {
        self.id += 1;
        self.send(json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params}))
            .await
    }

    // A cancelled read (idle -> prompt, prompt -> cancel) retains partial framing.
    async fn read(&mut self) -> Result<Value> {
        let mut reader = (&mut self.output).take((MAX_LINE + 1 - self.line.len()) as u64);
        reader
            .read_until(b'\n', &mut self.line)
            .await
            .map_err(|_| Error::Lost)?;
        if self.line.len() > MAX_LINE || self.line.last() != Some(&b'\n') {
            return Err(Error::Lost);
        }
        let msg: Value = serde_json::from_slice(&self.line).map_err(|_| Error::Lost)?;
        self.line.clear();
        if msg["jsonrpc"] != "2.0" {
            return Err(Error::Lost);
        }
        Ok(msg)
    }

    pub(super) async fn idle(&mut self) -> Result<()> {
        let msg = self.read().await?;
        if msg.get("id").is_some() {
            return Err(Error::Lost);
        }
        Ok(())
    }

    async fn response(&mut self, mut progress: Option<&mut Progress<'_>>) -> Result<Value> {
        loop {
            let msg = self.read().await?;
            if let Some(method) = msg["method"].as_str() {
                let params = &msg["params"];
                let matches = self
                    .session
                    .as_ref()
                    .is_some_and(|id| params["sessionId"] == *id);
                if let Some(id) = msg.get("id") {
                    let reply = if method == "session/request_permission" && matches {
                        if let Some(p) = &mut progress {
                            p.denied = true;
                            p.emit(
                                StreamKind::System,
                                "permission blocked: local approval required\n",
                            );
                        }
                        json!({"jsonrpc":"2.0","id":id,"result":{"outcome":{"outcome":"cancelled"}}})
                    } else {
                        json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"Method not found"}})
                    };
                    self.send(reply).await?;
                } else if method == "session/update"
                    && matches
                    && let Some(p) = &mut progress
                {
                    p.update(&params["update"]);
                }
                continue;
            }
            if msg["id"] != self.id {
                return Err(Error::Lost);
            }
            if let Some(error) = msg.get("error") {
                return Err(if error["code"] == -32000 {
                    Error::Authentication
                } else {
                    Error::Rejected
                });
            }
            return msg.get("result").cloned().ok_or(Error::Lost);
        }
    }

    async fn initialize(&mut self) -> Result<()> {
        self.request(
            "initialize",
            json!({
                "protocolVersion":1, "clientCapabilities":{},
                "clientInfo":{"name":"mcptun","version":env!("CARGO_PKG_VERSION")}
            }),
        )
        .await?;
        if self.response(None).await?["protocolVersion"] != 1 {
            return Err(Error::Rejected);
        }
        self.request("session/new", json!({"cwd":self.cwd,"mcpServers":[]}))
            .await?;
        let result = self.response(None).await?;
        let id = result["sessionId"]
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or(Error::Lost)?;
        self.session = Some(id.to_owned());
        Ok(())
    }

    pub(super) async fn turn(&mut self, ctx: &ExecutionContext, prompt: String) -> Report {
        if self.session.is_none() {
            tokio::select! {
                biased;
                stopped = interrupted(ctx) => return stopped.into(),
                init = timeout(HANDSHAKE, self.initialize()) => match init {
                    Ok(Ok(())) => {}
                    Ok(Err(Error::Authentication)) => return failure("ACP authentication required; configure credentials in the local preset"),
                    Ok(Err(_)) => return failure("ACP initialization failed; check the local ACP v1 preset and credentials"),
                    Err(_) => return failure("ACP handshake timed out; check the local provider"),
                }
            }
        }
        let params = json!({"sessionId":self.session,"prompt":[{"type":"text","text":prompt}]});
        tokio::select! {
            biased;
            stopped = interrupted(ctx) => return stopped.into(),
            sent = self.request("session/prompt", params) => if sent.is_err() {
                return unknown(LOST);
            }
        }
        let mut progress = Progress {
            ctx,
            text: CappedBuffer::new(60 * 1024),
            denied: false,
        };
        let (response, stop) = tokio::select! {
            biased;
            stopped = interrupted(ctx) => {
                let reply = timeout(CANCEL_GRACE, async {
                    self.send(json!({"jsonrpc":"2.0","method":"session/cancel","params":{"sessionId":self.session}})).await?;
                    self.response(Some(&mut progress)).await
                }).await.unwrap_or(Err(Error::Lost));
                (reply, Some(stopped))
            }
            reply = self.response(Some(&mut progress)) => (reply, None)
        };
        let report = match response {
            Err(Error::Lost) => unknown(LOST),
            Err(_) if stop.is_some() => unknown(LOST),
            Err(Error::Authentication) => {
                failure("ACP authentication required; check the local preset")
            }
            Err(Error::Rejected) => {
                failure("ACP agent rejected the prompt; check the local provider")
            }
            Ok(reply) => match (reply["stopReason"].as_str(), stop) {
                (Some("cancelled"), Some(reason)) => reason.into(),
                _ if progress.denied => {
                    failure("ACP requires local permission; interactive approval is unavailable")
                }
                (Some("end_turn"), _) => Report::from(String::new()),
                (Some("cancelled"), _) => Outcome::Cancelled.into(),
                (Some("refusal"), _) => failure("ACP agent refused the prompt"),
                (Some("max_tokens" | "max_turn_requests"), _) => {
                    failure("ACP agent reached its turn limit")
                }
                _ => unknown(LOST),
            },
        };
        progress.finish(report)
    }
}

async fn interrupted(ctx: &ExecutionContext) -> Outcome {
    tokio::select! {
        biased;
        _ = ctx.cancel.notified() => Outcome::Cancelled,
        _ = ctx.sleep_until_deadline() => Outcome::Timeout,
    }
}
