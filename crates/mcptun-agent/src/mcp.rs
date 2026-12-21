//! An MCP tools client with a closed method set. No upstream protocol passthrough.

mod http;

use std::collections::HashSet;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use mcptun_engine::ToolError;
use mcptun_engine::upstream::{Client, Rpc, Service};
use mcptun_protocol::{ContentBlock, ToolDefinition, encoded_size};
use mcptun_runtime::process::{ManagedChild, ProcessSpec, spawn_managed};
use mcptun_runtime::report::{Outcome, Report};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStdin, ChildStdout};

const MAX_RESPONSE: usize = 32 * 1024 * 1024;
const MAX_CATALOG: usize = 4 * 1024 * 1024;
const VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];

pub(crate) enum Target {
    Stdio(ProcessSpec),
    Http { url: String, bearer: Option<String> },
}

pub(crate) struct Connector {
    pub transport: Target,
    pub session: bool,
}

enum Transport {
    Stdio {
        child: Box<ManagedChild>,
        input: ChildStdin,
        output: BufReader<ChildStdout>,
    },
    Http(http::Http),
}

struct Peer {
    transport: Transport,
    id: u64,
}

fn invalid() -> ToolError {
    ToolError::Internal(
        "invalid or incomplete MCP response; check the configured local service".into(),
    )
}

impl Service for Connector {
    fn independent(&self) -> bool {
        self.session
    }

    fn connect(&self) -> Rpc<'_, Result<Box<dyn Client>, ToolError>> {
        Box::pin(async move {
            let transport = match &self.transport {
                Target::Stdio(spec) => {
                    let mut child = spawn_managed(spec).map_err(|_| {
                        ToolError::Internal(
                            "could not launch MCP server; check the configured executable".into(),
                        )
                    })?;
                    Transport::Stdio {
                        input: child.take_stdin().expect("piped MCP input"),
                        output: BufReader::new(child.take_stdout().expect("piped MCP output")),
                        child: Box::new(child),
                    }
                }
                Target::Http { url, bearer } => {
                    Transport::Http(http::Http::new(url, bearer.as_deref())?)
                }
            };
            let mut peer = Peer { transport, id: 0 };
            let init = peer
                .request(
                    "initialize",
                    json!({
                        "protocolVersion":VERSIONS[0],"capabilities":{},
                        "clientInfo":{"name":"mcptun","version":env!("CARGO_PKG_VERSION")}
                    }),
                )
                .await?;
            let version = init["protocolVersion"]
                .as_str()
                .filter(|s| VERSIONS.contains(s))
                .ok_or_else(|| {
                    ToolError::InvalidInput("unsupported upstream MCP protocol version".into())
                })?;
            if !init["capabilities"]["tools"].is_object() {
                return Err(ToolError::InvalidInput(
                    "upstream MCP does not advertise tools".into(),
                ));
            }
            if let Transport::Http(http) = &mut peer.transport {
                http.negotiated(version, self.session)?;
            }
            peer.notify("notifications/initialized", json!({})).await?;
            Ok(Box::new(peer) as Box<dyn Client>)
        })
    }
}

async fn write(input: &mut ChildStdin, msg: &Value) -> Result<(), ToolError> {
    let mut bytes = serde_json::to_vec(msg).map_err(|_| invalid())?;
    bytes.push(b'\n');
    input.write_all(&bytes).await.map_err(|_| invalid())
}

impl Peer {
    async fn notify(&mut self, method: &str, params: Value) -> Result<(), ToolError> {
        let msg = json!({"jsonrpc":"2.0","method":method,"params":params});
        match &mut self.transport {
            Transport::Stdio { input, .. } => write(input, &msg).await,
            Transport::Http(http) => http.notify(&msg).await,
        }
    }

    async fn request(&mut self, method: &str, params: Value) -> Result<Value, ToolError> {
        self.id += 1;
        let msg = json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params});
        let mut reply = match &mut self.transport {
            Transport::Http(http) => http.request(&msg).await?,
            Transport::Stdio {
                child,
                input,
                output,
            } => {
                write(input, &msg).await?;
                let mut line = Vec::new();
                loop {
                    line.clear();
                    let mut reader = (&mut *output).take((MAX_RESPONSE + 1) as u64);
                    tokio::select! {
                        biased;
                        read = reader.read_until(b'\n', &mut line) => { read.map_err(|_| invalid())?; }
                        _ = child.wait() => return Err(invalid()),
                    }
                    if line.len() > MAX_RESPONSE || line.last() != Some(&b'\n') {
                        return Err(invalid());
                    }
                    let message: Value = serde_json::from_slice(&line).map_err(|_| invalid())?;
                    if message["jsonrpc"] != "2.0" {
                        return Err(invalid());
                    }
                    let Some(method) = message["method"].as_str() else {
                        break message;
                    };
                    if let Some(id) = message.get("id") {
                        let answer = if method == "ping" {
                            json!({"jsonrpc":"2.0","id":id,"result":{}})
                        } else {
                            json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"Method not found"}})
                        };
                        write(input, &answer).await?;
                    }
                }
            }
        };
        if reply["jsonrpc"] != "2.0" || reply["id"] != self.id || reply.get("method").is_some() {
            return Err(invalid());
        }
        if let Some(code) = reply["error"]["code"].as_i64() {
            return Err(ToolError::InvalidInput(format!(
                "MCP server rejected {method} ({code}); check mcp.describe and local configuration"
            )));
        }
        if !reply["result"].is_object() {
            return Err(invalid());
        }
        Ok(reply["result"].take())
    }

    async fn discover(&mut self) -> Result<Vec<ToolDefinition>, ToolError> {
        let mut params = json!({});
        let mut tools = Vec::new();
        let mut names = HashSet::new();
        let mut bytes = 0;
        for _ in 0..64 {
            let mut page = self.request("tools/list", params).await?;
            bytes += encoded_size(&page);
            if bytes > MAX_CATALOG {
                return Err(ToolError::InvalidInput("MCP catalog exceeds 4 MiB".into()));
            }
            let Value::Array(entries) = page["tools"].take() else {
                return Err(invalid());
            };
            for mut entry in entries {
                if !entry.is_object() || !entry["inputSchema"].is_object() {
                    return Err(invalid());
                }
                if entry["description"].is_null() {
                    entry["description"] = json!("");
                }
                let def: ToolDefinition = serde_json::from_value(entry).map_err(|_| invalid())?;
                if def.name.is_empty() || def.name.len() > 256 || !names.insert(def.name.clone()) {
                    return Err(invalid());
                }
                tools.push(def);
            }
            if page["nextCursor"].is_null() {
                return Ok(tools);
            }
            let next = page["nextCursor"].as_str().ok_or_else(invalid)?;
            params = json!({"cursor":next});
        }
        Err(ToolError::InvalidInput(
            "MCP catalog exceeds 64 pages".into(),
        ))
    }
}

impl Client for Peer {
    fn running(&mut self) -> bool {
        match &mut self.transport {
            Transport::Stdio { child, .. } => child.is_running(),
            Transport::Http(http) => !http.expired,
        }
    }

    fn catalog(&mut self) -> Rpc<'_, Result<Vec<ToolDefinition>, ToolError>> {
        Box::pin(self.discover())
    }

    fn call(&mut self, tool: String, args: Value) -> Rpc<'_, Report> {
        Box::pin(async move {
            let result = self
                .request("tools/call", json!({"name":tool,"arguments":args}))
                .await;
            match result.and_then(convert) {
                Ok(report) => report,
                Err(
                    err @ (ToolError::InvalidInput(_)
                    | ToolError::PermissionDenied(_)
                    | ToolError::Conflict(_)),
                ) => Report::execution(err.to_string(), err.into(), None, None),
                Err(_) => {
                    let error =
                        "MCP call result unconfirmed; inspect upstream state before retrying"
                            .to_owned();
                    Report::execution(error.clone(), Outcome::Unknown { error }, None, None)
                }
            }
        })
    }

    fn cancel(&mut self) -> Rpc<'_, bool> {
        Box::pin(async move {
            let _ = self
                .notify(
                    "notifications/cancelled",
                    json!({"requestId":self.id, "reason":"job cancelled or execution deadline reached"}),
                )
                .await;
            if let Transport::Stdio { child, .. } = &mut self.transport {
                child.terminate_and_reap().await;
                true
            } else {
                false
            }
        })
    }

    fn close(&mut self) -> Rpc<'_, ()> {
        Box::pin(async move {
            match &mut self.transport {
                Transport::Stdio { child, .. } => child.terminate_and_reap().await,
                Transport::Http(http) => http.close().await,
            }
        })
    }
}

fn convert(mut result: Value) -> Result<Report, ToolError> {
    let mut report = Report::from(String::new());
    if let Some(flag) = result.get("isError")
        && flag.as_bool().ok_or_else(invalid)?
    {
        report.outcome = Outcome::Error {
            error: "upstream MCP tool failed".into(),
            error_code: None,
            exit_code: None,
        };
    }
    if let Some(structured) = result.get_mut("structuredContent") {
        report.facts.insert("result".into(), structured.take());
    }
    let Some(blocks) = result["content"].as_array() else {
        return Err(invalid());
    };
    for block in blocks {
        let text = match block["type"].as_str() {
            Some("text") => block["text"].as_str().ok_or_else(invalid)?.to_owned(),
            Some(kind @ ("image" | "audio")) => {
                let data = block["data"].as_str().ok_or_else(invalid)?;
                let mime_type = block["mimeType"].as_str().ok_or_else(invalid)?;
                if STANDARD.decode(data).is_err() || !mime_type.starts_with(&format!("{kind}/")) {
                    "Invalid MCP media block omitted".to_owned()
                } else {
                    let data = data.to_owned();
                    let mime_type = mime_type.to_owned();
                    report.attachments.push(if kind == "image" {
                        ContentBlock::Image { data, mime_type }
                    } else {
                        ContentBlock::Audio { data, mime_type }
                    });
                    continue;
                }
            }
            Some("resource") => block["resource"]["text"]
                .as_str()
                .unwrap_or("Non-text upstream resource omitted")
                .to_owned(),
            Some("resource_link") => format!(
                "Upstream resource: {} (not fetched)",
                block["name"].as_str().unwrap_or("unnamed")
            ),
            _ => "Unsupported MCP content omitted".into(),
        };
        if !report.text.is_empty() {
            report.text.push('\n');
        }
        report.text.push_str(&text);
    }
    if report.text.is_empty()
        && let Some(value) = report.facts.get("result")
    {
        report.text = value.to_string();
    }
    Ok(report)
}
