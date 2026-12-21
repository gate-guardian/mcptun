//! Streamable HTTP POST. No credential forwarding, redirects, or automatic request retries.

use std::time::Duration;

use mcptun_engine::ToolError;
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode, header};
use serde_json::Value;

use super::{MAX_RESPONSE, invalid};

pub(super) struct Http {
    client: Client,
    url: String,
    bearer: Option<String>,
    session: Option<header::HeaderValue>,
    version: Option<String>,
    pub expired: bool,
}

impl Http {
    pub fn new(url: &str, bearer: Option<&str>) -> Result<Self, ToolError> {
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| invalid())?;
        Ok(Self {
            client,
            url: url.into(),
            bearer: bearer.map(String::from),
            session: None,
            version: None,
            expired: false,
        })
    }

    pub fn negotiated(&mut self, version: &str, independent: bool) -> Result<(), ToolError> {
        if independent && self.session.is_none() {
            return Err(ToolError::InvalidInput(
                "HTTP server did not issue an MCP session ID; configure shared lifecycle".into(),
            ));
        }
        self.version = Some(version.to_owned());
        Ok(())
    }

    fn build(&self, method: Method) -> RequestBuilder {
        let mut req = self
            .client
            .request(method, &self.url)
            .header(header::ACCEPT, "application/json, text/event-stream");
        if let Some(token) = &self.bearer {
            req = req.bearer_auth(token);
        }
        if let Some(session) = &self.session {
            req = req.header("mcp-session-id", session);
        }
        if let Some(version) = &self.version {
            req = req.header("mcp-protocol-version", version);
        }
        req
    }

    async fn post(&mut self, msg: &Value) -> Result<Response, ToolError> {
        let response = self
            .build(Method::POST)
            .json(msg)
            .send()
            .await
            .map_err(|_| invalid())?;
        match response.status() {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(ToolError::PermissionDenied(
                "upstream HTTP MCP authentication failed; check local credentials".into(),
            )),
            StatusCode::NOT_FOUND if self.session.is_some() => {
                self.expired = true;
                Err(ToolError::Conflict(
                    "upstream MCP session expired; open a new session".into(),
                ))
            }
            status if status.is_success() => Ok(response),
            _ => Err(invalid()),
        }
    }

    pub async fn notify(&mut self, msg: &Value) -> Result<(), ToolError> {
        self.post(msg).await.map(|_| ())
    }

    pub async fn close(&self) {
        if self.session.is_some() && !self.expired {
            let _ = self.build(Method::DELETE).send().await;
        }
    }

    pub async fn request(&mut self, msg: &Value) -> Result<Value, ToolError> {
        let mut response = self.post(msg).await?;
        if self.version.is_none()
            && let Some(id) = response.headers().get("mcp-session-id")
        {
            if id.is_empty() || !id.as_bytes().iter().all(u8::is_ascii_graphic) {
                return Err(invalid());
            }
            self.session = Some(id.clone());
        }
        let mime = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next())
            .unwrap_or("")
            .trim();
        let sse = mime.eq_ignore_ascii_case("text/event-stream");
        if !sse && !mime.eq_ignore_ascii_case("application/json") {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        let mut event = Vec::new();
        let mut total = 0;
        while let Some(chunk) = response.chunk().await.map_err(|_| invalid())? {
            total += chunk.len();
            if total > MAX_RESPONSE {
                return Err(invalid());
            }
            if !sse {
                bytes.extend_from_slice(&chunk);
                continue;
            }
            for part in chunk.split_inclusive(|b| *b == b'\n') {
                bytes.extend_from_slice(part);
                if bytes.last() != Some(&b'\n') {
                    continue;
                }
                bytes.pop();
                if bytes.last() == Some(&b'\r') {
                    bytes.pop();
                }
                if let Some(data) = bytes.strip_prefix(b"data:") {
                    event.extend_from_slice(data.strip_prefix(b" ").unwrap_or(data));
                    event.push(b'\n');
                } else if bytes.is_empty() && !event.iter().all(u8::is_ascii_whitespace) {
                    let reply: Value = serde_json::from_slice(&event).map_err(|_| invalid())?;
                    if reply.get("method").is_none() {
                        return Ok(reply);
                    }
                    event.clear();
                }
                bytes.clear();
            }
        }
        if sse {
            return Err(invalid());
        }
        serde_json::from_slice(&bytes).map_err(|_| invalid())
    }
}
