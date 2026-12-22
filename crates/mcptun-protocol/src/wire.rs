use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::capabilities::Capabilities;

/// v10 distinguishes execution modes and read/write directory grants.
pub const PROTOCOL_VERSION: u32 = 10;

#[must_use]
pub fn version_mismatch(received: u32) -> String {
    format!(
        "unsupported wire protocol version {received}; expected {PROTOCOL_VERSION}. Upgrade Relay and Agent together"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionClass {
    Control,
    Query,
    Wait,
    Execute,
}

impl AdmissionClass {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Query => "query",
            Self::Wait => "wait",
            Self::Execute => "execute",
        }
    }
}

/// Private to the Agent/Relay connection. Never part of `tools/list`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AdmissionRules(pub BTreeMap<String, BTreeMap<String, AdmissionClass>>);

impl AdmissionRules {
    #[must_use]
    pub fn classify(&self, tool: &str, arguments: &Value) -> AdmissionClass {
        let Some(rules) = self.0.get(tool) else {
            return AdmissionClass::Execute;
        };
        let action = match arguments.get("action") {
            None => "",
            Some(Value::String(action)) if !action.is_empty() => action,
            _ => return AdmissionClass::Execute,
        };
        match rules
            .get(action)
            .copied()
            .unwrap_or(AdmissionClass::Execute)
        {
            AdmissionClass::Wait
                if arguments
                    .get("wait_ms")
                    .is_none_or(|v| v.is_null() || v == 0) =>
            {
                AdmissionClass::Query
            }
            class => class,
        }
    }
}

/// Maximum WebSocket frame/message size (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Minimum serialized JSON byte length before attempting binary deflate compression.
const FRAME_COMPRESSION_THRESHOLD: usize = 1024;

/// Binary frame header byte indicating raw deflate compression (`flate2`).
const WIRE_CODEC_DEFLATE: u8 = 0x01;

/// Encoded Relay-Agent WebSocket payload.
///
/// Small or incompressible frames stay plain UTF-8 JSON (`Text`);
/// larger compressible frames use `Binary` with a 1-byte codec prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireFrame {
    Text(String),
    Binary(Vec<u8>),
}

impl WireFrame {
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Text(text) => text.len(),
            Self::Binary(bytes) => bytes.len(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn to_json(&self) -> Result<String, FrameDecodeError> {
        match self {
            Self::Text(text) => Ok(text.clone()),
            Self::Binary(bytes) => decode_binary_frame(bytes),
        }
    }
}

#[derive(Debug, Error)]
pub enum FrameDecodeError {
    #[error("empty binary frame")]
    Empty,
    #[error("unsupported binary frame codec 0x{0:02x}")]
    UnsupportedCodec(u8),
    #[error("decompressed frame exceeded {max_bytes}-byte limit")]
    TooLarge { max_bytes: usize },
    #[error("failed to decompress binary frame: {0}")]
    Decompress(#[from] std::io::Error),
    #[error("decompressed frame is not valid UTF-8: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub annotations: Value,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolErrorCode {
    PermissionDenied,
    Conflict,
    InvalidInput,
    IoError,
    InternalError,
    Busy,
    OutputTooLarge,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentBlock {
    Text {
        text: String,
    },
    Image {
        data: String,
        mime_type: String,
    },
    Audio {
        data: String,
        mime_type: String,
    },
    ResourceLink {
        uri: String,
        name: String,
        mime_type: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportPhase {
    Accepted,
    Done,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolOutcome {
    Report {
        phase: ReportPhase,
        is_error: bool,
        content: Vec<ContentBlock>,
        structured: serde_json::Map<String, Value>,
    },
    Rejected {
        status: ToolErrorCode,
        message: String,
    },
}

impl ToolOutcome {
    #[must_use]
    pub fn text(text: String) -> Self {
        Self::Report {
            phase: ReportPhase::Done,
            is_error: false,
            content: vec![ContentBlock::Text { text }],
            structured: Default::default(),
        }
    }

    #[must_use]
    pub fn first_text(&self) -> Option<&str> {
        let Self::Report { content, .. } = self else {
            return None;
        };
        content.iter().find_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProbeResult {
    Ok { sandbox: String },
    Err { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceRegistration {
    pub agent_workspace_id: String,
    pub scope_id: String,
    pub admission: AdmissionRules,
    pub name: String,
    pub root_label: String,
    pub root_fingerprint: String,
    pub capabilities: Capabilities,
    pub extensions: crate::ExtensionGrants,
    pub tools: Vec<ToolDefinition>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountedWorkspaceInfo {
    pub mount_id: String,
    pub agent_workspace_id: String,
    pub scope_id: String,
    pub name: String,
    pub mcp_path: String,
    pub capabilities: Capabilities,
    pub extensions: crate::ExtensionGrants,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_token: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccessDecision {
    Deny,
    Once,
    Execution,
    Project,
    AutoMount,
    Revoke,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AccessTarget {
    Https {
        host: String,
    },
    Directory {
        directory: String,
        writable: bool,
        device: u64,
        inode: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessReview {
    pub id: String,
    pub project: String,
    #[serde(flatten)]
    pub target: AccessTarget,
    /// None denotes a saved project grant.
    pub execution: Option<String>,
    pub program: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMessage {
    AccessReviews {
        workspace_id: String,
        scope_id: String,
        reviews: Vec<AccessReview>,
    },
    AccessResult {
        request_id: String,
        applied: bool,
    },
    Hello {
        protocol_version: u32,
        agent_version: String,
        device_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pair_token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_token: Option<String>,
        workspaces: Vec<WorkspaceRegistration>,
    },
    ToolResult {
        request_id: String,
        workspace_id: String,
        scope_id: String,
        outcome: ToolOutcome,
    },
    ProbeResult {
        request_id: String,
        workspace_id: String,
        scope_id: String,
        result: ProbeResult,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RelayMessage {
    AccessDecision {
        request_id: String,
        workspace_id: String,
        scope_id: String,
        id: String,
        decision: AccessDecision,
    },
    Welcome {
        protocol_version: u32,
        device_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_token: Option<String>,
        workspaces: Vec<MountedWorkspaceInfo>,
    },
    Rejected {
        reason: String,
    },
    InvokeTool {
        request_id: String,
        workspace_id: String,
        scope_id: String,
        class: AdmissionClass,
        remaining_ms: u64,
        tool: String,
        arguments: Value,
    },
    Detach {
        request_id: String,
        workspace_id: String,
        scope_id: String,
    },
    ProbeWorkspace {
        request_id: String,
        workspace_id: String,
        scope_id: String,
        remaining_ms: u64,
    },
    Revoked {
        reason: String,
    },
    Superseded {
        /// Scopes removed or changed by the replacement registration.
        retired_scopes: Vec<String>,
    },
}

#[derive(Debug, Error)]
pub enum FrameEncodeError {
    #[error("failed to serialize wire message: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("wire message ({actual_bytes} bytes) exceeds {max_bytes}-byte frame limit")]
    TooLarge {
        actual_bytes: usize,
        max_bytes: usize,
    },
}

/// Measure the actual encoded envelope, including escapes in routing IDs.
pub fn tool_result_budget(request_id: &str, workspace_id: &str, scope_id: &str) -> usize {
    let outcome = ToolOutcome::text(String::new());
    let inner = encoded_size(&outcome);
    let outer = encoded_size(&AgentMessage::ToolResult {
        request_id: request_id.into(),
        workspace_id: workspace_id.into(),
        scope_id: scope_id.into(),
        outcome,
    });
    MAX_FRAME_BYTES.saturating_sub(outer - inner)
}

#[derive(Default)]
struct FrameWriter {
    data: Option<Vec<u8>>,
    bytes: usize,
}

impl std::io::Write for FrameWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.bytes += buf.len();
        if self.bytes <= MAX_FRAME_BYTES
            && let Some(data) = &mut self.data
        {
            data.extend_from_slice(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn encoded_size(value: &impl Serialize) -> usize {
    let mut writer = FrameWriter::default();
    serde_json::to_writer(&mut writer, value).map_or(usize::MAX, |()| writer.bytes)
}

/// Count the entire message but never buffer an over-limit frame.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<String, FrameEncodeError> {
    let mut writer = FrameWriter {
        data: Some(Vec::new()),
        bytes: 0,
    };
    serde_json::to_writer(&mut writer, msg)?;
    if writer.bytes > MAX_FRAME_BYTES {
        return Err(FrameEncodeError::TooLarge {
            actual_bytes: writer.bytes,
            max_bytes: MAX_FRAME_BYTES,
        });
    }
    Ok(String::from_utf8(writer.data.unwrap()).expect("serde_json emits UTF-8"))
}

/// Compress a serialized JSON frame into a binary deflate frame when it meets the
/// threshold and compression shrinks the payload; otherwise keep it as UTF-8 text.
#[must_use]
pub fn compress_wire_frame(json_text: String) -> WireFrame {
    use std::io::Write;

    if json_text.len() < FRAME_COMPRESSION_THRESHOLD {
        return WireFrame::Text(json_text);
    }
    let mut out = Vec::with_capacity(json_text.len() / 2 + 1);
    out.push(WIRE_CODEC_DEFLATE);
    let mut encoder = flate2::write::DeflateEncoder::new(out, flate2::Compression::fast());
    if encoder.write_all(json_text.as_bytes()).is_ok()
        && let Ok(compressed) = encoder.finish()
        && compressed.len() < json_text.len()
    {
        return WireFrame::Binary(compressed);
    }
    WireFrame::Text(json_text)
}

/// Serialize a protocol message with the `MAX_FRAME_BYTES` limit and apply
/// threshold binary compression.
pub fn encode_wire_frame<T: Serialize>(msg: &T) -> Result<WireFrame, FrameEncodeError> {
    encode_frame(msg).map(compress_wire_frame)
}

/// Decode a compressed binary WebSocket frame back into UTF-8 JSON while strictly
/// enforcing `MAX_FRAME_BYTES` during decompression.
pub fn decode_binary_frame(payload: &[u8]) -> Result<String, FrameDecodeError> {
    use std::io::Read;

    let Some((&codec, body)) = payload.split_first() else {
        return Err(FrameDecodeError::Empty);
    };
    match codec {
        WIRE_CODEC_DEFLATE => {
            let decoder = flate2::read::DeflateDecoder::new(body);
            let mut out = Vec::with_capacity(body.len().saturating_mul(2).min(MAX_FRAME_BYTES));
            decoder
                .take((MAX_FRAME_BYTES + 1) as u64)
                .read_to_end(&mut out)?;
            if out.len() > MAX_FRAME_BYTES {
                return Err(FrameDecodeError::TooLarge {
                    max_bytes: MAX_FRAME_BYTES,
                });
            }
            Ok(String::from_utf8(out)?)
        }
        other => Err(FrameDecodeError::UnsupportedCodec(other)),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn only_exact_registered_string_actions_select_a_reserved_class() {
        let rules = AdmissionRules(
            [(
                "jobs".into(),
                [("cancel".into(), AdmissionClass::Control)].into(),
            )]
            .into(),
        );
        for args in [
            json!({}),
            json!({"action":null}),
            json!({"action":1}),
            json!({"action":"Cancel"}),
            json!({"action":["cancel"]}),
            json!({"nested":{"action":"cancel"}}),
            json!({"class":"control"}),
        ] {
            assert_eq!(rules.classify("jobs", &args), AdmissionClass::Execute);
        }
        let args = json!({"action":"cancel"});
        assert_eq!(rules.classify("jobs", &args), AdmissionClass::Control);
        assert_eq!(rules.classify("other", &args), AdmissionClass::Execute);
    }

    #[test]
    fn tool_definition_preserves_extra_metadata_fields() {
        let raw = json!({
            "name": "diagnostics",
            "description": "Collect workspace diagnostics",
            "inputSchema": { "type": "object", "additionalProperties": false },
            "annotations": { "readOnlyHint": true },
            "title": "Workspace Diagnostics",
            "icons": [{ "src": "https://example.com/icon.png" }]
        });
        let def: ToolDefinition = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(def.name, "diagnostics");
        assert_eq!(
            def.extra.get("title"),
            Some(&json!("Workspace Diagnostics"))
        );
        assert!(def.extra.contains_key("icons"));

        let roundtrip = serde_json::to_value(&def).unwrap();
        assert_eq!(roundtrip, raw);
    }

    #[test]
    fn unknown_tool_error_code_degrades_to_unknown() {
        let raw = json!({
            "kind": "rejected",
            "status": "rate_limited_from_future_agent",
            "message": "slow down"
        });
        let outcome: ToolOutcome = serde_json::from_value(raw).unwrap();
        assert_eq!(
            outcome,
            ToolOutcome::Rejected {
                status: ToolErrorCode::Unknown,
                message: "slow down".into(),
            }
        );
    }

    #[test]
    fn probe_result_roundtrips() {
        let ok = ProbeResult::Ok {
            sandbox: "Bubblewrap".into(),
        };
        let encoded = serde_json::to_value(&ok).unwrap();
        assert_eq!(encoded, json!({ "kind": "ok", "sandbox": "Bubblewrap" }));
        let decoded: ProbeResult = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, ok);
    }

    #[test]
    fn encode_frame_enforces_exact_utf8_byte_limit_including_escapes() {
        let base_msg = AgentMessage::ToolResult {
            request_id: "r1".into(),
            workspace_id: "w1".into(),
            scope_id: "s1".into(),
            outcome: ToolOutcome::text(String::new()),
        };
        let overhead = encode_frame(&base_msg).unwrap().len();

        // Exact limit with ASCII
        let exact_ascii = AgentMessage::ToolResult {
            request_id: "r1".into(),
            workspace_id: "w1".into(),
            scope_id: "s1".into(),
            outcome: ToolOutcome::text("a".repeat(MAX_FRAME_BYTES - overhead)),
        };
        let encoded = encode_frame(&exact_ascii).unwrap();
        assert_eq!(encoded.len(), MAX_FRAME_BYTES);

        // One extra byte triggers TooLarge
        let over_ascii = AgentMessage::ToolResult {
            request_id: "r1".into(),
            workspace_id: "w1".into(),
            scope_id: "s1".into(),
            outcome: ToolOutcome::text("a".repeat(MAX_FRAME_BYTES - overhead + 1)),
        };
        assert!(matches!(
            encode_frame(&over_ascii),
            Err(FrameEncodeError::TooLarge {
                actual_bytes,
                max_bytes
            }) if actual_bytes == MAX_FRAME_BYTES + 1 && max_bytes == MAX_FRAME_BYTES
        ));

        // JSON-escaped quotes and multibyte UTF-8 count toward final UTF-8 bytes
        let escaped_count = (MAX_FRAME_BYTES - overhead) / 2;
        let over_escaped = AgentMessage::ToolResult {
            request_id: "r1".into(),
            workspace_id: "w1".into(),
            scope_id: "s1".into(),
            outcome: ToolOutcome::text("\"".repeat(escaped_count + 1)),
        };
        assert!(matches!(
            encode_frame(&over_escaped),
            Err(FrameEncodeError::TooLarge { .. })
        ));
    }

    #[test]
    fn wire_frame_keeps_small_payloads_as_text_and_compresses_large_payloads() {
        let small = RelayMessage::Rejected {
            reason: "test".into(),
        };
        let small_frame = encode_wire_frame(&small).unwrap();
        assert!(matches!(small_frame, WireFrame::Text(_)));

        let large_text = "fn main() { println!(\"hello mcptun\"); }\n".repeat(100);
        let large = AgentMessage::ToolResult {
            request_id: "r1".into(),
            workspace_id: "w1".into(),
            scope_id: "s1".into(),
            outcome: ToolOutcome::text(large_text.clone()),
        };
        let raw_len = encode_frame(&large).unwrap().len();
        let large_frame = encode_wire_frame(&large).unwrap();
        let WireFrame::Binary(bytes) = large_frame else {
            panic!("expected large compressible frame to be encoded as Binary");
        };
        assert_eq!(bytes[0], WIRE_CODEC_DEFLATE);
        assert!(bytes.len() < raw_len / 4);

        let decoded_json = decode_binary_frame(&bytes).unwrap();
        let roundtrip: AgentMessage = serde_json::from_str(&decoded_json).unwrap();
        match roundtrip {
            AgentMessage::ToolResult { outcome, .. } => {
                assert_eq!(outcome, ToolOutcome::text(large_text));
            }
            other => panic!("unexpected roundtrip message: {other:?}"),
        }
    }

    #[test]
    fn decode_binary_frame_rejects_invalid_and_oversized_payloads() {
        use std::io::Write;

        assert!(matches!(
            decode_binary_frame(&[]),
            Err(FrameDecodeError::Empty)
        ));
        assert!(matches!(
            decode_binary_frame(&[0x99, 1, 2, 3]),
            Err(FrameDecodeError::UnsupportedCodec(0x99))
        ));

        // Zip bomb: small compressed payload expanding beyond MAX_FRAME_BYTES
        let mut bomb = vec![WIRE_CODEC_DEFLATE];
        let mut enc = flate2::write::DeflateEncoder::new(&mut bomb, flate2::Compression::best());
        enc.write_all(&vec![b'a'; MAX_FRAME_BYTES + 1024]).unwrap();
        enc.finish().unwrap();
        assert!(bomb.len() < 4096);
        assert!(matches!(
            decode_binary_frame(&bomb),
            Err(FrameDecodeError::TooLarge { max_bytes }) if max_bytes == MAX_FRAME_BYTES
        ));
    }
}
