use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::capabilities::Capabilities;

/// Relay-Agent wire protocol version.
pub const PROTOCOL_VERSION: u32 = 2;

/// Maximum WebSocket frame/message size (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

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
    OutputTooLarge,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolOutcome {
    Ok {
        text: String,
    },
    Err {
        status: ToolErrorCode,
        message: String,
    },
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
    pub name: String,
    pub root_label: String,
    pub root_fingerprint: String,
    pub capabilities: Capabilities,
    pub tools: Vec<ToolDefinition>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountedWorkspaceInfo {
    pub mount_id: String,
    pub agent_workspace_id: String,
    pub name: String,
    pub mcp_path: String,
    pub capabilities: Capabilities,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMessage {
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
        outcome: ToolOutcome,
    },
    ProbeResult {
        request_id: String,
        workspace_id: String,
        result: ProbeResult,
    },
    Pong {
        ts_ms: i64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RelayMessage {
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
        tool: String,
        arguments: Value,
    },
    ProbeWorkspace {
        request_id: String,
        workspace_id: String,
    },
    Ping {
        ts_ms: i64,
    },
    Revoked {
        reason: String,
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

/// Serializes an outbound wire message and enforces the 1 MiB UTF-8 frame budget.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<String, FrameEncodeError> {
    let encoded = serde_json::to_string(msg)?;
    if encoded.len() > MAX_FRAME_BYTES {
        return Err(FrameEncodeError::TooLarge {
            actual_bytes: encoded.len(),
            max_bytes: MAX_FRAME_BYTES,
        });
    }
    Ok(encoded)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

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
            "kind": "err",
            "status": "rate_limited_from_future_agent",
            "message": "slow down"
        });
        let outcome: ToolOutcome = serde_json::from_value(raw).unwrap();
        assert_eq!(
            outcome,
            ToolOutcome::Err {
                status: ToolErrorCode::Unknown,
                message: "slow down".into(),
            }
        );
    }

    #[test]
    fn probe_result_roundtrips() {
        let ok = ProbeResult::Ok {
            sandbox: "Tier 1: Bubblewrap".into(),
        };
        let encoded = serde_json::to_value(&ok).unwrap();
        assert_eq!(
            encoded,
            json!({ "kind": "ok", "sandbox": "Tier 1: Bubblewrap" })
        );
        let decoded: ProbeResult = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, ok);
    }

    #[test]
    fn encode_frame_enforces_exact_utf8_byte_limit_including_escapes() {
        let base_msg = AgentMessage::ToolResult {
            request_id: "r1".into(),
            workspace_id: "w1".into(),
            outcome: ToolOutcome::Ok {
                text: String::new(),
            },
        };
        let overhead = encode_frame(&base_msg).unwrap().len();

        // Exact limit with ASCII
        let exact_ascii = AgentMessage::ToolResult {
            request_id: "r1".into(),
            workspace_id: "w1".into(),
            outcome: ToolOutcome::Ok {
                text: "a".repeat(MAX_FRAME_BYTES - overhead),
            },
        };
        let encoded = encode_frame(&exact_ascii).unwrap();
        assert_eq!(encoded.len(), MAX_FRAME_BYTES);

        // One extra byte triggers TooLarge
        let over_ascii = AgentMessage::ToolResult {
            request_id: "r1".into(),
            workspace_id: "w1".into(),
            outcome: ToolOutcome::Ok {
                text: "a".repeat(MAX_FRAME_BYTES - overhead + 1),
            },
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
            outcome: ToolOutcome::Ok {
                text: "\"".repeat(escaped_count + 1),
            },
        };
        assert!(matches!(
            encode_frame(&over_escaped),
            Err(FrameEncodeError::TooLarge { .. })
        ));
    }
}
