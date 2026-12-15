use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::capabilities::Capabilities;

/// Relay-Agent wire protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Maximum WebSocket frame/message size (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceRegistration {
    pub id: String,
    pub name: String,
    pub root_label: String,
    pub capabilities: Capabilities,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountedWorkspaceInfo {
    pub id: String,
    pub name: String,
    pub mcp_path: String,
    pub capabilities: Capabilities,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_token: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatus {
    Ok,
    PermissionDenied,
    Conflict,
    InvalidInput,
    IoError,
    InternalError,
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
        status: ToolStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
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
    Ping {
        ts_ms: i64,
    },
    Revoked {
        reason: String,
    },
}
