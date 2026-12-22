mod capabilities;
mod extensions;
mod wire;

pub use capabilities::{Capabilities, ExecutionMode};
pub use extensions::{ExtensionGrants, PresetGrant, ServiceGrant, WorkspaceMode, valid_identifier};
pub use wire::{
    AccessDecision, AccessReview, AccessTarget, AdmissionClass, AdmissionRules, AgentMessage,
    ContentBlock, FrameDecodeError, FrameEncodeError, MAX_FRAME_BYTES, MountedWorkspaceInfo,
    PROTOCOL_VERSION, ProbeResult, RelayMessage, ReportPhase, ToolDefinition, ToolErrorCode,
    ToolOutcome, WireFrame, WorkspaceRegistration, compress_wire_frame, decode_binary_frame,
    encode_frame, encode_wire_frame, encoded_size, tool_result_budget, version_mismatch,
};
