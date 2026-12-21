pub mod capabilities;
mod extensions;
pub mod wire;

pub use capabilities::Capabilities;
pub use extensions::{ExtensionGrants, PresetGrant, ServiceGrant, WorkspaceMode, valid_identifier};
pub use wire::{
    AdmissionClass, AdmissionRules, AgentMessage, ContentBlock, FRAME_COMPRESSION_THRESHOLD,
    FrameDecodeError, FrameEncodeError, MAX_FRAME_BYTES, MountedWorkspaceInfo, PROTOCOL_VERSION,
    ProbeResult, RelayMessage, ReportPhase, ToolDefinition, ToolErrorCode, ToolOutcome,
    WIRE_CODEC_DEFLATE, WireFrame, WorkspaceRegistration, compress_wire_frame, decode_binary_frame,
    encode_frame, encode_wire_frame, encoded_size, tool_result_budget, version_mismatch,
};
