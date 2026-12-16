pub mod capabilities;
pub mod wire;

pub use capabilities::Capabilities;
pub use wire::{
    AgentMessage, FrameEncodeError, MAX_FRAME_BYTES, MountedWorkspaceInfo, PROTOCOL_VERSION,
    ProbeResult, RelayMessage, ToolDefinition, ToolErrorCode, ToolOutcome, WorkspaceRegistration,
    encode_frame,
};
