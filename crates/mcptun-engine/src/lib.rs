//! Workspace tools, execution policy and host diagnostics.

mod doctor;
mod engine;
pub mod harness;
pub mod upstream;
use mcptun_runtime::error;
mod registry;
mod runtime;
mod sandbox;
mod tools;
mod workspace;

pub use doctor::{
    DoctorCapabilityScenario, DoctorReport, SensitiveScanSummary, WorkspaceCheck, run_doctor,
};
pub use engine::{AdmittedCall, WorkspaceEngine};
pub use error::ToolError;
pub use runtime::admission::{
    AdmissionClass, AdmissionPermit, DeviceRuntime, MAX_DEVICE_CONTROL, MAX_DEVICE_EXECUTE,
    MAX_DEVICE_QUERY, MAX_DEVICE_WAITS,
};
pub use sandbox::{CapabilityResolution, Restriction, SandboxBackend};

#[cfg(test)]
mod test_support;
