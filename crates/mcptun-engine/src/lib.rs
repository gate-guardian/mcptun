//! Workspace tools, execution policy and host diagnostics.

mod doctor;
mod engine;
pub use execution::environment::DevShellPlan;
pub use mcptun_workspace::Collection;
pub mod harness;
pub mod upstream;
use mcptun_runtime::error;
mod execution;
mod isolation;
mod jobs;
mod receipts;
mod registry;
mod tools;
mod workspace;

pub use doctor::{
    DoctorCapabilityScenario, DoctorReport, SensitiveScanSummary, WorkspaceCheck, run_doctor,
};
pub use engine::{AdmittedCall, Mount};
pub use error::ToolError;
pub use isolation::CapabilityResolution;
pub use mcptun_runtime::admission::{
    AdmissionClass, AdmissionPermit, DeviceRuntime, MAX_DEVICE_CONTROL, MAX_DEVICE_EXECUTE,
    MAX_DEVICE_QUERY, MAX_DEVICE_WAITS,
};
pub use mcptun_sandbox::{
    Restriction, SandboxBackend,
    network::{launch_if_helper, review_network},
};

#[cfg(test)]
#[path = "../tests/engine/fixture.rs"]
mod test_support;
