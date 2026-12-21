//! Classified admission and shared device/mount concurrency quotas.

use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::error::ToolError;
pub use mcptun_protocol::AdmissionClass;

pub const MAX_DEVICE_CONTROL: usize = 8;
pub const MAX_DEVICE_QUERY: usize = 8;
pub const MAX_DEVICE_WAITS: usize = 8;
pub const MAX_DEVICE_EXECUTE: usize = 16;
pub const MAX_MOUNT_WAITS: usize = 4;
pub const MAX_MOUNT_AGENTS: usize = 2;
pub const MAX_DEVICE_AGENTS: usize = 4;
const MAX_DEVICE_MCP: usize = 32;
const MAX_MOUNT_MCP_SESSIONS: usize = 8;

/// Device-wide execution and control budgets shared across mounts on one Agent.
#[derive(Debug)]
pub struct DeviceRuntime {
    control: Arc<Semaphore>,
    query: Arc<Semaphore>,
    wait: Arc<Semaphore>,
    execute: Arc<Semaphore>,
    agents: Arc<Semaphore>,
    mcp: Arc<Semaphore>,
}

impl Default for DeviceRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceRuntime {
    #[must_use]
    pub fn new() -> Self {
        Self {
            control: Arc::new(Semaphore::new(MAX_DEVICE_CONTROL)),
            query: Arc::new(Semaphore::new(MAX_DEVICE_QUERY)),
            wait: Arc::new(Semaphore::new(MAX_DEVICE_WAITS)),
            execute: Arc::new(Semaphore::new(MAX_DEVICE_EXECUTE)),
            agents: Arc::new(Semaphore::new(MAX_DEVICE_AGENTS)),
            mcp: Arc::new(Semaphore::new(MAX_DEVICE_MCP)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MountQuotas {
    device: Arc<DeviceRuntime>,
    waits: Arc<Semaphore>,
    agents: Arc<Semaphore>,
    mcp_sessions: Arc<Semaphore>,
}

impl MountQuotas {
    #[must_use]
    pub fn new(device: Arc<DeviceRuntime>) -> Self {
        Self {
            device,
            waits: Arc::new(Semaphore::new(MAX_MOUNT_WAITS)),
            agents: Arc::new(Semaphore::new(MAX_MOUNT_AGENTS)),
            mcp_sessions: Arc::new(Semaphore::new(MAX_MOUNT_MCP_SESSIONS)),
        }
    }

    pub fn try_admit(&self, class: AdmissionClass) -> Result<AdmissionPermit, ToolError> {
        match class {
            AdmissionClass::Wait => {
                let mount_wait = Arc::clone(&self.waits).try_acquire_owned().map_err(|_| {
                    ToolError::Busy(format!(
                        "mount busy: wait quota exhausted (limit {MAX_MOUNT_WAITS}); retry later or poll with jobs action=\"get\""
                    ))
                })?;
                let device = Arc::clone(&self.device.wait)
                    .try_acquire_owned()
                    .map_err(|_| {
                        ToolError::Busy(format!(
                            "device busy: wait quota exhausted (limit {MAX_DEVICE_WAITS}); retry later or poll with jobs action=\"get\""
                        ))
                    })?;
                Ok(AdmissionPermit {
                    _device: device,
                    _mount_wait: Some(mount_wait),
                })
            }
            AdmissionClass::Control => {
                Self::try_device(&self.device.control, class, MAX_DEVICE_CONTROL)
            }
            AdmissionClass::Query => Self::try_device(&self.device.query, class, MAX_DEVICE_QUERY),
            AdmissionClass::Execute => {
                Self::try_device(&self.device.execute, class, MAX_DEVICE_EXECUTE)
            }
        }
    }

    /// Best-effort wait budget for foreground observation on top-level job submissions.
    /// Wait saturation returns the accepted job ID immediately rather than failing admission.
    pub fn try_acquire_wait(&self) -> Option<ScopedPermit> {
        let mount = Arc::clone(&self.waits).try_acquire_owned().ok()?;
        let device = Arc::clone(&self.device.wait).try_acquire_owned().ok()?;
        Some(ScopedPermit {
            _mount: mount,
            _device: device,
        })
    }

    pub fn try_acquire_agent(&self) -> Result<ScopedPermit, ToolError> {
        let acquire = |sem: &Arc<Semaphore>, scope: &str, limit| {
            Arc::clone(sem).try_acquire_owned().map_err(|_| {
                ToolError::Busy(format!(
                    "{scope} subagent session limit ({limit}) reached; close an idle agent first"
                ))
            })
        };
        Ok(ScopedPermit {
            _mount: acquire(&self.agents, "mount", MAX_MOUNT_AGENTS)?,
            _device: acquire(&self.device.agents, "device", MAX_DEVICE_AGENTS)?,
        })
    }

    pub fn try_acquire_mcp(&self, session: bool) -> Result<McpPermit, ToolError> {
        let mount = if session {
            Some(self.mcp_sessions.clone().try_acquire_owned().map_err(|_| {
                ToolError::Busy("mount MCP session limit (8) reached; close an idle session".into())
            })?)
        } else {
            None
        };
        let device = self.device.mcp.clone().try_acquire_owned().map_err(|_| {
            ToolError::Busy("device MCP instance limit (32) reached; close idle sessions".into())
        })?;
        Ok(McpPermit {
            _device: device,
            _mount: mount,
        })
    }

    fn try_device(
        sem: &Arc<Semaphore>,
        class: AdmissionClass,
        limit: usize,
    ) -> Result<AdmissionPermit, ToolError> {
        let device = Arc::clone(sem).try_acquire_owned().map_err(|_| {
            ToolError::Busy(format!(
                "device busy: {} quota exhausted (limit {limit}); retry later",
                class.as_str()
            ))
        })?;
        Ok(AdmissionPermit {
            _device: device,
            _mount_wait: None,
        })
    }
}

#[derive(Debug)]
pub struct AdmissionPermit {
    _device: OwnedSemaphorePermit,
    _mount_wait: Option<OwnedSemaphorePermit>,
}

#[derive(Debug)]
pub struct ScopedPermit {
    _mount: OwnedSemaphorePermit,
    _device: OwnedSemaphorePermit,
}

#[derive(Debug)]
pub struct McpPermit {
    _device: OwnedSemaphorePermit,
    _mount: Option<OwnedSemaphorePermit>,
}
