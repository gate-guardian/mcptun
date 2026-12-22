use crate::{Mount, ToolError};
use mcptun_protocol::Capabilities;
use mcptun_sandbox::scan::{SensitiveScanBudget, scan_sensitive_files};
use mcptun_sandbox::{
    FilesystemPolicy, IsolationProbe, MaskedEntries, Restriction, SandboxBackend, SandboxError,
    VerifiedWorkspace,
};
use serde::Serialize;
use std::path::Path;

pub(crate) fn sandbox_error(error: SandboxError) -> ToolError {
    match error {
        SandboxError::Denied(reason) => ToolError::PermissionDenied(reason),
        SandboxError::SessionInvalid(reason) => {
            ToolError::PermissionDenied(format!("{reason} with shell action=\"start\""))
        }
        SandboxError::Internal(reason) => ToolError::Internal(reason),
        SandboxError::Io(error) => ToolError::Io(error),
    }
}

fn policy(caps: Capabilities) -> FilesystemPolicy {
    FilesystemPolicy {
        writable: caps.edit,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapabilityResolution {
    pub requested: Capabilities,
    pub effective: Capabilities,
    pub restrictions: Vec<Restriction>,
}

impl CapabilityResolution {
    #[must_use]
    pub fn is_degraded(&self) -> bool {
        self.effective != self.requested || !self.restrictions.is_empty()
    }
}

#[must_use]
pub fn resolve_capabilities_pure(
    requested: Capabilities,
    backend: &SandboxBackend,
    probe: &IsolationProbe,
) -> CapabilityResolution {
    let mut requested = requested;
    requested.net &= requested.exec;
    let mut effective = requested;
    let restrictions = if requested.exec {
        probe.restrictions(backend, policy(requested))
    } else {
        Vec::new()
    };
    effective.exec &= restrictions.is_empty();
    effective.net &= effective.exec;

    CapabilityResolution {
        requested,
        effective,
        restrictions,
    }
}

pub(crate) fn resolve_startup_capabilities(
    requested: Capabilities,
    backend: &SandboxBackend,
    workspace_root: &Path,
    budget: &SensitiveScanBudget,
) -> CapabilityResolution {
    if !requested.exec || matches!(backend, SandboxBackend::Unavailable { .. }) {
        return resolve_capabilities_pure(requested, backend, &IsolationProbe::default());
    }

    let scan = scan_sensitive_files(
        mcptun_workspace::policy::mask_for_execution,
        workspace_root,
        budget,
    );
    let probe = IsolationProbe::from_scan(backend, workspace_root, requested.edit, &scan);
    resolve_capabilities_pure(requested, backend, &probe)
}

impl Mount {
    pub(crate) async fn verify_execution(
        &self,
        workspace: &crate::execution::resources::Workspace,
        session_masked: Option<&MaskedEntries>,
    ) -> Result<VerifiedWorkspace, ToolError> {
        self.check_root_live()?;
        #[cfg(test)]
        self.execution_checks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        #[cfg(test)]
        let delay = *self.scan_delay.lock().unwrap();
        #[cfg(test)]
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        workspace.verify().map_err(crate::workspace::tool_error)?;
        let caps = self.capabilities();
        if !caps.exec {
            return Err(ToolError::PermissionDenied(
                "exec capability is disabled (workspace was downgraded or started without --allow-exec)"
                    .into(),
            ));
        }
        let result = workspace
            .scan
            .verify_and_scan(policy(caps), &self.execution.sandbox, session_masked)
            .await;
        // The root may have changed while the scan was queued or in progress.
        self.check_root_live()?;
        workspace.verify().map_err(crate::workspace::tool_error)?;
        result.map_err(sandbox_error)
    }
}

#[cfg(test)]
mod tests;
