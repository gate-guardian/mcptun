use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use mcptun_protocol::Capabilities;
use uuid::Uuid;

use crate::{SandboxBackend, WorkspaceEngine};

pub(crate) struct TempDir(pub(crate) PathBuf);

impl TempDir {
    pub(crate) fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("mcptun-engine-{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    pub(crate) fn read_exec_engine(&self) -> Option<Arc<WorkspaceEngine>> {
        let net = match SandboxBackend::detect() {
            SandboxBackend::Bubblewrap { net_isolated, .. } => !net_isolated,
            SandboxBackend::Landlock { abi: 3.., .. } => true,
            _ => {
                eprintln!("skipping command test (requires a read-only sandbox)");
                return None;
            }
        };
        let requested = Capabilities {
            net,
            ..Capabilities::read_exec()
        };
        let engine = WorkspaceEngine::open(&self.0, requested).unwrap();
        assert_eq!(engine.capabilities(), requested);
        Some(Arc::new(engine))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn landlock_backend() -> Option<SandboxBackend> {
    let Some(abi @ 3..) = crate::sandbox::linux::probe_landlock_abi() else {
        eprintln!("skipping Landlock test (requires ABI >= 3)");
        return None;
    };
    Some(SandboxBackend::Landlock {
        abi,
        scoped_ipc: abi >= 6,
    })
}
