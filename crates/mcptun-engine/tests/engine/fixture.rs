use std::path::PathBuf;
use std::sync::Arc;

use mcptun_protocol::Capabilities;

use super::{Mount, SandboxBackend};

pub(crate) struct TempDir(pub(crate) PathBuf);

impl TempDir {
    pub(crate) fn new(prefix: &str) -> Self {
        let dir = tempfile::Builder::new().prefix(prefix).tempdir().unwrap();
        Self(dir.keep())
    }

    pub(crate) fn read_exec_engine(&self) -> Option<Arc<Mount>> {
        if matches!(SandboxBackend::detect(), SandboxBackend::Unavailable { .. }) {
            eprintln!("skipping command test (requires a read-only sandbox)");
            return None;
        }
        let requested = Capabilities::read_exec();
        let engine = Mount::open(&self.0, requested).unwrap();
        assert_eq!(engine.capabilities(), requested);
        Some(Arc::new(engine))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
