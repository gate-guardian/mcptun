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
        let _ = require_sandbox("command test")?;
        let requested = Capabilities::read_exec();
        let engine = Mount::open(&self.0, requested).unwrap();
        assert_eq!(engine.capabilities(), requested);
        Some(Arc::new(engine))
    }
}

pub(crate) fn require_sandbox(reason: &str) -> Option<SandboxBackend> {
    let backend = SandboxBackend::detect();
    if matches!(backend, SandboxBackend::Unavailable { .. }) {
        if matches!(
            std::env::var("MCPTUN_REQUIRE_SANDBOX")
                .ok()
                .as_deref()
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("1" | "true")
        ) {
            panic!("sandbox required by MCPTUN_REQUIRE_SANDBOX ({reason}): {backend:?}");
        }
        eprintln!("skipping {reason} (sandbox unavailable)");
        return None;
    }
    Some(backend)
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
