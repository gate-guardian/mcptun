//! Verified workspace identities, file transactions and managed working copies.
mod boundary;
pub mod changes;
pub mod discovery;
mod error;
mod identity;
pub mod policy;
mod project;
pub mod publication;
pub mod read_files;
pub mod repository;
pub mod search;
mod version;
pub mod worktree;

pub use boundary::{ResolvedWriteTarget, validate_relative_components};
pub use error::WorkspaceError;
pub use identity::WorkspaceRoot;
pub use project::{Collection, Projects, WorkspaceHandle};
pub use version::FileVersion;

#[derive(Clone, Copy)]
pub struct Access {
    pub read: bool,
    pub edit: bool,
    pub delete: bool,
}
#[derive(Debug)]
pub struct FileLease(pub std::fs::File);

impl Drop for FileLease {
    fn drop(&mut self) {
        // A concurrent fork can keep a duplicate descriptor until exec.
        let _ = self.0.unlock();
    }
}

/// Explicit temporary output names never enter a filesystem resolver.
pub const OUTPUT_PREFIX: &str = "mcptun://output/";
