//! Mount-local execution primitives shared by built-ins and local adapters.

pub mod admission;
pub mod artifact;
pub mod cancel;
pub mod capbuf;
pub mod context;
pub mod error;
pub mod events;
pub mod jobs;
pub mod process;
pub mod receipts;
pub mod report;
pub mod session;

pub use error::ToolError;

pub fn state_home() -> Result<std::path::PathBuf, ToolError> {
    let var = |key| std::env::var_os(key).map(std::path::PathBuf::from);
    var("MCPTUN_HOME")
        .or_else(|| var("XDG_STATE_HOME").map(|p| p.join("mcptun")))
        .or_else(|| var("HOME").map(|p| p.join(".local/state/mcptun")))
        .filter(|p| p.is_absolute())
        .ok_or_else(|| {
            ToolError::InvalidInput(
                "set MCPTUN_HOME to a private absolute directory outside workspaces".into(),
            )
        })
}
