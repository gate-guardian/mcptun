pub mod admin;
pub mod doctor;
pub mod join;
pub mod relay;
pub mod up;

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::bail;

pub(crate) fn state_admin_token_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
    Some(base.join("mcptun").join("relay-admin.token"))
}

pub(crate) fn write_secret_file(path: &Path, secret: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(secret.as_bytes())?;
    Ok(())
}

pub(crate) fn resolve_admin_token(explicit: Option<String>) -> anyhow::Result<String> {
    if let Some(tok) = explicit
        && !tok.trim().is_empty()
    {
        return Ok(tok.trim().to_string());
    }
    if let Some(path) = state_admin_token_path()
        && let Ok(content) = fs::read_to_string(&path)
    {
        let trimmed = content.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    bail!("admin token missing; pass --admin-token or set MCPTUN_ADMIN_TOKEN");
}
