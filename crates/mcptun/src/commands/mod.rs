pub mod admin;
pub mod collection;
pub mod doctor;
pub mod env;
pub mod join;
mod mount;
pub mod relay;
pub mod up;

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::bail;

pub(crate) fn state_admin_token_path() -> Option<PathBuf> {
    Some(mcptun_agent::state_home().ok()?.join("relay-admin.token"))
}

pub(crate) fn write_secret_file(path: &Path, secret: &str) -> io::Result<()> {
    let parent = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(secret.as_bytes())?;
    file.as_file().sync_all()?;
    file.persist(path)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_publish_replaces_existing_permissions_and_reports_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        fs::write(&path, "previous").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        write_secret_file(&path, "new").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "new");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(write_secret_file(&path.join("invalid"), "new").is_err());
    }
}
