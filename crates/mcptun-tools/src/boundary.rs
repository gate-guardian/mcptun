use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ToolError {
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("version conflict: {0}")]
    Conflict(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Canonicalized workspace root directory enforcing path containment.
#[derive(Debug, Clone)]
pub struct WorkspaceRoot {
    root: PathBuf,
}

impl WorkspaceRoot {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ToolError> {
        let canonical = fs::canonicalize(path.as_ref()).map_err(|e| {
            ToolError::InvalidInput(format!(
                "cannot open workspace root '{}': {e}",
                path.as_ref().display()
            ))
        })?;
        let meta = fs::metadata(&canonical)?;
        if !meta.is_dir() {
            return Err(ToolError::InvalidInput(format!(
                "workspace root '{}' is not a directory",
                canonical.display()
            )));
        }
        Ok(Self { root: canonical })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Validates a user-supplied relative path (no NUL, no absolute root, no `..`),
    /// joins it onto the canonical workspace root, canonicalizes, and verifies
    /// the resolved path stays inside `self.root`.
    pub fn resolve_existing(&self, rel: &str) -> Result<PathBuf, ToolError> {
        let clean = validate_relative_components(rel)?;
        let candidate = if clean.as_os_str().is_empty() {
            self.root.clone()
        } else {
            self.root.join(&clean)
        };
        let canonical = fs::canonicalize(&candidate).map_err(|e| {
            ToolError::InvalidInput(format!("path '{rel}' could not be resolved: {e}"))
        })?;
        if !canonical.starts_with(&self.root) {
            return Err(ToolError::PermissionDenied(format!(
                "path '{rel}' escapes authorized workspace root"
            )));
        }
        Ok(canonical)
    }

    /// Resolves an existing path inside `self.root` while refusing symlink leaf nodes
    /// (including dangling symlinks) and `.git` metadata targets.
    pub fn resolve_existing_no_symlink_leaf(
        &self,
        rel: &str,
    ) -> Result<(PathBuf, fs::Metadata), ToolError> {
        let clean = validate_relative_components(rel)?;
        ensure_not_workspace_root(&clean)?;
        reject_git_metadata(&clean)?;

        let raw_candidate = self.root.join(&clean);
        let sym_meta = match fs::symlink_metadata(&raw_candidate) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(ToolError::InvalidInput(format!(
                    "path '{rel}' does not exist"
                )));
            }
            Err(e) => return Err(ToolError::Io(e)),
        };

        if sym_meta.file_type().is_symlink() {
            return Err(ToolError::PermissionDenied(format!(
                "refusing to modify symlink '{rel}'"
            )));
        }

        let canonical = fs::canonicalize(&raw_candidate).map_err(|e| {
            ToolError::InvalidInput(format!("path '{rel}' could not be resolved: {e}"))
        })?;
        if !canonical.starts_with(&self.root) {
            return Err(ToolError::PermissionDenied(format!(
                "path '{rel}' escapes authorized workspace root"
            )));
        }
        if let Ok(stripped) = canonical.strip_prefix(&self.root) {
            reject_git_metadata(stripped)?;
        }

        Ok((canonical, sym_meta))
    }

    /// Resolves a target path for write/move creation or overwrite without requiring
    /// the leaf or intermediate parent directories to exist yet.
    pub fn resolve_for_write(&self, rel: &str) -> Result<ResolvedWriteTarget, ToolError> {
        let clean = validate_relative_components(rel)?;
        ensure_not_workspace_root(&clean)?;
        reject_git_metadata(&clean)?;

        let parts: Vec<OsString> = clean
            .components()
            .filter_map(|c| match c {
                Component::Normal(p) => Some(p.to_os_string()),
                _ => None,
            })
            .collect();
        let (file_name, parent_parts) = parts
            .split_last()
            .ok_or_else(|| ToolError::InvalidInput("path must name a file or directory".into()))?;

        let mut cur = self.root.clone();
        let mut missing_dirs = Vec::new();
        let mut idx = 0usize;

        while idx < parent_parts.len() {
            let comp = &parent_parts[idx];
            let next = cur.join(comp);
            match fs::symlink_metadata(&next) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        let canonical = fs::canonicalize(&next).map_err(|e| {
                            ToolError::PermissionDenied(format!(
                                "cannot resolve parent symlink in '{rel}': {e}"
                            ))
                        })?;
                        if !canonical.starts_with(&self.root) {
                            return Err(ToolError::PermissionDenied(format!(
                                "parent path in '{rel}' escapes authorized workspace root"
                            )));
                        }
                        if let Ok(stripped) = canonical.strip_prefix(&self.root) {
                            reject_git_metadata(stripped)?;
                        }
                        let target_meta = fs::metadata(&canonical)?;
                        if !target_meta.is_dir() {
                            return Err(ToolError::InvalidInput(format!(
                                "parent component '{}' in '{rel}' is not a directory",
                                comp.to_string_lossy()
                            )));
                        }
                        cur = canonical;
                    } else if meta.is_dir() {
                        let canonical = fs::canonicalize(&next).map_err(|e| {
                            ToolError::InvalidInput(format!(
                                "parent path in '{rel}' could not be resolved: {e}"
                            ))
                        })?;
                        if !canonical.starts_with(&self.root) {
                            return Err(ToolError::PermissionDenied(format!(
                                "parent path in '{rel}' escapes authorized workspace root"
                            )));
                        }
                        if let Ok(stripped) = canonical.strip_prefix(&self.root) {
                            reject_git_metadata(stripped)?;
                        }
                        cur = canonical;
                    } else {
                        return Err(ToolError::InvalidInput(format!(
                            "parent component '{}' in '{rel}' is not a directory",
                            comp.to_string_lossy()
                        )));
                    }
                    idx += 1;
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    missing_dirs.extend(parent_parts[idx..].iter().cloned());
                    break;
                }
                Err(e) => return Err(ToolError::Io(e)),
            }
        }

        let (target_path, existing_meta) = if missing_dirs.is_empty() {
            let candidate = cur.join(file_name);
            match fs::symlink_metadata(&candidate) {
                Ok(sym_meta) => {
                    if sym_meta.file_type().is_symlink() {
                        return Err(ToolError::PermissionDenied(format!(
                            "refusing to modify symlink '{rel}'"
                        )));
                    }
                    let canonical = fs::canonicalize(&candidate).map_err(|e| {
                        ToolError::InvalidInput(format!(
                            "target '{rel}' could not be resolved: {e}"
                        ))
                    })?;
                    if !canonical.starts_with(&self.root) {
                        return Err(ToolError::PermissionDenied(format!(
                            "target '{rel}' escapes authorized workspace root"
                        )));
                    }
                    if let Ok(stripped) = canonical.strip_prefix(&self.root) {
                        reject_git_metadata(stripped)?;
                    }
                    (canonical, Some(sym_meta))
                }
                Err(e) if e.kind() == ErrorKind::NotFound => (candidate, None),
                Err(e) => return Err(ToolError::Io(e)),
            }
        } else {
            let mut planned = cur.clone();
            for d in &missing_dirs {
                planned.push(d);
            }
            planned.push(file_name);
            (planned, None)
        };

        let display_rel = self.display_rel(&target_path);

        Ok(ResolvedWriteTarget {
            existing_ancestor: cur,
            missing_dirs,
            file_name: file_name.clone(),
            target_path,
            display_rel,
            existing_meta,
        })
    }

    /// Creates any missing parent directories for a write target and re-verifies containment.
    pub fn ensure_write_parent(&self, target: &ResolvedWriteTarget) -> Result<PathBuf, ToolError> {
        let mut parent = target.existing_ancestor.clone();
        for dir in &target.missing_dirs {
            parent.push(dir);
        }
        if !target.missing_dirs.is_empty() {
            fs::create_dir_all(&parent)?;
        }
        let canonical_parent = fs::canonicalize(&parent)?;
        if !canonical_parent.starts_with(&self.root) {
            return Err(ToolError::PermissionDenied(
                "created parent directory escapes authorized workspace root".into(),
            ));
        }
        if let Ok(stripped) = canonical_parent.strip_prefix(&self.root) {
            reject_git_metadata(stripped)?;
        }
        Ok(canonical_parent)
    }

    /// Converts a canonical path inside `self.root` into a normalized `/`-separated relative display path.
    #[must_use]
    pub fn display_rel(&self, canonical: &Path) -> String {
        match canonical.strip_prefix(&self.root) {
            Ok(rel) if rel.as_os_str().is_empty() => ".".to_string(),
            Ok(rel) => rel.to_string_lossy().replace('\\', "/"),
            Err(_) => canonical.to_string_lossy().replace('\\', "/"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedWriteTarget {
    pub existing_ancestor: PathBuf,
    pub missing_dirs: Vec<OsString>,
    pub file_name: OsString,
    pub target_path: PathBuf,
    pub display_rel: String,
    pub existing_meta: Option<fs::Metadata>,
}

pub fn ensure_not_workspace_root(clean_rel: &Path) -> Result<(), ToolError> {
    if clean_rel.as_os_str().is_empty() {
        return Err(ToolError::InvalidInput(
            "path must not refer to the workspace root '.'".into(),
        ));
    }
    Ok(())
}

pub fn reject_git_metadata(rel: &Path) -> Result<(), ToolError> {
    for comp in rel.components() {
        if let Component::Normal(part) = comp
            && part == ".git"
        {
            return Err(ToolError::PermissionDenied(
                "refusing to modify '.git' metadata".into(),
            ));
        }
    }
    Ok(())
}

pub fn validate_relative_components(rel: &str) -> Result<PathBuf, ToolError> {
    if rel.contains('\0') {
        return Err(ToolError::InvalidInput("path contains NUL byte".into()));
    }
    let trimmed = if rel.is_empty() { "." } else { rel };
    let p = Path::new(trimmed);
    if p.is_absolute() {
        return Err(ToolError::PermissionDenied(format!(
            "absolute paths are not allowed: '{rel}'"
        )));
    }
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            Component::ParentDir => {
                return Err(ToolError::PermissionDenied(format!(
                    "parent traversal '..' is not allowed: '{rel}'"
                )));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(ToolError::PermissionDenied(format!(
                    "root/prefix paths are not allowed: '{rel}'"
                )));
            }
        }
    }
    Ok(out)
}

pub fn ensure_regular_file(path: &Path) -> Result<fs::Metadata, ToolError> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(ToolError::InvalidInput(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    Ok(meta)
}

pub fn ensure_directory(path: &Path) -> Result<fs::Metadata, ToolError> {
    let meta = fs::metadata(path)?;
    if !meta.is_dir() {
        return Err(ToolError::InvalidInput(format!(
            "'{}' is not a directory",
            path.display()
        )));
    }
    Ok(meta)
}
