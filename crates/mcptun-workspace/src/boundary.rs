use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::unix::ffi::OsStringExt;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags, openat2, statat};
use rustix::io::Errno;

use super::WorkspaceRoot;
use crate::WorkspaceError;
use crate::policy::{Decision, Operation, PathPolicy};

pub struct ResolvedWriteTarget {
    pub target_path: PathBuf,
    pub display_rel: String,
    pub existing_meta: Option<fs::Metadata>,
}

pub(crate) struct WorkspaceEntry {
    pub name: OsString,
    pub kind: FileType,
    pub size: u64,
}

impl WorkspaceRoot {
    pub fn resolve_existing(&self, rel: &str) -> Result<PathBuf, WorkspaceError> {
        let candidate = self.root().join(validate_relative_components(rel)?);
        let canonical = fs::canonicalize(candidate).map_err(|e| {
            WorkspaceError::InvalidInput(format!("path '{rel}' could not be resolved: {e}"))
        })?;
        check_policy(self.relative(&canonical)?, Operation::Read)?;
        Ok(canonical)
    }

    fn relative<'a>(&self, path: &'a Path) -> Result<&'a Path, WorkspaceError> {
        let rel = path.strip_prefix(self.root()).map_err(|_| {
            WorkspaceError::PermissionDenied("path escapes authorized workspace root".into())
        })?;
        Ok(if rel.as_os_str().is_empty() {
            Path::new(".")
        } else {
            rel
        })
    }

    // Canonicalization permits existing internal links. Resolve the resulting
    // components again, without links, in the same syscall that opens the file.
    fn open_beneath(&self, path: &Path, flags: OFlags) -> Result<File, WorkspaceError> {
        let rel = self.relative(path)?;
        match openat2(
            self,
            rel,
            flags | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        ) {
            Ok(fd) => Ok(File::from(fd)),
            Err(Errno::LOOP | Errno::XDEV) => Err(WorkspaceError::PermissionDenied(format!(
                "path '{}' changed or crosses the workspace boundary",
                rel.display()
            ))),
            Err(err) => Err(err.into()),
        }
    }

    pub fn open_file(&self, path: &Path) -> Result<File, WorkspaceError> {
        let file = self.open_beneath(path, OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            let reason = if meta.is_dir() {
                "a directory; use find_files to browse it"
            } else {
                "not a regular file"
            };
            return Err(WorkspaceError::InvalidInput(format!(
                "'{}' is {reason}",
                self.display_rel(path)
            )));
        }
        Ok(file)
    }

    pub fn open_dir(&self, path: &Path) -> Result<File, WorkspaceError> {
        match self.open_beneath(path, OFlags::DIRECTORY | OFlags::RDONLY) {
            Err(WorkspaceError::Io(err)) if err.kind() == ErrorKind::NotADirectory => {
                Err(WorkspaceError::InvalidInput(format!(
                    "'{}' is not a directory",
                    self.display_rel(path)
                )))
            }
            result => result,
        }
    }

    pub fn metadata(&self, path: &Path) -> Result<fs::Metadata, WorkspaceError> {
        Ok(self.open_beneath(path, OFlags::PATH)?.metadata()?)
    }

    pub fn read_text(&self, path: &Path, limit: u64) -> Option<String> {
        let mut text = String::new();
        self.open_file(path)
            .ok()?
            .take(limit + 1)
            .read_to_string(&mut text)
            .ok()?;
        (text.len() as u64 <= limit).then_some(text)
    }

    pub(crate) fn read_dir(
        &self,
        path: &Path,
    ) -> Result<impl Iterator<Item = Result<WorkspaceEntry, WorkspaceError>>, WorkspaceError> {
        let dir = self.open_dir(path)?;
        let entries = Dir::read_from(&dir)?;
        Ok(entries
            .filter(
                |entry| !matches!(entry, Ok(e) if matches!(e.file_name().to_bytes(), b"." | b"..")),
            )
            .map(move |entry| {
                let entry = entry?;
                let name = entry.file_name();
                let stat = statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
                Ok(WorkspaceEntry {
                    name: OsString::from_vec(name.to_bytes().to_vec()),
                    kind: FileType::from_raw_mode(stat.st_mode),
                    size: stat.st_size as u64,
                })
            }))
    }

    pub fn resolve_for_write(&self, rel: &str) -> Result<ResolvedWriteTarget, WorkspaceError> {
        self.resolve_mutation(rel, Operation::Edit)
    }

    pub(crate) fn resolve_mutation(
        &self,
        rel: &str,
        op: Operation,
    ) -> Result<ResolvedWriteTarget, WorkspaceError> {
        let clean = validate_relative_components(rel)?;
        check_policy(&clean, op)?;
        let leaf = clean.file_name().ok_or_else(|| {
            WorkspaceError::InvalidInput("path must not refer to the workspace root '.'".into())
        })?;
        let mut parent = self.root().to_path_buf();
        let mut components = clean.parent().unwrap().iter();
        while let Some(component) = components.next() {
            parent.push(component);
            match self
                .open_beneath(&parent, OFlags::PATH | OFlags::NOFOLLOW)
                .and_then(|f| Ok(f.metadata()?))
            {
                Ok(meta) if meta.is_symlink() => {
                    parent = fs::canonicalize(&parent).map_err(|e| {
                        WorkspaceError::PermissionDenied(format!(
                            "cannot resolve parent of '{rel}': {e}"
                        ))
                    })?;
                    check_policy(self.relative(&parent)?, op)?;
                    self.open_dir(&parent)?;
                }
                Ok(meta) if !meta.is_dir() => {
                    return Err(WorkspaceError::InvalidInput(format!(
                        "parent of '{rel}' is not a directory"
                    )));
                }
                Ok(_) => {}
                Err(WorkspaceError::Io(e)) if e.kind() == ErrorKind::NotFound => {
                    parent.extend(components);
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        let target_path = parent.join(leaf);
        let existing_meta = match self.metadata(&target_path) {
            Ok(meta) => Some(meta),
            Err(WorkspaceError::Io(e)) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        Ok(ResolvedWriteTarget {
            display_rel: self.display_rel(&target_path),
            target_path,
            existing_meta,
        })
    }

    pub fn display_rel(&self, path: &Path) -> String {
        self.relative(path)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/")
    }
}

fn check_policy(rel: &Path, op: Operation) -> Result<(), WorkspaceError> {
    if rel.iter().any(|part| {
        part.to_str()
            .is_some_and(|name| PathPolicy::decide(name, op) == Decision::Deny)
    }) {
        return Err(WorkspaceError::PermissionDenied(
            "refusing to modify '.git' metadata".into(),
        ));
    }
    Ok(())
}

pub fn validate_relative_components(rel: &str) -> Result<PathBuf, WorkspaceError> {
    if rel.starts_with("mcptun://") {
        return Err(WorkspaceError::PermissionDenied(
            "output URIs are read-only; use read_files or search".into(),
        ));
    }
    if rel.contains('\0') {
        return Err(WorkspaceError::InvalidInput(
            "path contains NUL byte".into(),
        ));
    }
    let mut out = PathBuf::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            Component::ParentDir => {
                return Err(WorkspaceError::PermissionDenied(format!(
                    "parent traversal '..' is not allowed: '{rel}'"
                )));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(WorkspaceError::PermissionDenied(format!(
                    "absolute paths are not allowed: '{rel}'"
                )));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn resolved_paths_are_checked_again_at_open() {
        let ws = tempfile::tempdir().unwrap();
        let root = WorkspaceRoot::open(ws.path()).unwrap();
        let dir = ws.path().join("src");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("file"), "original").unwrap();
        let resolved = root.resolve_existing("src/file").unwrap();
        let held = root.open_file(&resolved).unwrap();
        fs::rename(&dir, ws.path().join("moved")).unwrap();
        symlink("moved", &dir).unwrap();
        assert!(matches!(
            root.open_file(&resolved),
            Err(WorkspaceError::PermissionDenied(_))
        ));
        assert!(matches!(
            root.open_dir(&dir),
            Err(WorkspaceError::PermissionDenied(_))
        ));
        assert_eq!(std::io::read_to_string(held).unwrap(), "original");
        let fresh = root.resolve_existing("src/file").unwrap();
        assert_eq!(root.read_text(&fresh, 20).as_deref(), Some("original"));
    }
}
