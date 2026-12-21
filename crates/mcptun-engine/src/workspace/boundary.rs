use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::unix::ffi::OsStringExt;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags, openat2, statat};
use rustix::io::Errno;

use super::WorkspaceRoot;
use crate::ToolError;

pub(crate) struct ResolvedWriteTarget {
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
    pub fn resolve_existing(&self, rel: &str) -> Result<PathBuf, ToolError> {
        let candidate = self.root().join(validate_relative_components(rel)?);
        let canonical = fs::canonicalize(candidate).map_err(|e| {
            ToolError::InvalidInput(format!("path '{rel}' could not be resolved: {e}"))
        })?;
        self.relative(&canonical)?;
        Ok(canonical)
    }

    fn relative<'a>(&self, path: &'a Path) -> Result<&'a Path, ToolError> {
        let rel = path.strip_prefix(self.root()).map_err(|_| {
            ToolError::PermissionDenied("path escapes authorized workspace root".into())
        })?;
        Ok(if rel.as_os_str().is_empty() {
            Path::new(".")
        } else {
            rel
        })
    }

    // Canonicalization permits existing internal links. Resolve the resulting
    // components again, without links, in the same syscall that opens the file.
    fn open_beneath(&self, path: &Path, flags: OFlags) -> Result<File, ToolError> {
        let rel = self.relative(path)?;
        match openat2(
            self,
            rel,
            flags | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        ) {
            Ok(fd) => Ok(File::from(fd)),
            Err(Errno::LOOP | Errno::XDEV) => Err(ToolError::PermissionDenied(format!(
                "path '{}' changed or crosses the workspace boundary",
                rel.display()
            ))),
            Err(err) => Err(err.into()),
        }
    }

    pub fn open_file(&self, path: &Path) -> Result<File, ToolError> {
        let file = self.open_beneath(path, OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            let reason = if meta.is_dir() {
                "a directory; use list_dirs to browse it"
            } else {
                "not a regular file"
            };
            return Err(ToolError::InvalidInput(format!(
                "'{}' is {reason}",
                self.display_rel(path)
            )));
        }
        Ok(file)
    }

    pub fn open_dir(&self, path: &Path) -> Result<File, ToolError> {
        match self.open_beneath(path, OFlags::DIRECTORY | OFlags::RDONLY) {
            Err(ToolError::Io(err)) if err.kind() == ErrorKind::NotADirectory => Err(
                ToolError::InvalidInput(format!("'{}' is not a directory", self.display_rel(path))),
            ),
            result => result,
        }
    }

    pub fn metadata(&self, path: &Path) -> Result<fs::Metadata, ToolError> {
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

    pub fn read_dir(
        &self,
        path: &Path,
    ) -> Result<impl Iterator<Item = Result<WorkspaceEntry, ToolError>>, ToolError> {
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

    pub fn resolve_for_write(&self, rel: &str) -> Result<ResolvedWriteTarget, ToolError> {
        let clean = validate_relative_components(rel)?;
        reject_git_metadata(&clean)?;
        let leaf = clean.file_name().ok_or_else(|| {
            ToolError::InvalidInput("path must not refer to the workspace root '.'".into())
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
                        ToolError::PermissionDenied(format!(
                            "cannot resolve parent of '{rel}': {e}"
                        ))
                    })?;
                    reject_git_metadata(self.relative(&parent)?)?;
                    self.open_dir(&parent)?;
                }
                Ok(meta) if !meta.is_dir() => {
                    return Err(ToolError::InvalidInput(format!(
                        "parent of '{rel}' is not a directory"
                    )));
                }
                Ok(_) => {}
                Err(ToolError::Io(e)) if e.kind() == ErrorKind::NotFound => {
                    parent.extend(components);
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        let target_path = parent.join(leaf);
        let existing_meta = match self.metadata(&target_path) {
            Ok(meta) => Some(meta),
            Err(ToolError::Io(e)) if e.kind() == ErrorKind::NotFound => None,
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

fn reject_git_metadata(rel: &Path) -> Result<(), ToolError> {
    if rel.iter().any(|part| part == ".git") {
        return Err(ToolError::PermissionDenied(
            "refusing to modify '.git' metadata".into(),
        ));
    }
    Ok(())
}

pub fn validate_relative_components(rel: &str) -> Result<PathBuf, ToolError> {
    if rel.contains('\0') {
        return Err(ToolError::InvalidInput("path contains NUL byte".into()));
    }
    let mut out = PathBuf::new();
    for comp in Path::new(rel).components() {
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
            Err(ToolError::PermissionDenied(_))
        ));
        assert!(matches!(
            root.open_dir(&dir),
            Err(ToolError::PermissionDenied(_))
        ));
        assert_eq!(std::io::read_to_string(held).unwrap(), "original");
        let fresh = root.resolve_existing("src/file").unwrap();
        assert_eq!(root.read_text(&fresh, 20).as_deref(), Some("original"));
    }
}
