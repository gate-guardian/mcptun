//! Shared publication primitives for workspace changes and reviewed worktrees.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::Access;
use rustix::fs::{AtFlags, Mode, OFlags, RenameFlags, mkdirat, openat, renameat_with, unlinkat};
use rustix::io::Errno;
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::WorkspaceError;
use crate::WorkspaceRoot;

pub const MAX_FILE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CHANGES: usize = 50;

pub struct Snapshot {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub perms: fs::Permissions,
}

impl Snapshot {
    pub fn read(root: &WorkspaceRoot, path: &Path) -> Result<Self, WorkspaceError> {
        let file = root.open_file(path)?;
        let perms = file.metadata()?.permissions();
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_FILE_BYTES {
            return Err(WorkspaceError::InvalidInput(format!(
                "'{}' exceeds the {MAX_FILE_BYTES} byte file limit",
                root.display_rel(path)
            )));
        }
        Ok(Self {
            sha256: hex::encode(Sha256::digest(&bytes)),
            bytes,
            perms,
        })
    }

    pub fn version(&self) -> (&str, bool) {
        (&self.sha256, self.perms.mode() & 0o111 != 0)
    }
}

pub enum MoveSource {
    File { sha256: String, executable: bool },
    Directory { dev: u64, ino: u64 },
}

impl MoveSource {
    pub fn read(root: &WorkspaceRoot, path: &Path) -> Result<Self, WorkspaceError> {
        let meta = root.metadata(path)?;
        if meta.is_dir() {
            return Ok(Self::Directory {
                dev: meta.dev(),
                ino: meta.ino(),
            });
        }
        let file = root.open_file(path)?;
        let executable = file.metadata()?.mode() & 0o111 != 0;
        Ok(Self::File {
            sha256: stream_sha256(file)?,
            executable,
        })
    }

    fn verify(&self, entry: &Entry<'_>) -> Result<(), WorkspaceError> {
        match self {
            Self::File { sha256, executable } => entry.verify((sha256, *executable)),
            Self::Directory { dev, ino } => {
                let meta = entry
                    .open_leaf(OFlags::PATH | OFlags::DIRECTORY)?
                    .metadata()?;
                if (meta.dev(), meta.ino()) != (*dev, *ino) {
                    return Err(entry.conflict());
                }
                Ok(())
            }
        }
    }
}

pub enum Prepared {
    Write {
        path: PathBuf,
        before: Option<Snapshot>,
        after: Vec<u8>,
        executable: Option<bool>,
        move_to: Option<PathBuf>,
    },
    Move {
        src: PathBuf,
        dst: PathBuf,
        source: MoveSource,
    },
    Delete {
        path: PathBuf,
        before: Snapshot,
    },
}

impl Prepared {
    pub fn unchanged(&self) -> bool {
        matches!(self, Self::Write { before: Some(old), after, executable, move_to: None, .. }
            if old.bytes == *after && executable.is_none_or(|mode| mode == old.version().1))
    }
}

/// Worktrees freeze the full digest and mode of both sides before review.
pub struct Publication<'a> {
    pub path: &'a str,
    pub expected: Option<(&'a str, bool)>,
    pub content: Option<(Vec<u8>, bool)>,
}

pub fn publish(
    root: &WorkspaceRoot,
    caps: Access,
    changes: Vec<Publication<'_>>,
    verify_source: impl Fn(&str) -> Result<(), WorkspaceError>,
) -> Result<Vec<String>, WorkspaceError> {
    if !(1..=MAX_CHANGES).contains(&changes.len()) {
        return Err(WorkspaceError::InvalidInput("select 1 to 50 paths".into()));
    }
    let mut prepared = Vec::new();
    let mut paths = Vec::new();
    for Publication {
        path,
        expected,
        content,
    } in changes
    {
        if path.split('/').any(|name| {
            crate::policy::PathPolicy::decide(name, crate::policy::Operation::Deliver)
                == crate::policy::Decision::Deny
        }) {
            return Err(WorkspaceError::PermissionDenied(format!(
                "cannot deliver '{path}'"
            )));
        }
        if content.is_some() && !caps.edit || content.is_none() && !caps.delete {
            let cap = if content.is_some() { "edit" } else { "delete" };
            return Err(WorkspaceError::PermissionDenied(format!(
                "'{path}' requires {cap}"
            )));
        }
        let target = root.resolve_for_write(path)?;
        if target.target_path != root.root().join(path) {
            return Err(WorkspaceError::PermissionDenied(format!(
                "'{path}' crosses a link"
            )));
        }
        let before = target
            .existing_meta
            .as_ref()
            .map(|_| Snapshot::read(root, &target.target_path))
            .transpose()?;
        let current = before.as_ref().map(Snapshot::version);
        let after = content
            .as_ref()
            .map(|(bytes, executable)| (hex::encode(Sha256::digest(bytes)), *executable));
        if current == after.as_ref().map(|(sha, mode)| (sha.as_str(), *mode)) {
            continue;
        }
        if current != expected {
            return Err(WorkspaceError::Conflict(format!(
                "'{path}' differs from the reviewed baseline; resolve the conflict before applying"
            )));
        }
        let change = match content {
            Some((after, executable)) => {
                if after.len() > MAX_FILE_BYTES {
                    return Err(WorkspaceError::InvalidInput(format!(
                        "'{path}' exceeds the edit budget"
                    )));
                }
                Prepared::Write {
                    path: target.target_path,
                    before,
                    after,
                    executable: Some(executable),
                    move_to: None,
                }
            }
            None => Prepared::Delete {
                path: target.target_path,
                before: before.expect("missing already unchanged"),
            },
        };
        paths.push(path.to_owned());
        prepared.push(change);
    }
    commit(root, &prepared, |i| verify_source(&paths[i])).map_err(|failure| {
        let message = format!("'{}' failed: {}", paths[failure.index], failure.error);
        let inspect = failure
            .inspect()
            .map(|i| paths[i].as_str())
            .collect::<Vec<_>>();
        if inspect.is_empty() {
            failure.error.with_message(message)
        } else {
            WorkspaceError::Internal(format!(
                "{message}; rollback incomplete, inspect {}",
                inspect.join(", ")
            ))
        }
    })?;
    Ok(paths)
}

struct Entry<'a> {
    dir: File,
    name: &'a OsStr,
}

impl<'a> Entry<'a> {
    fn open(root: &WorkspaceRoot, path: &'a Path) -> Result<Self, WorkspaceError> {
        Ok(Self {
            dir: root.open_dir(path.parent().expect("validated non-root path"))?,
            name: path.file_name().expect("validated leaf"),
        })
    }

    fn destination(
        root: &WorkspaceRoot,
        path: &'a Path,
        undo: &mut Vec<Undo<'a>>,
    ) -> Result<Self, WorkspaceError> {
        let mut missing = Vec::new();
        let mut parent = path.parent().expect("validated non-root path");
        let mut dir = loop {
            match root.open_dir(parent) {
                Ok(dir) => break dir,
                Err(WorkspaceError::Io(e))
                    if e.kind() == ErrorKind::NotFound && parent != root.root() =>
                {
                    missing.push(parent);
                    parent = parent.parent().expect("workspace ancestor");
                }
                Err(e) => return Err(e),
            }
        };
        for child in missing.into_iter().rev() {
            let name = child.file_name().unwrap();
            match mkdirat(&dir, name, Mode::from_raw_mode(0o777)) {
                Ok(()) => undo.push(Undo::RemoveDir(child)),
                Err(Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
            dir = root.open_dir(child)?;
        }
        Ok(Self {
            dir,
            name: path.file_name().unwrap(),
        })
    }

    fn rename_from(&self, src: &Entry<'_>, replace: bool) -> Result<(), WorkspaceError> {
        let flags = if replace {
            RenameFlags::empty()
        } else {
            RenameFlags::NOREPLACE
        };
        match renameat_with(&src.dir, src.name, &self.dir, self.name, flags) {
            Err(Errno::EXIST) => Err(WorkspaceError::Conflict(format!(
                "target '{}' was created concurrently; re-read before editing",
                self.name.to_string_lossy()
            ))),
            result => Ok(result?),
        }
    }

    fn open_leaf(&self, flags: OFlags) -> Result<File, WorkspaceError> {
        openat(
            &self.dir,
            self.name,
            flags | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(|e| match e {
            Errno::NOENT | Errno::LOOP | Errno::NOTDIR => self.conflict(),
            _ => e.into(),
        })
    }

    fn verify(&self, expected: (&str, bool)) -> Result<(), WorkspaceError> {
        let file = self.open_leaf(OFlags::RDONLY)?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || (meta.mode() & 0o111 != 0) != expected.1
            || stream_sha256(file)? != expected.0
        {
            return Err(self.conflict());
        }
        Ok(())
    }

    fn conflict(&self) -> WorkspaceError {
        WorkspaceError::Conflict(format!(
            "'{}' changed before publication; re-read before editing",
            self.name.to_string_lossy()
        ))
    }

    fn write(
        &self,
        data: &[u8],
        perms: Option<&fs::Permissions>,
        expected: Option<(&str, bool)>,
    ) -> Result<(), WorkspaceError> {
        let temp = format!(".mcptun.tmp.{}", Uuid::new_v4());
        let mut file = File::from(openat(
            &self.dir,
            temp.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC,
            Mode::from_raw_mode(if perms.is_some() { 0o600 } else { 0o666 }),
        )?);
        let result = (|| {
            file.write_all(data)?;
            if let Some(perms) = perms {
                file.set_permissions(perms.clone())?;
            }
            file.sync_all()?;
            if let Some(version) = expected {
                self.verify(version)?;
            }
            self.rename_from(
                &Entry {
                    dir: self.dir.try_clone()?,
                    name: OsStr::new(&temp),
                },
                expected.is_some(),
            )
        })();
        if result.is_err() {
            let _ = unlinkat(&self.dir, temp.as_str(), AtFlags::empty());
        }
        result
    }

    fn remove(&self, version: (&str, bool)) -> Result<(), WorkspaceError> {
        self.verify(version)?;
        Ok(unlinkat(&self.dir, self.name, AtFlags::empty())?)
    }
}

enum Undo<'a> {
    Write(Entry<'a>, Option<&'a Snapshot>, String, bool),
    Delete(Entry<'a>, &'a Snapshot),
    Move(Entry<'a>, Entry<'a>, &'a MoveSource),
    RemoveDir(&'a Path),
}

impl Undo<'_> {
    fn apply(self, root: &WorkspaceRoot) -> Result<(), WorkspaceError> {
        match self {
            Self::Write(entry, Some(snap), sha, mode) => {
                entry.write(&snap.bytes, Some(&snap.perms), Some((&sha, mode)))
            }
            Self::Write(entry, None, sha, mode) => entry.remove((&sha, mode)),
            Self::Delete(entry, snap) => entry.write(&snap.bytes, Some(&snap.perms), None),
            Self::Move(src, dst, source) => {
                source.verify(&dst)?;
                src.rename_from(&dst, false)
            }
            Self::RemoveDir(path) => {
                let entry = Entry::open(root, path)?;
                Ok(unlinkat(entry.dir, entry.name, AtFlags::REMOVEDIR)?)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Preview,
    Applied,
    Unchanged,
    Failed,
    Untouched,
    Reverted,
    RollbackConflict,
    Unknown,
}

#[derive(Debug)]
pub struct Failure {
    pub index: usize,
    pub error: WorkspaceError,
    pub statuses: Vec<Status>,
}

impl Failure {
    pub fn inspect(&self) -> impl Iterator<Item = usize> + '_ {
        self.statuses.iter().enumerate().filter_map(|(i, s)| {
            matches!(s, Status::RollbackConflict | Status::Unknown).then_some(i)
        })
    }
}

pub fn commit(
    root: &WorkspaceRoot,
    prepared: &[Prepared],
    verify: impl Fn(usize) -> Result<(), WorkspaceError>,
) -> Result<(), Failure> {
    // An edited move can publish its destination and then fail to remove the
    // source. Keep every undo action, including that incomplete item's actions.
    let mut journal = Vec::with_capacity(prepared.len());
    for (index, change) in prepared.iter().enumerate() {
        let mut undo = Vec::new();
        let result = verify(index).and_then(|_| commit_one(root, change, &mut undo));
        journal.push(undo);
        if let Err(error) = result {
            let mut statuses = vec![Status::Untouched; prepared.len()];
            for (i, actions) in journal.into_iter().enumerate().rev() {
                let mut status = if i == index {
                    Status::Failed
                } else {
                    Status::Unchanged
                };
                for action in actions.into_iter().rev() {
                    let directory = matches!(action, Undo::RemoveDir(_));
                    match action.apply(root) {
                        Err(WorkspaceError::Conflict(_)) if status != Status::Unknown => {
                            status = Status::RollbackConflict
                        }
                        Err(_) => status = Status::Unknown,
                        Ok(())
                            if !directory
                                && matches!(status, Status::Unchanged | Status::Failed) =>
                        {
                            status = Status::Reverted
                        }
                        Ok(()) => {}
                    }
                }
                statuses[i] = status;
            }
            return Err(Failure {
                index,
                error,
                statuses,
            });
        }
    }
    Ok(())
}

fn commit_one<'a>(
    root: &WorkspaceRoot,
    change: &'a Prepared,
    undo: &mut Vec<Undo<'a>>,
) -> Result<(), WorkspaceError> {
    match change {
        Prepared::Write {
            path,
            before,
            after,
            executable,
            move_to,
        } => {
            if change.unchanged() {
                return Entry::open(root, path)?.verify(before.as_ref().unwrap().version());
            }
            let entry = Entry::destination(root, move_to.as_ref().unwrap_or(path), undo)?;
            let mut perms = before.as_ref().map(|s| s.perms.clone());
            if let Some(executable) = executable {
                let mode = perms.as_ref().map_or(0o644, |p| p.mode() & 0o777);
                let mode = if *executable {
                    mode | ((mode & 0o444) >> 2)
                } else {
                    mode & !0o111
                };
                perms = Some(fs::Permissions::from_mode(mode));
            }
            let source = if move_to.is_some() {
                let src = Entry::open(root, path)?;
                let snap = before.as_ref().expect("edited move has a source");
                src.verify(snap.version())?;
                Some((src, snap))
            } else {
                None
            };
            let replaced = before.as_ref().filter(|_| source.is_none());
            entry.write(after, perms.as_ref(), replaced.map(Snapshot::version))?;
            undo.push(Undo::Write(
                entry,
                replaced,
                hex::encode(Sha256::digest(after)),
                perms.is_some_and(|p| p.mode() & 0o111 != 0),
            ));
            if let Some((src, snap)) = source {
                src.remove(snap.version())?;
                undo.push(Undo::Delete(src, snap));
            }
        }
        Prepared::Move { src, dst, source } => {
            let src = Entry::open(root, src)?;
            let dst = Entry::destination(root, dst, undo)?;
            source.verify(&src)?;
            dst.rename_from(&src, false)?;
            undo.push(Undo::Move(src, dst, source));
        }
        Prepared::Delete { path, before } => {
            let entry = Entry::open(root, path)?;
            entry.remove(before.version())?;
            undo.push(Undo::Delete(entry, before));
        }
    }
    Ok(())
}

fn stream_sha256(mut file: File) -> Result<String, WorkspaceError> {
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests;
