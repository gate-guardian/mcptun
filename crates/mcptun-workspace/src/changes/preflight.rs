use std::path::{Path, PathBuf};

use super::Diagnostics;
use super::{ChangeSet, Delete, Edit, Move, Write, replace};
use crate::FileVersion;
use crate::WorkspaceError;
use crate::policy::Operation;
use crate::publication::{MoveSource, Prepared, Snapshot};
use crate::{ResolvedWriteTarget, WorkspaceRoot};

const MAX_BATCH_BYTES: usize = 64 * 1024 * 1024;
const MAX_WRITE_BYTES: usize = 400 * 1024;

pub struct File {
    pub input: String,
    pub path: String,
    pub moved: Option<(String, String)>,
    pub edited: bool,
}

#[derive(Default)]
pub struct Plan {
    pub files: Vec<File>,
    pub changes: Vec<Prepared>,
}

enum FileChange<'a> {
    Write(&'a Write),
    Edit(&'a Edit),
    Move(&'a Move),
    Delete(&'a Delete),
}

struct Pending<'a> {
    file: File,
    target: ResolvedWriteTarget,
    destination: Option<PathBuf>,
    change: FileChange<'a>,
}

#[derive(Default)]
struct Paths(Vec<(PathBuf, String)>);

impl Paths {
    fn claim(&mut self, path: &Path, position: String, errors: &mut Diagnostics) {
        if let Some((_, other)) = self
            .0
            .iter()
            .find(|(p, _)| path.starts_with(p) || p.starts_with(path))
        {
            errors.invalid(
                &position,
                format!("path conflicts with {other}; use each path once or split the batch"),
            );
        }
        self.0.push((path.into(), position));
    }
}

fn resolve(
    root: &WorkspaceRoot,
    path: &str,
    position: &str,
    operation: Operation,
    errors: &mut Diagnostics,
) -> Result<Option<ResolvedWriteTarget>, WorkspaceError> {
    match root.resolve_mutation(path, operation) {
        Ok(target) => Ok(Some(target)),
        Err(WorkspaceError::PermissionDenied(reason)) => Err(WorkspaceError::PermissionDenied(
            format!("{position}: {reason}"),
        )),
        Err(error) => {
            errors.push(position, error);
            Ok(None)
        }
    }
}

fn normalize<'a>(
    root: &WorkspaceRoot,
    args: &'a ChangeSet,
    errors: &mut Diagnostics,
) -> Result<Vec<Pending<'a>>, WorkspaceError> {
    let mut paths = Paths::default();
    let mut pending: Vec<Pending<'_>> = Vec::new();
    let operations = args
        .writes
        .iter()
        .enumerate()
        .map(|(i, w)| (format!("writes[{i}]"), &w.path, FileChange::Write(w)))
        .chain(
            args.edits
                .iter()
                .enumerate()
                .map(|(i, e)| (format!("edits[{i}]"), &e.path, FileChange::Edit(e))),
        )
        .chain(
            args.moves
                .iter()
                .enumerate()
                .map(|(i, m)| (format!("moves[{i}]"), &m.from, FileChange::Move(m))),
        )
        .chain(
            args.deletes
                .iter()
                .enumerate()
                .map(|(i, d)| (format!("deletes[{i}]"), &d.path, FileChange::Delete(d))),
        );
    for (input, path, change) in operations {
        let field = if matches!(change, FileChange::Move(_)) {
            "from"
        } else {
            "path"
        };
        let position = format!("{input}.{field}");
        let op = if matches!(change, FileChange::Delete(_)) {
            Operation::Delete
        } else {
            Operation::Edit
        };
        let target = resolve(root, path, &position, op, errors)?;
        let mut moved = None;
        let mut destination = None;
        if let FileChange::Move(m) = change {
            let to = format!("{input}.to");
            if let Some(dst) = resolve(root, &m.to, &to, Operation::Edit, errors)? {
                paths.claim(&dst.target_path, to.clone(), errors);
                if dst.existing_meta.is_some() {
                    errors.push(
                        to,
                        WorkspaceError::Conflict(format!(
                            "destination '{}' already exists; choose an unused path",
                            dst.display_rel
                        )),
                    );
                }
                moved = Some((input.clone(), dst.display_rel));
                destination = Some(dst.target_path);
            }
            // Collapse edit + move into one publication at the move's position.
            if let Some(src) = &target
                && let Some(i) = pending.iter().position(|p| {
                    matches!(p.change, FileChange::Edit(_))
                        && p.file.moved.is_none()
                        && p.target.target_path == src.target_path
                })
            {
                let mut edit = pending.remove(i);
                if m.version.is_some() {
                    errors.invalid(
                        format!("{input}.version"),
                        format!(
                            "put the version on {} for a combined edit and move",
                            edit.file.input
                        ),
                    );
                }
                edit.file.moved = moved;
                edit.destination = destination;
                pending.push(edit);
                continue;
            }
        }
        if let Some(target) = target {
            paths.claim(&target.target_path, position, errors);
            let file = File {
                input,
                path: target.display_rel.clone(),
                moved,
                edited: matches!(change, FileChange::Edit(_)),
            };
            pending.push(Pending {
                file,
                target,
                destination,
                change,
            });
        }
    }
    Ok(pending)
}

fn check_version(expected: &FileVersion, sha: Option<&str>) -> Result<(), WorkspaceError> {
    expected
        .validate()
        .map_err(|msg| WorkspaceError::InvalidInput(msg.into()))?;
    let Some(current) = sha.map(FileVersion::from_hex) else {
        return Err(WorkspaceError::Conflict(
            "file does not exist; omit version to create it".into(),
        ));
    };
    if !expected.matches(&current) {
        return Err(WorkspaceError::Conflict(format!(
            "expected {expected}, current {current}; re-read the file before editing"
        )));
    }
    Ok(())
}

fn prepare_one(
    root: &WorkspaceRoot,
    item: Pending<'_>,
    readable_prefix: Option<&str>,
    errors: &mut Diagnostics,
) -> Result<Option<(File, Prepared)>, WorkspaceError> {
    let Pending {
        file,
        target,
        destination,
        change,
    } = item;
    let path = target.target_path;
    let input = &file.input;
    let version = format!("{input}.version");
    if let FileChange::Move(m) = change {
        if target.existing_meta.is_none() {
            errors.invalid(
                format!("{input}.from"),
                "source does not exist; check the original path",
            );
            return Ok(None);
        }
        let source = MoveSource::read(root, &path)?;
        if let Some(expected) = &m.version {
            match &source {
                MoveSource::Directory { .. } => {
                    errors.invalid(version, "omit version when moving a directory")
                }
                MoveSource::File { sha256, .. } => {
                    if let Err(err) = check_version(expected, Some(sha256)) {
                        errors.push(version, err);
                    }
                }
            }
        }
        return Ok(destination.map(|dst| {
            (
                file,
                Prepared::Move {
                    src: path,
                    dst,
                    source,
                },
            )
        }));
    }
    let before = target
        .existing_meta
        .map(|_| Snapshot::read(root, &path))
        .transpose()?;
    let expected = match change {
        FileChange::Write(w) => {
            if w.content.len() > MAX_WRITE_BYTES {
                errors.invalid(
                    format!("{input}.content"),
                    format!("limit content to {MAX_WRITE_BYTES} bytes"),
                );
                return Ok(None);
            }
            if let Some(old) = &before
                && w.version.is_none()
            {
                errors.push(
                    version,
                    WorkspaceError::Conflict(format!(
                        "'{}' exists; re-read and supply version {} to overwrite",
                        file.path,
                        FileVersion::from_hex(&old.sha256)
                    )),
                );
                return Ok(None);
            }
            w.version.as_ref()
        }
        FileChange::Edit(_) | FileChange::Delete(_) if before.is_none() => {
            errors.invalid(
                format!("{input}.path"),
                format!("'{}' does not exist; check the path", file.path),
            );
            return Ok(None);
        }
        FileChange::Edit(e) => {
            let effective = e.version.as_ref();
            if effective.is_none() && e.replacements.iter().any(|r| r.line_range.is_some()) {
                errors.invalid(version, "line_range requires the version from read_files");
                return Ok(None);
            }
            effective
        }
        FileChange::Delete(d) => Some(&d.version),
        FileChange::Move(_) => unreachable!(),
    };
    if let Some(v) = expected
        && let Err(err) = check_version(v, before.as_ref().map(|s| s.sha256.as_str()))
    {
        errors.push(version, err);
        return Ok(None);
    }
    let after = match change {
        FileChange::Write(w) => {
            replace::write(before.as_ref().map(|s| s.bytes.as_slice()), &w.content)
        }
        FileChange::Edit(e) => {
            if !(1..=50).contains(&e.replacements.len()) {
                errors.invalid(
                    format!("{input}.replacements"),
                    "supply 1 to 50 replacements",
                );
                return Ok(None);
            }
            let snap = before.as_ref().unwrap();
            let original = std::str::from_utf8(&snap.bytes).map_err(|_| {
                WorkspaceError::InvalidInput("edits require a UTF-8 text file".into())
            })?;
            let Some(after) = replace::apply(original, e, input, readable_prefix, errors) else {
                return Ok(None);
            };
            if let Some(dst) = destination.as_ref()
                && snap.bytes == after
            {
                let source = MoveSource::File {
                    sha256: snap.sha256.clone(),
                    executable: snap.version().1,
                };
                return Ok(Some((
                    file,
                    Prepared::Move {
                        src: path,
                        dst: dst.clone(),
                        source,
                    },
                )));
            }
            after
        }
        FileChange::Delete(_) => {
            return Ok(Some((
                file,
                Prepared::Delete {
                    path,
                    before: before.unwrap(),
                },
            )));
        }
        FileChange::Move(_) => unreachable!(),
    };
    Ok(Some((
        file,
        Prepared::Write {
            path,
            before,
            after,
            executable: None,
            move_to: destination,
        },
    )))
}

pub fn prepare(
    root: &WorkspaceRoot,
    args: &ChangeSet,
    readable_prefix: Option<&str>,
) -> Result<Result<Plan, Diagnostics>, WorkspaceError> {
    let mut errors = Diagnostics::default();
    let pending = normalize(root, args, &mut errors)?;
    let mut plan = Plan::default();
    let mut bytes = 0;
    for item in pending {
        let input = item.file.input.clone();
        if bytes >= MAX_BATCH_BYTES {
            errors.unchecked(input, "batch snapshots exceed 64 MiB; split the batch");
            continue;
        }
        match prepare_one(root, item, readable_prefix, &mut errors) {
            Err(err @ WorkspaceError::PermissionDenied(_)) => return Err(err),
            Err(err) => errors.push(input, err),
            Ok(None) => {}
            Ok(Some((file, change))) => {
                bytes += match &change {
                    Prepared::Write { before, after, .. } => {
                        before.as_ref().map_or(0, |s| s.bytes.len()) + after.len()
                    }
                    Prepared::Delete { before, .. } => before.bytes.len(),
                    Prepared::Move { .. } => 0,
                };
                if bytes > MAX_BATCH_BYTES {
                    errors.invalid(input, "batch snapshots exceed 64 MiB; split the batch");
                }
                plan.files.push(file);
                plan.changes.push(change);
            }
        }
    }
    Ok(if errors.count() > 0 {
        Err(errors)
    } else {
        Ok(plan)
    })
}
