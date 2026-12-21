//! A new pairing gets a new history. Only reclaim inactive, marked scopes.

use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

const MARKER: &str = ".mcptun-history";
const KEEP_INACTIVE: usize = 4;

#[derive(Debug)]
pub(super) struct ScopeLease(File);

impl Drop for ScopeLease {
    fn drop(&mut self) {
        // A concurrent fork can keep a duplicate descriptor until exec.
        let _ = self.0.unlock();
    }
}

pub(super) fn open(parent: &Path, id: &str, restore: bool) -> io::Result<ScopeLease> {
    if !id.strip_prefix("scope_").is_some_and(simple_uuid) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid history scope ID",
        ));
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)?;
    // Serialize creation and sweeping. A live runner holds its own marker lock.
    let root = File::open(parent)?;
    root.lock()?;
    let scope = parent.join(id);
    let marker = scope.join(MARKER);
    let lease = if restore && scope.try_exists()? {
        if !scope.symlink_metadata()?.is_dir() || !marker.symlink_metadata()?.is_file() {
            return Err(io::Error::other("unrecognized history directory"));
        }
        File::open(marker)?
    } else {
        fs::DirBuilder::new().mode(0o700).create(&scope)?;
        File::create_new(marker)?
    };
    lease
        .try_lock()
        .map_err(|err| io::Error::other(format!("cannot claim history scope: {err}")))?;
    root.unlock()?;
    Ok(ScopeLease(lease))
}

pub(crate) fn sweep(parent: &Path) -> io::Result<()> {
    let root = File::open(parent)?;
    root.lock()?;
    let mut inactive = Vec::new();
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(id) = name.to_str().and_then(|s| s.strip_prefix("scope_")) else {
            continue;
        };
        if !entry.file_type()?.is_dir() || !simple_uuid(id) {
            continue;
        }
        let marker = entry.path().join(MARKER);
        let Ok(meta) = marker.symlink_metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let file = File::open(&marker)?;
        match file.try_lock() {
            Ok(()) => {
                file.unlock()?;
                inactive.push((meta.modified()?, entry.path()));
            }
            Err(fs::TryLockError::WouldBlock) => {}
            Err(fs::TryLockError::Error(err)) => return Err(err),
        }
    }
    inactive.sort_unstable_by(|a, b| b.cmp(a));
    for (_, scope) in inactive.into_iter().skip(KEEP_INACTIVE) {
        let jobs = scope.join("jobs");
        if jobs.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            for entry in fs::read_dir(&jobs)? {
                let entry = entry?;
                if !entry.file_type()?.is_dir() {
                    continue;
                }
                remove_snapshots(&entry.path())?;
            }
            remove_empty(&jobs)?;
        }
        fs::remove_file(scope.join(MARKER))?;
        remove_empty(&scope)?;
    }
    Ok(())
}

fn simple_uuid(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn remove_empty(path: &Path) -> io::Result<()> {
    match fs::remove_dir(path) {
        Err(e) if e.kind() == ErrorKind::DirectoryNotEmpty => Ok(()),
        result => result,
    }
}

fn remove_snapshots(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.starts_with(".job-tmp-")
            || name
                .strip_prefix("job_")
                .and_then(|s| s.strip_suffix(".json"))
                .is_some_and(simple_uuid)
        {
            fs::remove_file(entry.path())?;
        }
    }
    remove_empty(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create(parent: &Path, id: &str) -> io::Result<ScopeLease> {
        let lease = open(parent, id, false)?;
        sweep(parent)?;
        Ok(lease)
    }

    #[test]
    fn sweep_skips_active_and_unmanaged_scopes_and_never_follows_links() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path();
        let next = |index| format!("scope_{index:032x}");
        let active = create(parent, &next(0)).unwrap();
        let mut inherited = Vec::new();
        let unmarked = parent.join(next(1));
        fs::create_dir(&unmarked).unwrap();
        let keep = unmarked.join(format!("job_{:032x}.json", 0));
        fs::write(&keep, "other data").unwrap();
        for index in 2..12 {
            let lease = create(parent, &next(index)).unwrap();
            inherited.push(lease.0.try_clone().unwrap());
            let jobs = parent.join(next(index)).join("jobs");
            let dir = jobs.join("ws");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(format!("job_{index:032x}.json")), "snapshot").unwrap();
            fs::write(dir.join(".job-tmp-partial"), "partial").unwrap();
            if index == 2 {
                fs::write(dir.join("notes"), "keep").unwrap();
                std::os::unix::fs::symlink(&unmarked, jobs.join("link")).unwrap();
            }
            drop(lease);
        }
        let _last = create(parent, &next(12)).unwrap();
        assert!(parent.join(next(0)).join(MARKER).is_file());
        assert!(keep.is_file());
        assert!(parent.join(next(2)).join("jobs/ws/notes").is_file());
        assert_eq!(
            fs::read_dir(parent.join(next(2)).join("jobs/ws"))
                .unwrap()
                .count(),
            1
        );
        assert_eq!(
            (2..12)
                .filter(|i| parent.join(next(*i)).join(MARKER).exists())
                .count(),
            KEEP_INACTIVE
        );
        drop(active);
    }
}
