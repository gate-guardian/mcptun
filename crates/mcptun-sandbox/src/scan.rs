use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const DEFAULT_MAX_DIRS: usize = 50_000;
const DEFAULT_MAX_ENTRIES: usize = 250_000;
const DEFAULT_MAX_DEPTH: usize = 128;
const DEFAULT_MAX_MASKED_FILES: usize = 1_024;
const DEFAULT_MAX_DURATION: Duration = Duration::from_secs(5);
const DEADLINE_CHECK_STRIDE: usize = 256;
const MAX_PARALLEL_WORKERS: usize = 4;

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
}

#[cfg(not(unix))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity;

#[cfg(unix)]
pub(crate) fn file_identity(meta: &fs::Metadata) -> FileIdentity {
    use std::os::unix::fs::MetadataExt;
    FileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

#[cfg(not(unix))]
pub(crate) fn file_identity(_meta: &fs::Metadata) -> FileIdentity {
    FileIdentity
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SensitiveScanBudget {
    pub max_dirs: usize,
    pub max_entries: usize,
    pub max_depth: usize,
    pub max_masked_files: usize,
    pub max_duration: Duration,
}

impl Default for SensitiveScanBudget {
    fn default() -> Self {
        Self {
            max_dirs: DEFAULT_MAX_DIRS,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_depth: DEFAULT_MAX_DEPTH,
            max_masked_files: DEFAULT_MAX_MASKED_FILES,
            max_duration: DEFAULT_MAX_DURATION,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitiveScanReport {
    pub sensitive_files: BTreeMap<PathBuf, FileIdentity>,
    pub dirs_visited: usize,
    pub entries_visited: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SensitiveScanError {
    UnmaskableEntry {
        rel_path: String,
        kind: &'static str,
    },
    MaskLimitExceeded {
        limit: usize,
    },
    BudgetExceeded {
        detail: String,
    },
    ReadError {
        rel_path: String,
        detail: String,
    },
}

impl fmt::Display for SensitiveScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnmaskableEntry { rel_path, kind } => {
                write!(
                    f,
                    "sensitive entry '{rel_path}' is a {kind} and cannot be safely masked"
                )
            }
            Self::MaskLimitExceeded { limit } => {
                write!(f, "sensitive file mask count exceeded limit ({limit})")
            }
            Self::BudgetExceeded { detail } => {
                write!(f, "sensitive file scan budget exceeded: {detail}")
            }
            Self::ReadError { rel_path, detail } => {
                write!(f, "failed to scan '{rel_path}': {detail}")
            }
        }
    }
}

impl std::error::Error for SensitiveScanError {}

/// Bound to a cache at construction, including all subsequent watch updates.
pub type MaskingPolicy = fn(&str) -> bool;

#[cfg(test)]
pub(crate) fn test_mask(name: &str) -> bool {
    name.starts_with(".env") && name != ".env.example"
}

pub(crate) fn display_rel(root: &Path, path: &Path) -> String {
    match path.strip_prefix(root) {
        Ok(rel) if rel.as_os_str().is_empty() => ".".to_string(),
        Ok(rel) => rel.to_string_lossy().into_owned(),
        Err(_) => path.display().to_string(),
    }
}

fn check_deadline(started: Instant, max_duration: Duration) -> Result<(), SensitiveScanError> {
    if started.elapsed() >= max_duration {
        return Err(SensitiveScanError::BudgetExceeded {
            detail: format!("elapsed time exceeded {}ms", max_duration.as_millis()),
        });
    }
    Ok(())
}

/// Full scans and watched subtrees charge the same limits before queuing work.
pub(crate) struct Scan {
    budget: SensitiveScanBudget,
    mask: MaskingPolicy,
    started: Instant,
    dirs: AtomicUsize,
    entries: AtomicUsize,
}

impl Scan {
    pub(crate) fn new(
        budget: SensitiveScanBudget,
        mask: MaskingPolicy,
        started: Instant,
        dirs: usize,
    ) -> Result<Self, SensitiveScanError> {
        check_deadline(started, budget.max_duration)?;
        if dirs > budget.max_dirs {
            return Err(Self::limit("directory count", budget.max_dirs));
        }
        Ok(Self {
            budget,
            mask,
            started,
            dirs: AtomicUsize::new(dirs),
            entries: AtomicUsize::new(0),
        })
    }

    fn limit(name: &str, limit: usize) -> SensitiveScanError {
        SensitiveScanError::BudgetExceeded {
            detail: format!("{name} exceeded limit ({limit})"),
        }
    }

    pub(crate) fn check_time(&self) -> Result<(), SensitiveScanError> {
        check_deadline(self.started, self.budget.max_duration)
    }

    pub(crate) fn finish(
        self,
        sensitive_files: crate::MaskedEntries,
    ) -> Result<SensitiveScanReport, SensitiveScanError> {
        self.check_time()?;
        Ok(SensitiveScanReport {
            sensitive_files,
            dirs_visited: self.dirs.into_inner(),
            entries_visited: self.entries.into_inner(),
        })
    }

    pub(crate) fn directory(
        &self,
        root: &Path,
        dir: &Path,
        depth: usize,
        stack: &mut Vec<(PathBuf, usize)>,
        watched: bool,
        mut record: impl FnMut(PathBuf, FileIdentity) -> Result<(), SensitiveScanError>,
    ) -> Result<(), SensitiveScanError> {
        self.check_time()?;
        let read_error = |e: io::Error| SensitiveScanError::ReadError {
            rel_path: display_rel(root, dir),
            detail: e.to_string(),
        };
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if watched && dir != root && e.kind() == io::ErrorKind::NotFound => {
                return Ok(());
            }
            Err(e) => return Err(read_error(e)),
        };
        for item in entries {
            let entry = item.map_err(read_error)?;
            let count = self.entries.fetch_add(1, Ordering::Relaxed);
            if count.is_multiple_of(DEADLINE_CHECK_STRIDE) {
                self.check_time()?;
            }
            if count >= self.budget.max_entries {
                return Err(Self::limit("entry count", self.budget.max_entries));
            }
            if (self.mask)(&entry.file_name().to_string_lossy()) {
                let path = entry.path();
                let id = inspect_sensitive_entry(&path, &display_rel(root, &path))?;
                record(path, id)?;
                continue;
            }
            // Directory symlinks are never followed.
            let kind = entry
                .file_type()
                .map_err(|e| SensitiveScanError::ReadError {
                    rel_path: display_rel(root, &entry.path()),
                    detail: e.to_string(),
                })?;
            if kind.is_dir() {
                if depth >= self.budget.max_depth {
                    return Err(Self::limit("directory depth", self.budget.max_depth));
                }
                if self.dirs.fetch_add(1, Ordering::Relaxed) >= self.budget.max_dirs {
                    return Err(Self::limit("directory count", self.budget.max_dirs));
                }
                stack.push((entry.path(), depth + 1));
            }
        }
        Ok(())
    }
}

/// Traverse every readable directory, including Git metadata and build outputs.
pub fn scan_sensitive_files(
    mask: MaskingPolicy,
    root: &Path,
    budget: &SensitiveScanBudget,
) -> Result<SensitiveScanReport, SensitiveScanError> {
    let scan = Scan::new(*budget, mask, Instant::now(), 1)?;
    let found = Mutex::new(BTreeMap::new());
    let record = |path, id| budget.record_mask(&mut found.lock().unwrap(), path, id);
    let mut stack = Vec::new();
    scan.directory(root, root, 0, &mut stack, false, record)?;
    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(2)
        .min(MAX_PARALLEL_WORKERS)
        .min(stack.len());
    if workers < 2 || budget.max_depth <= 1 {
        while let Some((dir, depth)) = stack.pop() {
            scan.directory(root, &dir, depth, &mut stack, false, record)?;
        }
    } else {
        // Publish children after each directory. The last worker processes any
        // remaining descendants even if its peers already drained the queue.
        let queue = Mutex::new(Ok(stack));
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    let mut children = Vec::new();
                    loop {
                        let next = {
                            let mut pending = queue.lock().unwrap();
                            let Ok(stack) = pending.as_mut() else { break };
                            stack.append(&mut children);
                            stack.pop()
                        };
                        let Some((dir, depth)) = next else { break };
                        if let Err(err) =
                            scan.directory(root, &dir, depth, &mut children, false, record)
                        {
                            let mut pending = queue.lock().unwrap();
                            if pending.is_ok() {
                                *pending = Err(err);
                            }
                            break;
                        }
                    }
                });
            }
        });
        queue.into_inner().unwrap()?;
    }
    scan.finish(found.into_inner().unwrap())
}

impl SensitiveScanBudget {
    pub(crate) fn record_mask(
        &self,
        files: &mut BTreeMap<PathBuf, FileIdentity>,
        path: PathBuf,
        id: FileIdentity,
    ) -> Result<(), SensitiveScanError> {
        if files.len() >= self.max_masked_files && !files.contains_key(&path) {
            return Err(SensitiveScanError::MaskLimitExceeded {
                limit: self.max_masked_files,
            });
        }
        files.insert(path, id);
        Ok(())
    }
}

fn inspect_sensitive_entry(
    path: &Path,
    rel_path: &str,
) -> Result<FileIdentity, SensitiveScanError> {
    let meta = fs::symlink_metadata(path).map_err(|e| SensitiveScanError::ReadError {
        rel_path: rel_path.to_owned(),
        detail: e.to_string(),
    })?;
    identity_for_mask(&meta, rel_path)
}

pub(crate) fn identity_for_mask(
    meta: &fs::Metadata,
    rel_path: &str,
) -> Result<FileIdentity, SensitiveScanError> {
    if !meta.file_type().is_file() {
        let kind = if meta.file_type().is_symlink() {
            "symlink"
        } else if meta.file_type().is_dir() {
            "directory"
        } else {
            "non-regular file"
        };
        return Err(SensitiveScanError::UnmaskableEntry {
            rel_path: rel_path.to_owned(),
            kind,
        });
    }
    Ok(file_identity(meta))
}

pub(crate) fn verify_regular_mask_target(
    path: &Path,
    expected: FileIdentity,
) -> Result<(), io::Error> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(io::Error::other(
            "sensitive target changed to a non-regular entry before bind-mounting",
        ));
    }
    if file_identity(&meta) != expected {
        return Err(io::Error::other(
            "sensitive target identity changed before bind-mounting",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::Duration;

    use super::{SensitiveScanBudget, SensitiveScanError};

    #[test]
    fn scans_git_target_node_modules_and_large_trees_without_truncation() {
        let ws = tempfile::tempdir().unwrap();
        fs::write(ws.path().join(".env.example"), "EXAMPLE=1\n").unwrap();
        fs::create_dir_all(ws.path().join(".git")).unwrap();
        fs::write(ws.path().join(".git/.env"), "GIT_SECRET=1\n").unwrap();
        fs::create_dir_all(ws.path().join("target/debug")).unwrap();
        fs::write(
            ws.path().join("target/debug/.env.local"),
            "TARGET_SECRET=1\n",
        )
        .unwrap();
        fs::create_dir_all(ws.path().join("node_modules/pkg")).unwrap();
        fs::write(ws.path().join("node_modules/pkg/.envrc"), "NM_SECRET=1\n").unwrap();

        // > 2,000 directories to ensure old 2,000-dir silent cap does not trigger.
        for i in 0..2_050usize {
            let d = ws.path().join(format!("dirs/b_{:02}/d_{i:04}", i % 50));
            fs::create_dir_all(&d).unwrap();
        }
        // > 64 sensitive files and > 6 directory levels deep.
        let mut deep = ws.path().join("deep");
        for level in 0..10 {
            deep = deep.join(format!("l{level}"));
        }
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join(".env.prod"), "DEEP=1\n").unwrap();
        for i in 0..80usize {
            let d = ws.path().join(format!("secrets/s_{i:03}"));
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join(".env"), format!("S={i}\n")).unwrap();
        }

        let report = super::scan_sensitive_files(
            super::test_mask,
            ws.path(),
            &SensitiveScanBudget::default(),
        )
        .unwrap();
        assert!(report.dirs_visited > 2_000, "dirs={}", report.dirs_visited);
        assert_eq!(report.sensitive_files.len(), 84);
        assert!(
            report
                .sensitive_files
                .contains_key(&ws.path().join(".git/.env"))
        );
        assert!(
            report
                .sensitive_files
                .contains_key(&ws.path().join("target/debug/.env.local"))
        );
        assert!(
            report
                .sensitive_files
                .contains_key(&ws.path().join("node_modules/pkg/.envrc"))
        );
        assert!(report.sensitive_files.contains_key(&deep.join(".env.prod")));
    }

    #[test]
    fn wide_directory_accepts_exact_limits_and_rejects_excess_pending_work() {
        let ws = tempfile::tempdir().unwrap();
        for i in 0..32 {
            fs::create_dir(ws.path().join(format!("dir-{i}"))).unwrap();
        }
        let mut budget = SensitiveScanBudget {
            max_dirs: 33,
            max_entries: 32,
            max_depth: 1,
            ..Default::default()
        };
        let scan = |budget: &SensitiveScanBudget| {
            super::scan_sensitive_files(super::test_mask, ws.path(), budget)
        };
        let report = scan(&budget).unwrap();
        assert_eq!((report.dirs_visited, report.entries_visited), (33, 32));
        budget.max_dirs = 32;
        fs::create_dir(ws.path().join("extra")).unwrap();
        // All children are directories. Their pending count must hit the directory
        // budget before the 33rd entry can exhaust the entry budget.
        assert!(
            matches!(scan(&budget), Err(SensitiveScanError::BudgetExceeded { detail })
            if detail.contains("directory count"))
        );
    }

    #[test]
    fn enforces_budgets_mask_limits_and_unmaskable_entries() {
        let ws = tempfile::tempdir().unwrap();
        fs::create_dir_all(ws.path().join("a/b/c")).unwrap();
        fs::write(ws.path().join("a/.env"), "A=1\n").unwrap();
        fs::write(ws.path().join("a/b/.env"), "B=1\n").unwrap();

        let err_dirs = super::scan_sensitive_files(
            super::test_mask,
            ws.path(),
            &SensitiveScanBudget {
                max_dirs: 2,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(
            err_dirs,
            SensitiveScanError::BudgetExceeded { .. }
        ));

        let err_entries = super::scan_sensitive_files(
            super::test_mask,
            ws.path(),
            &SensitiveScanBudget {
                max_entries: 1,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(
            err_entries,
            SensitiveScanError::BudgetExceeded { .. }
        ));

        let err_depth = super::scan_sensitive_files(
            super::test_mask,
            ws.path(),
            &SensitiveScanBudget {
                max_depth: 1,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(
            err_depth,
            SensitiveScanError::BudgetExceeded { .. }
        ));

        let err_time = super::scan_sensitive_files(
            super::test_mask,
            ws.path(),
            &SensitiveScanBudget {
                max_duration: Duration::ZERO,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(
            err_time,
            SensitiveScanError::BudgetExceeded { .. }
        ));

        let err_masks = super::scan_sensitive_files(
            super::test_mask,
            ws.path(),
            &SensitiveScanBudget {
                max_masked_files: 1,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(
            err_masks,
            SensitiveScanError::MaskLimitExceeded { limit: 1 }
        ));

        // Directory named `.env` is unmaskable
        let dir_env = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir_env.path().join(".env")).unwrap();
        let err_dir_env = super::scan_sensitive_files(
            super::test_mask,
            dir_env.path(),
            &SensitiveScanBudget::default(),
        )
        .unwrap_err();
        assert!(matches!(
            err_dir_env,
            SensitiveScanError::UnmaskableEntry {
                kind: "directory",
                ..
            }
        ));

        // Symlink named `.env` is unmaskable
        #[cfg(unix)]
        {
            let sym_env = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            fs::write(outside.path().join("secret"), "S=1\n").unwrap();
            std::os::unix::fs::symlink(outside.path().join("secret"), sym_env.path().join(".env"))
                .unwrap();
            let err_sym = super::scan_sensitive_files(
                super::test_mask,
                sym_env.path(),
                &SensitiveScanBudget::default(),
            )
            .unwrap_err();
            assert!(matches!(
                err_sym,
                SensitiveScanError::UnmaskableEntry {
                    kind: "symlink",
                    ..
                }
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_directory_fails_closed() {
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping chmod 000 test under root");
            return;
        }

        let ws = tempfile::tempdir().unwrap();
        let blocked = ws.path().join("locked");
        fs::create_dir_all(&blocked).unwrap();
        fs::write(blocked.join("file.txt"), "hello\n").unwrap();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();

        struct RestorePerm(PathBuf);
        impl Drop for RestorePerm {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
            }
        }
        let _restore = RestorePerm(blocked);

        let err = super::scan_sensitive_files(
            super::test_mask,
            ws.path(),
            &SensitiveScanBudget::default(),
        )
        .unwrap_err();
        assert!(matches!(err, SensitiveScanError::ReadError { .. }), "{err}");
    }
}
