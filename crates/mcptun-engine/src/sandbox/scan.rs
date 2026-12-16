use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const DEFAULT_MAX_DIRS: usize = 50_000;
const DEFAULT_MAX_ENTRIES: usize = 250_000;
const DEFAULT_MAX_DEPTH: usize = 128;
const DEFAULT_MAX_MASKED_FILES: usize = 1_024;
const DEFAULT_MAX_DURATION: Duration = Duration::from_secs(5);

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensitiveScanMode {
    /// Bubblewrap: collect every regular sensitive file for empty-file bind masking.
    /// Fails closed on unmaskable sensitive entries, budget exhaustion, or read errors.
    CollectForMasking,
    /// Landlock: stop immediately on the first sensitive entry or any scan error/limit.
    FailOnFirst,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitiveScanReport {
    pub sensitive_files: BTreeMap<PathBuf, FileIdentity>,
    pub dirs_visited: usize,
    pub entries_visited: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SensitiveScanError {
    SensitiveFileFound {
        rel_path: String,
    },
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
            Self::SensitiveFileFound { rel_path } => {
                write!(f, "sensitive file detected at '{rel_path}'")
            }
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

#[must_use]
pub fn is_sensitive_env_filename(name: &str) -> bool {
    if name == ".envrc" || name == ".env" {
        return true;
    }
    if name.starts_with(".env.") {
        return !matches!(
            name,
            ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
        );
    }
    false
}

fn display_rel(root: &Path, path: &Path) -> String {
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

/// Unified bounded streaming scanner for sensitive workspace files.
///
/// Unlike legacy scanners, readable subdirectories (including `.git`, `target`,
/// and `node_modules`) are NOT skipped because they remain readable inside
/// the execution sandbox. Any unreadable directory, symlinked `.env*`,
/// non-regular `.env*`, or budget exhaustion fails closed.
pub fn scan_sensitive_files(
    root: &Path,
    mode: SensitiveScanMode,
    budget: &SensitiveScanBudget,
) -> Result<SensitiveScanReport, SensitiveScanError> {
    let started = Instant::now();
    let mut sensitive_files = BTreeMap::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut dirs_visited = 0usize;
    let mut entries_visited = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        check_deadline(started, budget.max_duration)?;
        dirs_visited += 1;
        if dirs_visited > budget.max_dirs {
            return Err(SensitiveScanError::BudgetExceeded {
                detail: format!("directory count exceeded limit ({})", budget.max_dirs),
            });
        }

        let dir_rel = display_rel(root, &dir);
        let read_dir = fs::read_dir(&dir).map_err(|e| SensitiveScanError::ReadError {
            rel_path: dir_rel.clone(),
            detail: e.to_string(),
        })?;

        for item in read_dir {
            check_deadline(started, budget.max_duration)?;
            let entry = item.map_err(|e| SensitiveScanError::ReadError {
                rel_path: dir_rel.clone(),
                detail: e.to_string(),
            })?;
            entries_visited += 1;
            if entries_visited > budget.max_entries {
                return Err(SensitiveScanError::BudgetExceeded {
                    detail: format!("entry count exceeded limit ({})", budget.max_entries),
                });
            }
            let name_os = entry.file_name();
            let name = name_os.to_string_lossy();

            if is_sensitive_env_filename(&name) {
                let path = entry.path();
                let rel_path = display_rel(root, &path);
                match mode {
                    SensitiveScanMode::FailOnFirst => {
                        return Err(SensitiveScanError::SensitiveFileFound { rel_path });
                    }
                    SensitiveScanMode::CollectForMasking => {
                        if sensitive_files.len() >= budget.max_masked_files {
                            return Err(SensitiveScanError::MaskLimitExceeded {
                                limit: budget.max_masked_files,
                            });
                        }
                        let meta = fs::symlink_metadata(&path).map_err(|e| {
                            SensitiveScanError::ReadError {
                                rel_path: rel_path.clone(),
                                detail: e.to_string(),
                            }
                        })?;
                        if !meta.file_type().is_file() {
                            let kind = if meta.file_type().is_symlink() {
                                "symlink"
                            } else if meta.file_type().is_dir() {
                                "directory"
                            } else {
                                "non-regular file"
                            };
                            return Err(SensitiveScanError::UnmaskableEntry { rel_path, kind });
                        }
                        sensitive_files.insert(path, file_identity(&meta));
                    }
                }
                continue;
            }

            // `DirEntry::file_type()` never follows symlinks, so external or internal
            // directory symlinks are not descended into here.
            let ft = entry
                .file_type()
                .map_err(|e| SensitiveScanError::ReadError {
                    rel_path: display_rel(root, &entry.path()),
                    detail: e.to_string(),
                })?;
            if ft.is_dir() {
                if depth >= budget.max_depth {
                    return Err(SensitiveScanError::BudgetExceeded {
                        detail: format!("directory depth exceeded limit ({})", budget.max_depth),
                    });
                }
                // Include scheduled directories in the budget before allocating their paths.
                if dirs_visited + stack.len() >= budget.max_dirs {
                    return Err(SensitiveScanError::BudgetExceeded {
                        detail: format!("directory count exceeded limit ({})", budget.max_dirs),
                    });
                }
                stack.push((entry.path(), depth + 1));
            }
        }
    }

    check_deadline(started, budget.max_duration)?;
    Ok(SensitiveScanReport {
        sensitive_files,
        dirs_visited,
        entries_visited,
    })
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

    use uuid::Uuid;

    use super::{
        SensitiveScanBudget, SensitiveScanError, SensitiveScanMode, is_sensitive_env_filename,
        scan_sensitive_files,
    };

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-scan-{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn template_exceptions_and_sensitive_names_match_spec() {
        for safe in [
            ".env.example",
            ".env.sample",
            ".env.template",
            ".env.dist",
            "app.env",
            "config.json",
        ] {
            assert!(!is_sensitive_env_filename(safe), "{safe} must be allowed");
        }
        for sens in [".env", ".envrc", ".env.local", ".env.prod", ".env.test"] {
            assert!(is_sensitive_env_filename(sens), "{sens} must be sensitive");
        }
    }

    #[test]
    fn scans_git_target_node_modules_and_large_trees_without_truncation() {
        let ws = TempDir::new("large");
        fs::write(ws.0.join(".env.example"), "EXAMPLE=1\n").unwrap();
        fs::create_dir_all(ws.0.join(".git")).unwrap();
        fs::write(ws.0.join(".git/.env"), "GIT_SECRET=1\n").unwrap();
        fs::create_dir_all(ws.0.join("target/debug")).unwrap();
        fs::write(ws.0.join("target/debug/.env.local"), "TARGET_SECRET=1\n").unwrap();
        fs::create_dir_all(ws.0.join("node_modules/pkg")).unwrap();
        fs::write(ws.0.join("node_modules/pkg/.envrc"), "NM_SECRET=1\n").unwrap();

        // > 2,000 directories to ensure old 2,000-dir silent cap does not trigger.
        for i in 0..2_050usize {
            let d = ws.0.join(format!("dirs/b_{:02}/d_{i:04}", i % 50));
            fs::create_dir_all(&d).unwrap();
        }
        // > 64 sensitive files and > 6 directory levels deep.
        let mut deep = ws.0.join("deep");
        for level in 0..10 {
            deep = deep.join(format!("l{level}"));
        }
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join(".env.prod"), "DEEP=1\n").unwrap();
        for i in 0..80usize {
            let d = ws.0.join(format!("secrets/s_{i:03}"));
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join(".env"), format!("S={i}\n")).unwrap();
        }

        let report = scan_sensitive_files(
            &ws.0,
            SensitiveScanMode::CollectForMasking,
            &SensitiveScanBudget::default(),
        )
        .unwrap();
        assert!(report.dirs_visited > 2_000, "dirs={}", report.dirs_visited);
        assert_eq!(report.sensitive_files.len(), 84);
        assert!(report.sensitive_files.contains_key(&ws.0.join(".git/.env")));
        assert!(
            report
                .sensitive_files
                .contains_key(&ws.0.join("target/debug/.env.local"))
        );
        assert!(
            report
                .sensitive_files
                .contains_key(&ws.0.join("node_modules/pkg/.envrc"))
        );
        assert!(report.sensitive_files.contains_key(&deep.join(".env.prod")));

        let ll = scan_sensitive_files(
            &ws.0,
            SensitiveScanMode::FailOnFirst,
            &SensitiveScanBudget::default(),
        )
        .unwrap_err();
        assert!(matches!(ll, SensitiveScanError::SensitiveFileFound { .. }));
    }

    #[test]
    fn wide_directory_accepts_exact_limits_and_rejects_excess_pending_work() {
        let ws = TempDir::new("wide");
        for i in 0..32 {
            fs::create_dir(ws.0.join(format!("dir-{i}"))).unwrap();
        }
        let mut budget = SensitiveScanBudget {
            max_dirs: 33,
            max_entries: 32,
            max_depth: 1,
            ..Default::default()
        };
        let scan = |budget: &SensitiveScanBudget| {
            scan_sensitive_files(&ws.0, SensitiveScanMode::CollectForMasking, budget)
        };
        let report = scan(&budget).unwrap();
        assert_eq!((report.dirs_visited, report.entries_visited), (33, 32));
        budget.max_dirs = 32;
        fs::create_dir(ws.0.join("extra")).unwrap();
        // All children are directories. Their pending count must hit the directory
        // budget before the 33rd entry can exhaust the entry budget.
        assert!(
            matches!(scan(&budget), Err(SensitiveScanError::BudgetExceeded { detail })
            if detail.contains("directory count"))
        );
    }

    #[test]
    fn enforces_budgets_mask_limits_and_unmaskable_entries() {
        let ws = TempDir::new("limits");
        fs::create_dir_all(ws.0.join("a/b/c")).unwrap();
        fs::write(ws.0.join("a/.env"), "A=1\n").unwrap();
        fs::write(ws.0.join("a/b/.env"), "B=1\n").unwrap();

        let err_dirs = scan_sensitive_files(
            &ws.0,
            SensitiveScanMode::CollectForMasking,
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

        let err_entries = scan_sensitive_files(
            &ws.0,
            SensitiveScanMode::CollectForMasking,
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

        let err_depth = scan_sensitive_files(
            &ws.0,
            SensitiveScanMode::CollectForMasking,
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

        let err_time = scan_sensitive_files(
            &ws.0,
            SensitiveScanMode::CollectForMasking,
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

        let err_masks = scan_sensitive_files(
            &ws.0,
            SensitiveScanMode::CollectForMasking,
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
        let dir_env = TempDir::new("direnv");
        fs::create_dir_all(dir_env.0.join(".env")).unwrap();
        let err_dir_env = scan_sensitive_files(
            &dir_env.0,
            SensitiveScanMode::CollectForMasking,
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
            let sym_env = TempDir::new("symenv");
            let outside = TempDir::new("symoutside");
            fs::write(outside.0.join("secret"), "S=1\n").unwrap();
            std::os::unix::fs::symlink(outside.0.join("secret"), sym_env.0.join(".env")).unwrap();
            let err_sym = scan_sensitive_files(
                &sym_env.0,
                SensitiveScanMode::CollectForMasking,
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
    fn unreadable_directory_fails_closed_for_both_modes() {
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping chmod 000 test under root");
            return;
        }

        let ws = TempDir::new("chmod");
        let blocked = ws.0.join("locked");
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

        for mode in [
            SensitiveScanMode::CollectForMasking,
            SensitiveScanMode::FailOnFirst,
        ] {
            let err =
                scan_sensitive_files(&ws.0, mode, &SensitiveScanBudget::default()).unwrap_err();
            assert!(matches!(err, SensitiveScanError::ReadError { .. }), "{err}");
        }
    }
}
