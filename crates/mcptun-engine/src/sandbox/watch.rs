//! Incremental Linux `inotify` sensitive-file index with singleflight fallback.
//!
//! Avoids re-walking large workspaces on every `run_command` while preserving
//! fail-closed semantics: watches are added *before* reading each directory,
//! pending kernel events are drained before returning a snapshot, and any
//! queue overflow, watch limit exhaustion, or error invalidates the index and
//! falls back to a full scan.

use std::path::Path;
use std::sync::{Arc, Mutex};

use mcptun_protocol::Capabilities;
use tokio::sync::Notify;

use crate::error::ToolError;
use crate::sandbox::scan::{
    SensitiveScanBudget, SensitiveScanError, SensitiveScanMode, SensitiveScanReport,
    scan_sensitive_files,
};
use crate::sandbox::{
    IsolationProbe, MaskedEntries, Restriction, SCAN_SLOTS, SandboxBackend, check_session_masks,
    resolve_capabilities_pure,
};

#[derive(Debug)]
struct Inflight {
    done: Arc<Notify>,
    result: Mutex<Option<Result<SensitiveScanReport, SensitiveScanError>>>,
}

#[derive(Debug, Default)]
struct CacheState {
    #[cfg(target_os = "linux")]
    inotify: Option<linux_inotify::InotifyIndex>,
    inflight: Option<Arc<Inflight>>,
}

#[derive(Debug, Default)]
pub(crate) struct SensitiveScanCache {
    state: Arc<Mutex<CacheState>>,
}

impl SensitiveScanCache {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) async fn verify_and_scan(
        &self,
        effective: Capabilities,
        backend: &SandboxBackend,
        workspace_root: &Path,
        budget: SensitiveScanBudget,
        session_masked: Option<&MaskedEntries>,
    ) -> Result<MaskedEntries, ToolError> {
        if !effective.exec {
            return Err(ToolError::PermissionDenied(
                "exec capability is disabled (workspace was downgraded or started without --allow-exec)"
                    .into(),
            ));
        }

        let mode = match backend {
            SandboxBackend::Landlock { .. } => SensitiveScanMode::FailOnFirst,
            _ => SensitiveScanMode::CollectForMasking,
        };

        let scan = self.scan_or_drain(workspace_root, mode, budget).await?;
        let probe = IsolationProbe::from_scan(backend, workspace_root, effective.edit, &scan);

        let denied =
            |restriction: Restriction| ToolError::PermissionDenied(restriction.to_string());
        let files = scan
            .map_err(|err| {
                denied(Restriction::SensitiveFileMaskingUnavailable {
                    reason: err.to_string(),
                })
            })?
            .sensitive_files;
        let resolution = resolve_capabilities_pure(effective, backend, &probe);
        if let Some(restriction) = resolution.restrictions.into_iter().next() {
            return Err(denied(restriction));
        }
        if let Some(masked) = session_masked {
            check_session_masks(&files, masked).map_err(denied)?;
        }
        Ok(files)
    }

    async fn scan_or_drain(
        &self,
        workspace_root: &Path,
        mode: SensitiveScanMode,
        budget: SensitiveScanBudget,
    ) -> Result<Result<SensitiveScanReport, SensitiveScanError>, ToolError> {
        loop {
            // Fast path: try draining an active Linux inotify index or join an in-flight rebuild.
            let waiter = {
                let mut guard = self.state.lock().unwrap();
                if let Some(inflight) = guard.inflight.clone() {
                    Some(inflight)
                } else {
                    #[cfg(target_os = "linux")]
                    if let Some(index) = guard.inotify.as_mut()
                        && index.matches(workspace_root, mode, budget)
                    {
                        match index.drain_and_sync(workspace_root, mode, budget) {
                            linux_inotify::SyncOutcome::Ok(report) => return Ok(Ok(report)),
                            linux_inotify::SyncOutcome::Error(err) => {
                                // Fail closed and force a clean rebuild on the next call.
                                guard.inotify = None;
                                return Ok(Err(err));
                            }
                            linux_inotify::SyncOutcome::Invalidate => {
                                guard.inotify = None;
                            }
                        }
                    }

                    // Become the singleflight leader for a full rebuild / scan.
                    let inflight = Arc::new(Inflight {
                        done: Arc::new(Notify::new()),
                        result: Mutex::new(None),
                    });
                    guard.inflight = Some(Arc::clone(&inflight));
                    None
                }
            };

            if let Some(inflight) = waiter {
                let notified = inflight.done.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if let Some(res) = inflight.result.lock().unwrap().clone() {
                    // If inotify became active during the leader's build, loop once to drain
                    // any events produced after the leader finished.
                    #[cfg(target_os = "linux")]
                    if self.state.lock().unwrap().inotify.is_some() {
                        continue;
                    }
                    return Ok(res);
                }
                notified.await;
                #[cfg(target_os = "linux")]
                if self.state.lock().unwrap().inotify.is_some() {
                    continue;
                }
                if let Some(res) = inflight.result.lock().unwrap().clone() {
                    return Ok(res);
                }
                continue;
            }

            // Leader path: acquire a global scan slot and run the rebuild on a blocking worker.
            let state = Arc::clone(&self.state);
            let root = workspace_root.to_path_buf();
            let inflight = { state.lock().unwrap().inflight.clone().unwrap() };

            struct LeaderGuard {
                state: Arc<Mutex<CacheState>>,
                inflight: Arc<Inflight>,
            }
            impl Drop for LeaderGuard {
                fn drop(&mut self) {
                    let mut guard = self.state.lock().unwrap();
                    if guard
                        .inflight
                        .as_ref()
                        .is_some_and(|cur| Arc::ptr_eq(cur, &self.inflight))
                    {
                        guard.inflight = None;
                    }
                    self.inflight.done.notify_waiters();
                }
            }
            let _leader_guard = LeaderGuard {
                state: Arc::clone(&state),
                inflight: Arc::clone(&inflight),
            };

            let slot = SCAN_SLOTS
                .acquire()
                .await
                .map_err(|_| ToolError::Internal("scan semaphore closed".into()))?;
            let state_for_worker = Arc::clone(&state);
            let res = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                #[cfg(target_os = "linux")]
                {
                    match linux_inotify::InotifyIndex::build(&root, mode, budget) {
                        linux_inotify::BuildOutcome::Ready(index, report) => {
                            state_for_worker.lock().unwrap().inotify = Some(index);
                            return Ok(report);
                        }
                        linux_inotify::BuildOutcome::ScanError(err) => {
                            state_for_worker.lock().unwrap().inotify = None;
                            return Err(err);
                        }
                        linux_inotify::BuildOutcome::WatchUnavailable => {
                            state_for_worker.lock().unwrap().inotify = None;
                        }
                    }
                }
                let _ = state_for_worker;
                scan_sensitive_files(&root, mode, &budget)
            })
            .await
            .map_err(|err| {
                ToolError::Internal(format!("sensitive file scan worker failed: {err}"))
            })?;

            *inflight.result.lock().unwrap() = Some(res.clone());
            return Ok(res);
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_inotify {
    use std::collections::{BTreeMap, HashMap};
    use std::ffi::{CString, OsStr};
    use std::fs;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::time::Instant;

    use crate::sandbox::MaskedEntries;
    use crate::sandbox::scan::{
        SensitiveScanBudget, SensitiveScanError, SensitiveScanMode, SensitiveScanReport,
        inspect_sensitive_entry, is_sensitive_env_filename,
    };

    const DEADLINE_CHECK_STRIDE: usize = 256;
    const WATCH_MASK: u32 = libc::IN_CREATE
        | libc::IN_MOVED_TO
        | libc::IN_MOVED_FROM
        | libc::IN_DELETE
        | libc::IN_DELETE_SELF
        | libc::IN_MOVE_SELF
        | libc::IN_ATTRIB
        | libc::IN_ONLYDIR
        | libc::IN_DONT_FOLLOW;

    pub(super) enum BuildOutcome {
        Ready(InotifyIndex, SensitiveScanReport),
        ScanError(SensitiveScanError),
        WatchUnavailable,
    }

    pub(super) enum SyncOutcome {
        Ok(SensitiveScanReport),
        Error(SensitiveScanError),
        Invalidate,
    }

    #[derive(Debug)]
    pub(super) struct InotifyIndex {
        fd: OwnedFd,
        root: PathBuf,
        mode: SensitiveScanMode,
        budget: SensitiveScanBudget,
        wd_to_path: HashMap<i32, PathBuf>,
        path_to_wd: HashMap<PathBuf, i32>,
        sensitive_files: MaskedEntries,
    }

    impl InotifyIndex {
        pub(super) fn matches(
            &self,
            root: &Path,
            mode: SensitiveScanMode,
            budget: SensitiveScanBudget,
        ) -> bool {
            self.root == root && self.mode == mode && self.budget == budget
        }

        pub(super) fn build(
            root: &Path,
            mode: SensitiveScanMode,
            budget: SensitiveScanBudget,
        ) -> BuildOutcome {
            let started = Instant::now();
            if started.elapsed() >= budget.max_duration {
                return BuildOutcome::ScanError(SensitiveScanError::BudgetExceeded {
                    detail: format!(
                        "elapsed time exceeded {}ms",
                        budget.max_duration.as_millis()
                    ),
                });
            }
            if budget.max_dirs == 0 {
                return BuildOutcome::ScanError(SensitiveScanError::BudgetExceeded {
                    detail: "directory count exceeded limit (0)".into(),
                });
            }

            let raw_fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            if raw_fd < 0 {
                return BuildOutcome::WatchUnavailable;
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

            let mut index = Self {
                fd,
                root: root.to_path_buf(),
                mode,
                budget,
                wd_to_path: HashMap::new(),
                path_to_wd: HashMap::new(),
                sensitive_files: BTreeMap::new(),
            };

            let mut dirs_visited = 1usize;
            let mut entries_visited = 0usize;
            match index.watch_and_scan_subtree(
                root,
                0,
                started,
                &mut dirs_visited,
                &mut entries_visited,
            ) {
                Ok(()) => {
                    if started.elapsed() >= budget.max_duration {
                        return BuildOutcome::ScanError(SensitiveScanError::BudgetExceeded {
                            detail: format!(
                                "elapsed time exceeded {}ms",
                                budget.max_duration.as_millis()
                            ),
                        });
                    }
                    let report = SensitiveScanReport {
                        sensitive_files: index.sensitive_files.clone(),
                        dirs_visited,
                        entries_visited,
                    };
                    BuildOutcome::Ready(index, report)
                }
                Err(SubtreeError::WatchUnavailable) => BuildOutcome::WatchUnavailable,
                Err(SubtreeError::Scan(err)) => BuildOutcome::ScanError(err),
            }
        }

        pub(super) fn drain_and_sync(
            &mut self,
            root: &Path,
            mode: SensitiveScanMode,
            budget: SensitiveScanBudget,
        ) -> SyncOutcome {
            let started = Instant::now();
            let mut buf = [0u64; 8192]; // 64 KiB aligned buffer
            let byte_buf = unsafe {
                std::slice::from_raw_parts_mut(
                    buf.as_mut_ptr().cast::<u8>(),
                    std::mem::size_of_val(&buf),
                )
            };

            loop {
                let n = unsafe {
                    libc::read(
                        self.fd.as_raw_fd(),
                        byte_buf.as_mut_ptr().cast(),
                        byte_buf.len(),
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    match err.raw_os_error() {
                        Some(libc::EAGAIN) => break,
                        Some(libc::EINTR) => continue,
                        _ => return SyncOutcome::Invalidate,
                    }
                }
                if n == 0 {
                    break;
                }

                let mut offset = 0usize;
                let total = n as usize;
                let header_size = std::mem::size_of::<libc::inotify_event>();
                while offset + header_size <= total {
                    let ev = unsafe {
                        std::ptr::read_unaligned(
                            byte_buf.as_ptr().add(offset).cast::<libc::inotify_event>(),
                        )
                    };
                    let name_len = ev.len as usize;
                    let next_offset = offset.saturating_add(header_size).saturating_add(name_len);
                    if next_offset > total {
                        return SyncOutcome::Invalidate;
                    }
                    let name_bytes = &byte_buf[offset + header_size..next_offset];
                    let nul = name_bytes
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(name_bytes.len());
                    let name_os = OsStr::from_bytes(&name_bytes[..nul]);
                    offset = next_offset;

                    let mask = ev.mask;
                    if mask & (libc::IN_Q_OVERFLOW | libc::IN_UNMOUNT) != 0 {
                        return SyncOutcome::Invalidate;
                    }
                    if mask & libc::IN_IGNORED != 0 {
                        if let Some(old_path) = self.wd_to_path.remove(&ev.wd) {
                            self.path_to_wd.remove(&old_path);
                        }
                        continue;
                    }
                    if mask & (libc::IN_DELETE_SELF | libc::IN_MOVE_SELF) != 0 {
                        return SyncOutcome::Invalidate;
                    }

                    let Some(dir) = self.wd_to_path.get(&ev.wd).cloned() else {
                        return SyncOutcome::Invalidate;
                    };

                    if name_os.is_empty() {
                        if mask & libc::IN_ATTRIB != 0
                            && let Err(e) = fs::read_dir(&dir)
                        {
                            return SyncOutcome::Error(SensitiveScanError::ReadError {
                                rel_path: display_rel(root, &dir),
                                detail: e.to_string(),
                            });
                        }
                        continue;
                    }

                    let name_str = name_os.to_string_lossy();
                    let child_path = dir.join(name_os);

                    // Check sensitive names BEFORE directory handling so directories
                    // literally named `.env` are rejected as unmaskable entries.
                    if is_sensitive_env_filename(&name_str) {
                        if mask & (libc::IN_DELETE | libc::IN_MOVED_FROM) != 0 {
                            self.sensitive_files.remove(&child_path);
                        }
                        if mask & (libc::IN_CREATE | libc::IN_MOVED_TO | libc::IN_ATTRIB) != 0 {
                            match fs::symlink_metadata(&child_path) {
                                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                                    self.sensitive_files.remove(&child_path);
                                }
                                Err(e) => {
                                    return SyncOutcome::Error(SensitiveScanError::ReadError {
                                        rel_path: display_rel(root, &child_path),
                                        detail: e.to_string(),
                                    });
                                }
                                Ok(_) => {
                                    let rel = display_rel(root, &child_path);
                                    match inspect_sensitive_entry(&child_path, &rel, mode) {
                                        Ok(id) => {
                                            if !self.sensitive_files.contains_key(&child_path)
                                                && self.sensitive_files.len()
                                                    >= budget.max_masked_files
                                            {
                                                return SyncOutcome::Error(
                                                    SensitiveScanError::MaskLimitExceeded {
                                                        limit: budget.max_masked_files,
                                                    },
                                                );
                                            }
                                            self.sensitive_files.insert(child_path, id);
                                        }
                                        Err(err) => return SyncOutcome::Error(err),
                                    }
                                }
                            }
                        }
                        continue;
                    }

                    if mask & libc::IN_ISDIR != 0 {
                        if mask & (libc::IN_DELETE | libc::IN_MOVED_FROM) != 0 {
                            self.remove_subtree(&child_path);
                        }
                        if mask & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0 {
                            let depth = child_path
                                .strip_prefix(root)
                                .map(|rel| rel.components().count())
                                .unwrap_or(budget.max_depth + 1);
                            if depth > budget.max_depth {
                                return SyncOutcome::Error(SensitiveScanError::BudgetExceeded {
                                    detail: format!(
                                        "directory depth exceeded limit ({})",
                                        budget.max_depth
                                    ),
                                });
                            }
                            let mut dirs = self.wd_to_path.len();
                            let mut entries = 0usize;
                            match self.watch_and_scan_subtree(
                                &child_path,
                                depth,
                                started,
                                &mut dirs,
                                &mut entries,
                            ) {
                                Ok(()) => {}
                                Err(SubtreeError::WatchUnavailable) => {
                                    return SyncOutcome::Invalidate;
                                }
                                Err(SubtreeError::Scan(err)) => return SyncOutcome::Error(err),
                            }
                        }
                        if mask & libc::IN_ATTRIB != 0
                            && let Err(e) = fs::read_dir(&child_path)
                            && e.kind() != io::ErrorKind::NotFound
                        {
                            return SyncOutcome::Error(SensitiveScanError::ReadError {
                                rel_path: display_rel(root, &child_path),
                                detail: e.to_string(),
                            });
                        }
                    }
                }
            }

            SyncOutcome::Ok(SensitiveScanReport {
                sensitive_files: self.sensitive_files.clone(),
                dirs_visited: self.wd_to_path.len(),
                entries_visited: 0,
            })
        }

        fn remove_subtree(&mut self, prefix: &Path) {
            self.sensitive_files.retain(|p, _| !p.starts_with(prefix));
            let to_remove: Vec<(PathBuf, i32)> = self
                .path_to_wd
                .iter()
                .filter(|(p, _)| p.starts_with(prefix))
                .map(|(p, &wd)| (p.clone(), wd))
                .collect();
            for (path, wd) in to_remove {
                self.path_to_wd.remove(&path);
                self.wd_to_path.remove(&wd);
                unsafe {
                    libc::inotify_rm_watch(self.fd.as_raw_fd(), wd);
                }
            }
        }

        fn add_watch(&mut self, dir: &Path) -> Result<(), SubtreeError> {
            if self.path_to_wd.contains_key(dir) {
                return Ok(());
            }
            if self.wd_to_path.len() >= self.budget.max_dirs {
                return Err(SubtreeError::WatchUnavailable);
            }
            let Ok(c_path) = CString::new(dir.as_os_str().as_bytes()) else {
                return Err(SubtreeError::WatchUnavailable);
            };
            let wd = unsafe {
                libc::inotify_add_watch(self.fd.as_raw_fd(), c_path.as_ptr(), WATCH_MASK)
            };
            if wd < 0 {
                let err = io::Error::last_os_error();
                return match err.raw_os_error() {
                    Some(libc::ENOSPC | libc::EMFILE | libc::ENOMEM) => {
                        Err(SubtreeError::WatchUnavailable)
                    }
                    Some(libc::ENOENT) => Ok(()),
                    _ => Err(SubtreeError::Scan(SensitiveScanError::ReadError {
                        rel_path: display_rel(&self.root, dir),
                        detail: err.to_string(),
                    })),
                };
            }
            self.wd_to_path.insert(wd, dir.to_path_buf());
            self.path_to_wd.insert(dir.to_path_buf(), wd);
            Ok(())
        }

        fn watch_and_scan_subtree(
            &mut self,
            start_dir: &Path,
            start_depth: usize,
            started: Instant,
            scheduled_dirs: &mut usize,
            entries_visited: &mut usize,
        ) -> Result<(), SubtreeError> {
            let mut stack = vec![(start_dir.to_path_buf(), start_depth)];
            while let Some((dir, depth)) = stack.pop() {
                if started.elapsed() >= self.budget.max_duration {
                    return Err(SubtreeError::Scan(SensitiveScanError::BudgetExceeded {
                        detail: format!(
                            "elapsed time exceeded {}ms",
                            self.budget.max_duration.as_millis()
                        ),
                    }));
                }

                // Register the watch BEFORE reading the directory to prevent TOCTOU misses.
                self.add_watch(&dir)?;

                let dir_rel = display_rel(&self.root, &dir);
                let read_dir = match fs::read_dir(&dir) {
                    Ok(rd) => rd,
                    Err(e) if e.kind() == io::ErrorKind::NotFound && dir != self.root => continue,
                    Err(e) => {
                        return Err(SubtreeError::Scan(SensitiveScanError::ReadError {
                            rel_path: dir_rel,
                            detail: e.to_string(),
                        }));
                    }
                };

                for item in read_dir {
                    if *entries_visited & (DEADLINE_CHECK_STRIDE - 1) == 0
                        && started.elapsed() >= self.budget.max_duration
                    {
                        return Err(SubtreeError::Scan(SensitiveScanError::BudgetExceeded {
                            detail: format!(
                                "elapsed time exceeded {}ms",
                                self.budget.max_duration.as_millis()
                            ),
                        }));
                    }
                    let entry = item.map_err(|e| {
                        SubtreeError::Scan(SensitiveScanError::ReadError {
                            rel_path: dir_rel.clone(),
                            detail: e.to_string(),
                        })
                    })?;
                    *entries_visited += 1;
                    if *entries_visited > self.budget.max_entries {
                        return Err(SubtreeError::Scan(SensitiveScanError::BudgetExceeded {
                            detail: format!(
                                "entry count exceeded limit ({})",
                                self.budget.max_entries
                            ),
                        }));
                    }

                    let name_os = entry.file_name();
                    let name = name_os.to_string_lossy();
                    if is_sensitive_env_filename(&name) {
                        let path = entry.path();
                        let rel_path = display_rel(&self.root, &path);
                        let id = inspect_sensitive_entry(&path, &rel_path, self.mode)
                            .map_err(SubtreeError::Scan)?;
                        if !self.sensitive_files.contains_key(&path)
                            && self.sensitive_files.len() >= self.budget.max_masked_files
                        {
                            return Err(SubtreeError::Scan(
                                SensitiveScanError::MaskLimitExceeded {
                                    limit: self.budget.max_masked_files,
                                },
                            ));
                        }
                        self.sensitive_files.insert(path, id);
                        continue;
                    }

                    let ft = entry.file_type().map_err(|e| {
                        SubtreeError::Scan(SensitiveScanError::ReadError {
                            rel_path: display_rel(&self.root, &entry.path()),
                            detail: e.to_string(),
                        })
                    })?;
                    if ft.is_dir() {
                        if depth >= self.budget.max_depth {
                            return Err(SubtreeError::Scan(SensitiveScanError::BudgetExceeded {
                                detail: format!(
                                    "directory depth exceeded limit ({})",
                                    self.budget.max_depth
                                ),
                            }));
                        }
                        if *scheduled_dirs >= self.budget.max_dirs {
                            return Err(SubtreeError::Scan(SensitiveScanError::BudgetExceeded {
                                detail: format!(
                                    "directory count exceeded limit ({})",
                                    self.budget.max_dirs
                                ),
                            }));
                        }
                        *scheduled_dirs += 1;
                        stack.push((entry.path(), depth + 1));
                    }
                }
            }
            Ok(())
        }
    }

    enum SubtreeError {
        WatchUnavailable,
        Scan(SensitiveScanError),
    }

    fn display_rel(root: &Path, path: &Path) -> String {
        match path.strip_prefix(root) {
            Ok(rel) if rel.as_os_str().is_empty() => ".".to_string(),
            Ok(rel) => rel.to_string_lossy().into_owned(),
            Err(_) => path.display().to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use mcptun_protocol::Capabilities;

    use super::SensitiveScanCache;
    use crate::sandbox::SandboxBackend;
    use crate::test_support::TempDir;

    fn bwrap() -> SandboxBackend {
        SandboxBackend::Bubblewrap {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            net_isolated: true,
        }
    }

    #[tokio::test]
    async fn incremental_index_tracks_create_replace_delete_and_new_subdirs() {
        let ws = TempDir::new("watch-inc");
        fs::write(ws.0.join(".env"), "A=1\n").unwrap();

        let cache = SensitiveScanCache::new();
        let caps = Capabilities::read_exec();
        let backend = bwrap();

        // Initial build sees `.env`.
        let first = cache
            .verify_and_scan(caps, &backend, &ws.0, Default::default(), None)
            .await
            .unwrap();
        assert_eq!(first.len(), 1);
        let old_id = first[&ws.0.join(".env")];

        // Creating a new nested subdir + `.env.local` is caught incrementally.
        fs::create_dir_all(ws.0.join("nested/sub")).unwrap();
        fs::write(ws.0.join("nested/sub/.env.local"), "B=2\n").unwrap();
        let second = cache
            .verify_and_scan(caps, &backend, &ws.0, Default::default(), None)
            .await
            .unwrap();
        assert_eq!(second.len(), 2);
        assert!(second.contains_key(&ws.0.join("nested/sub/.env.local")));

        // Atomic rename replacement changes inode and is detected by session mask check.
        fs::write(ws.0.join(".env.tmp"), "A=2\n").unwrap();
        fs::rename(ws.0.join(".env.tmp"), ws.0.join(".env")).unwrap();
        let third = cache
            .verify_and_scan(caps, &backend, &ws.0, Default::default(), None)
            .await
            .unwrap();
        assert_ne!(third[&ws.0.join(".env")], old_id);
        let session_rejected = cache
            .verify_and_scan(caps, &backend, &ws.0, Default::default(), Some(&first))
            .await;
        assert!(matches!(
            session_rejected,
            Err(crate::ToolError::PermissionDenied(_))
        ));

        // Deleting a sensitive file removes it from the index.
        fs::remove_file(ws.0.join("nested/sub/.env.local")).unwrap();
        let fourth = cache
            .verify_and_scan(caps, &backend, &ws.0, Default::default(), None)
            .await
            .unwrap();
        assert_eq!(fourth.len(), 1);
        assert!(!fourth.contains_key(&ws.0.join("nested/sub/.env.local")));

        // Creating an unmaskable `.env` directory fails closed and recovers once removed.
        let bad_dir = ws.0.join("nested/.env");
        fs::create_dir(&bad_dir).unwrap();
        let err = cache
            .verify_and_scan(caps, &backend, &ws.0, Default::default(), None)
            .await;
        assert!(matches!(err, Err(crate::ToolError::PermissionDenied(_))));
        fs::remove_dir(&bad_dir).unwrap();
        let recovered = cache
            .verify_and_scan(caps, &backend, &ws.0, Default::default(), None)
            .await
            .unwrap();
        assert_eq!(recovered.len(), 1);
    }

    #[tokio::test]
    async fn concurrent_calls_share_singleflight_and_succeed() {
        let ws = TempDir::new("watch-sf");
        for i in 0..8 {
            let d = ws.0.join(format!("p{i}"));
            fs::create_dir(&d).unwrap();
            fs::write(d.join(".env"), format!("K={i}\n")).unwrap();
        }
        let cache = std::sync::Arc::new(SensitiveScanCache::new());
        let caps = Capabilities::read_exec();
        let backend = bwrap();

        let mut handles = Vec::new();
        for _ in 0..8 {
            let cache = std::sync::Arc::clone(&cache);
            let root = ws.0.clone();
            let backend = backend.clone();
            handles.push(tokio::spawn(async move {
                cache
                    .verify_and_scan(caps, &backend, &root, Default::default(), None)
                    .await
            }));
        }
        for h in handles {
            let files = h.await.unwrap().unwrap();
            assert_eq!(files.len(), 8);
        }
    }
}
