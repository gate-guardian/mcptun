//! Incremental Linux `inotify` sensitive-file index with singleflight fallback.
//!
//! Avoids re-walking large workspaces on every `run_command` while preserving
//! fail-closed semantics: watches are added *before* reading each directory,
//! pending kernel events are drained before returning a snapshot, and any
//! queue overflow, watch limit exhaustion, or error invalidates the index and
//! falls back to a full scan.

use std::path::Path;
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

use crate::scan::{
    SensitiveScanBudget, SensitiveScanError, SensitiveScanReport, scan_sensitive_files,
};
use crate::{
    FilesystemPolicy, IsolationProbe, MaskedEntries, SandboxBackend, SandboxError,
    VerifiedWorkspace, check_session_masks,
};

static SCAN_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

#[derive(Debug)]
struct Inflight {
    done: Arc<Notify>,
    result: Mutex<Option<Result<SensitiveScanReport, SensitiveScanError>>>,
}

#[derive(Debug, Default)]
struct CacheState {
    #[cfg(target_os = "linux")]
    inotify: Option<Box<linux_inotify::InotifyIndex>>,
    inflight: Option<Arc<Inflight>>,
}

#[derive(Debug)]
pub struct SensitiveScanCache {
    root: std::path::PathBuf,
    mask: crate::scan::MaskingPolicy,
    budget: SensitiveScanBudget,
    state: Arc<Mutex<CacheState>>,
}

impl SensitiveScanCache {
    pub fn new(root: &Path, budget: SensitiveScanBudget, mask: crate::scan::MaskingPolicy) -> Self {
        Self {
            root: root.to_owned(),
            mask,
            budget,
            state: Default::default(),
        }
    }

    pub fn release_watches(&self) {
        #[cfg(target_os = "linux")]
        if let Ok(mut state) = self.state.try_lock() {
            state.inotify = None;
        }
    }

    pub async fn verify_and_scan(
        &self,
        policy: FilesystemPolicy,
        backend: &SandboxBackend,
        session_masked: Option<&MaskedEntries>,
    ) -> Result<VerifiedWorkspace, SandboxError> {
        let scan = self.scan_or_drain().await?;
        let probe = IsolationProbe::from_scan(backend, &self.root, policy.writable, &scan);
        if let Some(reason) = probe.restrictions(backend, policy).first() {
            return Err(SandboxError::Denied(reason.to_string()));
        }
        let SandboxBackend::Bubblewrap { bwrap_bin, .. } = backend else {
            return Err(SandboxError::Denied(backend.summary()));
        };
        let masked = scan
            .map_err(|err| SandboxError::Denied(err.to_string()))?
            .sensitive_files;
        if let Some(previous) = session_masked {
            check_session_masks(&masked, previous).map_err(SandboxError::SessionInvalid)?;
        }
        Ok(VerifiedWorkspace {
            root: self.root.clone(),
            bwrap_bin: bwrap_bin.clone(),
            policy,
            masked,
        })
    }

    async fn scan_or_drain(
        &self,
    ) -> Result<Result<SensitiveScanReport, SensitiveScanError>, SandboxError> {
        let workspace_root = self.root.as_path();
        let budget = self.budget;
        let mask = self.mask;
        loop {
            // Fast path: try draining an active Linux inotify index or join an in-flight rebuild.
            let waiter = {
                let mut guard = self.state.lock().unwrap();
                if let Some(inflight) = guard.inflight.clone() {
                    Some(inflight)
                } else {
                    #[cfg(target_os = "linux")]
                    if let Some(index) = guard.inotify.as_mut() {
                        match index.drain_and_sync(workspace_root, budget) {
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
                .map_err(|_| SandboxError::Internal("scan semaphore closed".into()))?;
            let state_for_worker = Arc::clone(&state);
            let res = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                #[cfg(target_os = "linux")]
                {
                    match linux_inotify::InotifyIndex::build(&root, budget, mask) {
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
                scan_sensitive_files(mask, &root, &budget)
            })
            .await
            .map_err(|err| {
                SandboxError::Internal(format!("sensitive file scan worker failed: {err}"))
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

    use crate::MaskedEntries;
    use crate::scan::{
        Scan, SensitiveScanBudget, SensitiveScanError, SensitiveScanReport, display_rel,
        identity_for_mask,
    };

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
        Ready(Box<InotifyIndex>, SensitiveScanReport),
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
        mask: crate::scan::MaskingPolicy,
        permits: tokio::sync::SemaphorePermit<'static>,
        fd: OwnedFd,
        root: PathBuf,
        budget: SensitiveScanBudget,
        wd_to_path: HashMap<i32, PathBuf>,
        path_to_wd: HashMap<PathBuf, i32>,
        sensitive_files: MaskedEntries,
    }

    // All mounts in this Agent share a finite watch budget. On exhaustion
    // the caller performs a complete bounded scan without retaining watches.
    static WATCHES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(100_000);
    impl InotifyIndex {
        pub(super) fn build(
            root: &Path,
            budget: SensitiveScanBudget,
            mask: crate::scan::MaskingPolicy,
        ) -> BuildOutcome {
            let scan = match Scan::new(budget, mask, Instant::now(), 1) {
                Ok(scan) => scan,
                Err(err) => return BuildOutcome::ScanError(err),
            };
            let raw_fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            if raw_fd < 0 {
                return BuildOutcome::WatchUnavailable;
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

            let mut index = Self {
                permits: WATCHES.try_acquire_many(0).unwrap(),
                fd,
                root: root.to_path_buf(),
                mask,
                budget,
                wd_to_path: HashMap::new(),
                path_to_wd: HashMap::new(),
                sensitive_files: BTreeMap::new(),
            };

            match index.watch_and_scan_subtree(root, 0, &scan) {
                Ok(()) => match scan.finish(index.sensitive_files.clone()) {
                    Ok(report) => BuildOutcome::Ready(Box::new(index), report),
                    Err(err) => BuildOutcome::ScanError(err),
                },
                Err(SubtreeError::WatchUnavailable) => BuildOutcome::WatchUnavailable,
                Err(SubtreeError::Scan(err)) => BuildOutcome::ScanError(err),
            }
        }

        pub(super) fn drain_and_sync(
            &mut self,
            root: &Path,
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
                            drop(self.permits.split(1));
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
                    if (self.mask)(&name_str) {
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
                                Ok(meta) => {
                                    let rel = display_rel(root, &child_path);
                                    let result = identity_for_mask(&meta, &rel).and_then(|id| {
                                        budget.record_mask(
                                            &mut self.sensitive_files,
                                            child_path,
                                            id,
                                        )
                                    });
                                    if let Err(err) = result {
                                        return SyncOutcome::Error(err);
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
                            let dirs = self.wd_to_path.len()
                                + usize::from(!self.path_to_wd.contains_key(&child_path));
                            let scan = match Scan::new(budget, self.mask, started, dirs) {
                                Ok(scan) => scan,
                                Err(err) => return SyncOutcome::Error(err),
                            };
                            match self.watch_and_scan_subtree(&child_path, depth, &scan) {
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
                drop(self.permits.split(1));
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
            let permit = WATCHES
                .try_acquire()
                .map_err(|_| SubtreeError::WatchUnavailable)?;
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
            self.permits.merge(permit);
            self.wd_to_path.insert(wd, dir.to_path_buf());
            self.path_to_wd.insert(dir.to_path_buf(), wd);
            Ok(())
        }

        fn watch_and_scan_subtree(
            &mut self,
            start_dir: &Path,
            start_depth: usize,
            scan: &Scan,
        ) -> Result<(), SubtreeError> {
            let mut stack = vec![(start_dir.to_path_buf(), start_depth)];
            while let Some((dir, depth)) = stack.pop() {
                scan.check_time().map_err(SubtreeError::Scan)?;
                // Watch first so events arriving during enumeration are queued.
                self.add_watch(&dir)?;
                scan.directory(&self.root, &dir, depth, &mut stack, true, |path, id| {
                    self.budget.record_mask(&mut self.sensitive_files, path, id)
                })
                .map_err(SubtreeError::Scan)?;
            }
            scan.check_time().map_err(SubtreeError::Scan)
        }
    }

    enum SubtreeError {
        WatchUnavailable,
        Scan(SensitiveScanError),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::SensitiveScanCache;
    use crate::SandboxBackend;

    fn bwrap() -> SandboxBackend {
        SandboxBackend::Bubblewrap {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
        }
    }

    #[tokio::test]
    async fn incremental_index_tracks_create_replace_delete_and_new_subdirs() {
        let ws = tempfile::tempdir().unwrap();
        fs::write(ws.path().join(".env"), "A=1\n").unwrap();

        let cache = SensitiveScanCache::new(ws.path(), Default::default(), crate::scan::test_mask);
        let caps = crate::FilesystemPolicy::default();
        let backend = bwrap();

        // Initial build sees `.env`.
        let first = cache
            .verify_and_scan(caps, &backend, None)
            .await
            .unwrap()
            .masked;
        assert_eq!(first.len(), 1);
        let old_id = first[&ws.path().join(".env")];

        // Creating a new nested subdir + `.env.local` is caught incrementally.
        fs::create_dir_all(ws.path().join("nested/sub")).unwrap();
        fs::write(ws.path().join("nested/sub/.env.local"), "B=2\n").unwrap();
        let second = cache
            .verify_and_scan(caps, &backend, None)
            .await
            .unwrap()
            .masked;
        assert_eq!(second.len(), 2);
        assert!(second.contains_key(&ws.path().join("nested/sub/.env.local")));

        // Atomic rename replacement changes inode and is detected by session mask check.
        fs::write(ws.path().join(".env.tmp"), "A=2\n").unwrap();
        fs::rename(ws.path().join(".env.tmp"), ws.path().join(".env")).unwrap();
        let third = cache
            .verify_and_scan(caps, &backend, None)
            .await
            .unwrap()
            .masked;
        assert_ne!(third[&ws.path().join(".env")], old_id);
        let session_rejected = cache.verify_and_scan(caps, &backend, Some(&first)).await;
        assert!(matches!(
            session_rejected,
            Err(crate::SandboxError::SessionInvalid(_))
        ));

        // Deleting a sensitive file removes it from the index.
        fs::remove_file(ws.path().join("nested/sub/.env.local")).unwrap();
        let fourth = cache
            .verify_and_scan(caps, &backend, None)
            .await
            .unwrap()
            .masked;
        assert_eq!(fourth.len(), 1);
        assert!(!fourth.contains_key(&ws.path().join("nested/sub/.env.local")));

        // Creating an unmaskable `.env` directory fails closed and recovers once removed.
        let bad_dir = ws.path().join("nested/.env");
        fs::create_dir(&bad_dir).unwrap();
        let err = cache.verify_and_scan(caps, &backend, None).await;
        assert!(matches!(err, Err(crate::SandboxError::Denied(_))));
        fs::remove_dir(&bad_dir).unwrap();
        let recovered = cache
            .verify_and_scan(caps, &backend, None)
            .await
            .unwrap()
            .masked;
        assert_eq!(recovered.len(), 1);
    }

    #[tokio::test]
    async fn concurrent_calls_share_singleflight_and_succeed() {
        let ws = tempfile::tempdir().unwrap();
        for i in 0..8 {
            let d = ws.path().join(format!("p{i}"));
            fs::create_dir(&d).unwrap();
            fs::write(d.join(".env"), format!("K={i}\n")).unwrap();
        }
        let cache = std::sync::Arc::new(SensitiveScanCache::new(
            ws.path(),
            Default::default(),
            crate::scan::test_mask,
        ));
        let caps = crate::FilesystemPolicy::default();
        let backend = bwrap();

        let mut handles = Vec::new();
        for _ in 0..8 {
            let cache = std::sync::Arc::clone(&cache);

            let backend = backend.clone();
            handles.push(tokio::spawn(async move {
                cache.verify_and_scan(caps, &backend, None).await
            }));
        }
        for h in handles {
            let files = h.await.unwrap().unwrap().masked;
            assert_eq!(files.len(), 8);
        }
    }
}
