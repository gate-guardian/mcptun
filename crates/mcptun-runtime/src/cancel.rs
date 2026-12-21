//! Cooperative cancellation flag: `AtomicBool` + `Notify` (a flat, non-
//! hierarchical `CancellationToken` equivalent without the tokio-util dep).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::Notify;

#[derive(Debug)]
struct Inner {
    flag: AtomicBool,
    notify: Notify,
}

#[derive(Debug, Clone)]
pub struct CancelFlag(Arc<Inner>);

impl Default for CancelFlag {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelFlag {
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(Inner {
            flag: AtomicBool::new(false),
            notify: Notify::new(),
        }))
    }

    /// Idempotent; wakes all current and future waiters.
    pub fn cancel(&self) {
        self.0.flag.store(true, Ordering::SeqCst);
        self.0.notify.notify_waiters();
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.flag.load(Ordering::SeqCst)
    }

    /// Resolves once the flag is set. Safe to call after `cancel()` (returns
    /// immediately) thanks to the flag check before and after the wait.
    pub async fn notified(&self) {
        if self.is_cancelled() {
            return;
        }
        let wait = self.0.notify.notified();
        tokio::pin!(wait);
        // Register interest before re-checking the flag to avoid the missed
        // wakeup between is_cancelled() and notified().
        wait.as_mut().enable();
        if self.is_cancelled() {
            return;
        }
        wait.await;
    }
}

#[cfg(test)]
mod tests {
    use super::CancelFlag;

    #[tokio::test]
    async fn notified_before_and_after_cancel() {
        let f = CancelFlag::new();
        let g = f.clone();
        let t = tokio::spawn(async move { g.notified().await });
        f.cancel();
        t.await.unwrap();
        // Already-cancelled flag returns immediately.
        f.notified().await;
    }
}
