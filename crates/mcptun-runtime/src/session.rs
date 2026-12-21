//! One active job per session, including the time spent in the job queue.

use std::sync::{Arc, Mutex, MutexGuard};

use crate::ToolError;

#[derive(Debug, Default)]
pub struct SessionSlot(Arc<Mutex<Option<Arc<str>>>>);

pub struct SessionLease {
    slot: Arc<Mutex<Option<Arc<str>>>>,
    owner: Arc<str>,
}

impl SessionSlot {
    fn lock(&self) -> MutexGuard<'_, Option<Arc<str>>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn active_job(&self) -> Option<Arc<str>> {
        self.lock().clone()
    }

    pub fn claim(&self, session_id: &str, job_id: &str) -> Result<SessionLease, ToolError> {
        let mut active = self.lock();
        if let Some(owner) = active.as_ref() {
            return Err(ToolError::Busy(format!(
                "session '{session_id}' is busy with job '{owner}'; wait for it or cancel via jobs action=\"cancel\""
            )));
        }
        let owner = Arc::<str>::from(job_id);
        *active = Some(Arc::clone(&owner));
        Ok(SessionLease {
            slot: Arc::clone(&self.0),
            owner,
        })
    }
}

impl SessionLease {
    /// Queued cancellation can release the slot before the runner drops its lease.
    pub fn release_handle(&self) -> impl FnOnce() + Send + 'static {
        let slot = Arc::clone(&self.slot);
        let owner = Arc::clone(&self.owner);
        move || release(&slot, &owner)
    }
}

impl Drop for SessionLease {
    fn drop(&mut self) {
        release(&self.slot, &self.owner);
    }
}

fn release(slot: &Mutex<Option<Arc<str>>>, owner: &Arc<str>) {
    let mut active = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if active
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, owner))
    {
        *active = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_runner_cannot_release_a_new_lease_even_for_the_same_job() {
        let slot = SessionSlot::default();
        let first = slot.claim("session", "job").unwrap();
        assert!(matches!(
            slot.claim("session", "other"),
            Err(ToolError::Busy(_))
        ));
        first.release_handle()();
        let next = slot.claim("session", "job").unwrap();
        drop(first);
        assert_eq!(slot.active_job().as_deref(), Some("job"));
        drop(next);
        assert!(slot.active_job().is_none());
    }
}
