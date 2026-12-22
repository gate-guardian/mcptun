use mcptun_protocol::AgentMessage;
use std::collections::HashMap;
use tokio::sync::oneshot;

type ObservationKey = (String, String, String);

struct Observer {
    task: tokio::task::AbortHandle,
    wait_released: Option<oneshot::Receiver<()>>,
}

/// Owned by one websocket generation. Only observer tasks are abortable here.
#[derive(Default)]
pub(super) struct Observers {
    handles: HashMap<ObservationKey, Observer>,
    tasks: tokio::task::JoinSet<(ObservationKey, Option<AgentMessage>)>,
}

impl Observers {
    pub(super) fn observe(
        &mut self,
        key: ObservationKey,
        remaining_ms: u64,
        is_wait: bool,
        future: impl Future<Output = AgentMessage> + Send + 'static,
    ) {
        if remaining_ms == 0 {
            return;
        }
        let std::collections::hash_map::Entry::Vacant(slot) = self.handles.entry(key.clone())
        else {
            return;
        };
        let budget = tokio::time::Duration::from_millis(remaining_ms.min(75_000));
        let deadline = tokio::time::Instant::now() + budget;
        let (release, wait_released) = is_wait.then(oneshot::channel).unzip();
        // Tuple drop order also releases the wait permit first if aborted before polling.
        let pending = (future, release);
        let task = self.tasks.spawn(async move {
            let (future, _release) = pending;
            if tokio::time::Instant::now() >= deadline {
                return (key, None);
            }
            let reply = tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => None,
                reply = future => Some(reply),
            };
            (key, reply)
        });
        slot.insert(Observer {
            task,
            wait_released,
        });
    }

    pub(super) async fn detach(&mut self, key: ObservationKey) {
        if let Some(observer) = self.handles.remove(&key) {
            observer.task.abort();
            // A subsequent wait on this connection may immediately reuse the last slot.
            if let Some(released) = observer.wait_released {
                let _ = released.await;
            }
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    pub(super) async fn shutdown(&mut self) {
        self.tasks.shutdown().await;
    }

    pub(super) async fn next(&mut self) -> Result<Option<AgentMessage>, tokio::task::JoinError> {
        let (id, (key, reply)) = match self.tasks.join_next_with_id().await {
            Some(Ok(result)) => result,
            Some(Err(error)) if !error.is_cancelled() => return Err(error),
            _ => return Ok(None),
        };
        // A detached request key may already belong to another task.
        if self.handles.get(&key).is_some_and(|h| h.task.id() == id) {
            self.handles.remove(&key);
            return Ok(reply);
        }
        Ok(None)
    }
}
#[cfg(test)]
mod tests {
    use super::AgentMessage;
    use std::{sync::Arc, time::Duration};
    #[tokio::test]
    async fn observer_release_is_scoped_to_connection_and_transport_deadline() {
        use super::Observers;
        let key = ("ws".to_owned(), "scope".to_owned(), "r1".to_owned());
        let mut old = Observers::default();
        let mut new = Observers::default();
        let slots = Arc::new(tokio::sync::Semaphore::new(2));
        let hold = || {
            let permit = Arc::clone(&slots).try_acquire_owned().unwrap();
            async move {
                let _permit = permit;
                std::future::pending::<AgentMessage>().await
            }
        };
        old.observe(key.clone(), 5_000, true, hold());
        new.observe(key.clone(), 5_000, true, hold());
        old.detach(key.clone()).await;
        assert_eq!(slots.available_permits(), 1);
        old.detach(key.clone()).await;
        new.detach(("other".into(), "scope".into(), "r1".into()))
            .await;
        new.detach(("ws".into(), "wrong".into(), "r1".into())).await;
        new.detach(("ws".into(), "scope".into(), "wrong".into()))
            .await;
        old.tasks.shutdown().await;
        assert_eq!(slots.available_permits(), 1);
        assert_eq!(new.handles.len(), 1);
        // A missing Detach must not keep its permit for the tool's full wait.
        new.observe(("ws".into(), "scope".into(), "r2".into()), 25, true, hold());
        let (expired, reply) = tokio::time::timeout(Duration::from_secs(1), new.tasks.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(expired.2, "r2");
        assert!(reply.is_none());
        assert_eq!(slots.available_permits(), 1);
        new.tasks.shutdown().await;
        assert_eq!(slots.available_permits(), 2);
    }
}
