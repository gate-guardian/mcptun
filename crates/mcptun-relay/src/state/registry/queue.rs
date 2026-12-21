//! A connection's pending table is also its send queue. The socket has one writer.

use std::collections::{HashMap, VecDeque};

use mcptun_protocol::{AdmissionClass, RelayMessage, WireFrame, encode_wire_frame};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use super::{
    ConnId, DispatchError, ExpectedResponseKind, MAX_PENDING_PER_CONNECTION, PendingResponse,
    RelayState,
};

const CONTROL: usize = 8;
const QUERY: usize = 8;
pub(super) const ORDINARY: usize = MAX_PENDING_PER_CONNECTION - CONTROL - QUERY;
const DEVICE_WAITS: usize = 8;
const MOUNT_WAITS: usize = 4;

struct Queued {
    order: u64,
    deadline: Instant,
    message: RelayMessage,
}

pub(super) struct PendingCall {
    pub agent_workspace_id: String,
    pub scope_id: String,
    pub expected_kind: ExpectedResponseKind,
    pub tx: oneshot::Sender<PendingResponse>,
    class: AdmissionClass,
    queued: Option<Queued>,
}

#[derive(Default)]
pub(crate) struct ConnectionQueue {
    calls: HashMap<String, PendingCall>,
    detaches: VecDeque<RelayMessage>,
    order: u64,
}

impl ConnectionQueue {
    pub(crate) fn len(&self) -> usize {
        self.calls.len()
    }

    pub(super) fn remove_sent(&mut self, id: &str) -> Option<PendingCall> {
        if self.calls.get(id)?.queued.is_some() {
            return None;
        }
        self.calls.remove(id)
    }

    pub(super) fn enqueue(
        &mut self,
        message: RelayMessage,
        deadline: Instant,
        tx: oneshot::Sender<PendingResponse>,
    ) -> Result<String, DispatchError> {
        use AdmissionClass::{Control, Execute, Query, Wait};
        let (request_id, workspace, scope, class, kind) = match &message {
            RelayMessage::InvokeTool {
                request_id,
                workspace_id,
                scope_id,
                class,
                ..
            } => (
                request_id,
                workspace_id,
                scope_id,
                *class,
                ExpectedResponseKind::Tool,
            ),
            RelayMessage::ProbeWorkspace {
                request_id,
                workspace_id,
                scope_id,
                ..
            } => (
                request_id,
                workspace_id,
                scope_id,
                Execute,
                ExpectedResponseKind::Probe,
            ),
            _ => unreachable!("only calls expect responses"),
        };
        let count = |class| {
            self.calls
                .values()
                .filter(|call| call.class == class)
                .count()
        };
        let full = match class {
            Control => count(Control) >= CONTROL,
            Query => count(Query) >= QUERY,
            Wait | Execute => count(Wait) + count(Execute) >= ORDINARY,
        };
        if full
            || (class == Wait
                && (count(Wait) >= DEVICE_WAITS
                    || self
                        .calls
                        .values()
                        .filter(|c| c.class == Wait && &c.agent_workspace_id == workspace)
                        .count()
                        >= MOUNT_WAITS))
        {
            return Err(DispatchError::Busy(class));
        }
        let id = request_id.clone();
        self.order += 1;
        self.calls.insert(
            id.clone(),
            PendingCall {
                agent_workspace_id: workspace.clone(),
                scope_id: scope.clone(),
                expected_kind: kind,
                class,
                tx,
                queued: Some(Queued {
                    order: self.order,
                    deadline,
                    message,
                }),
            },
        );
        Ok(id)
    }

    // Taking the message commits the writer to sending it before any later Detach.
    fn next(&mut self) -> Option<RelayMessage> {
        if let Some(detach) = self.detaches.pop_front() {
            return Some(detach);
        }
        loop {
            let (id, call) = self
                .calls
                .iter_mut()
                .filter(|(_, c)| c.queued.is_some())
                .min_by_key(|(_, c)| {
                    let priority = match c.class {
                        AdmissionClass::Control => 0,
                        AdmissionClass::Query => 1,
                        _ => 2,
                    };
                    (priority, c.queued.as_ref().unwrap().order)
                })?;
            let mut queued = call.queued.take().unwrap();
            let remaining = queued
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u64;
            if remaining == 0 {
                let id = id.clone();
                let call = self.calls.remove(&id).unwrap();
                let _ = call.tx.send(PendingResponse::Timeout);
                continue;
            }
            match &mut queued.message {
                RelayMessage::InvokeTool { remaining_ms, .. }
                | RelayMessage::ProbeWorkspace { remaining_ms, .. } => *remaining_ms = remaining,
                _ => unreachable!(),
            }
            return Some(queued.message);
        }
    }
}

pub(super) struct PendingCallGuard<'a> {
    pub state: &'a RelayState,
    pub conn_id: ConnId,
    pub request_id: String,
    pub wake: &'a mpsc::Sender<()>,
}

impl Drop for PendingCallGuard<'_> {
    fn drop(&mut self) {
        let mut pending = self.state.lock_pending();
        let Some(queue) = pending.get_mut(&self.conn_id) else {
            return;
        };
        let Some(call) = queue.calls.remove(&self.request_id) else {
            return;
        };
        if call.queued.is_none() {
            // Always drained before committing another call, so at most 64 are queued.
            queue.detaches.push_back(RelayMessage::Detach {
                request_id: self.request_id.clone(),
                workspace_id: call.agent_workspace_id,
                scope_id: call.scope_id,
            });
            let _ = self.wake.try_send(());
        }
    }
}

impl RelayState {
    pub(crate) async fn try_next_frame(&self, conn_id: ConnId) -> Option<WireFrame> {
        loop {
            let msg = self
                .lock_pending()
                .get_mut(&conn_id)
                .and_then(ConnectionQueue::next)?;
            match encode_wire_frame(&msg) {
                Ok(frame) => return Some(frame),
                Err(err) => {
                    let (RelayMessage::InvokeTool { request_id, .. }
                    | RelayMessage::ProbeWorkspace { request_id, .. }) = msg
                    else {
                        return None;
                    };
                    self.fail_pending_request_if_present(
                        conn_id,
                        &request_id,
                        format!("request exceeds frame limit: {err}"),
                    )
                    .await;
                }
            }
        }
    }

    pub(crate) async fn next_frame(
        &self,
        conn_id: ConnId,
        wake: &mut mpsc::Receiver<()>,
    ) -> Option<WireFrame> {
        loop {
            if let Some(frame) = self.try_next_frame(conn_id).await {
                return Some(frame);
            }
            if wake.recv().await.is_none() {
                // The shutdown channel carries the authoritative reason for retirement.
                std::future::pending::<()>().await;
            }
        }
    }
}
