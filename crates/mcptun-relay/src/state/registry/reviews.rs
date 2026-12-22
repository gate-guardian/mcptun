use super::*;
use mcptun_protocol::{AccessDecision, AccessReview, AccessTarget};

#[derive(Debug, Default)]
pub(in crate::state) struct AccessInbox {
    tx: Option<mpsc::Sender<RelayMessage>>,
    pub(in crate::state) rows: HashMap<String, Vec<AccessReview>>,
    waiting: HashMap<String, oneshot::Sender<bool>>,
}

impl RelayState {
    pub(crate) async fn access_channel(
        &self,
        device: &str,
        conn: ConnId,
    ) -> Option<mpsc::Receiver<RelayMessage>> {
        let mut reg = self.registry.write().await;
        let dev = reg
            .devices
            .get_mut(device)
            .filter(|d| d.active_conn_id == Some(conn))?;
        let (tx, rx) = mpsc::channel(32);
        dev.access.tx = Some(tx);
        Some(rx)
    }

    pub(crate) async fn access_snapshot(
        &self,
        device: &str,
        conn: ConnId,
        workspace: &str,
        scope: &str,
        reviews: Vec<AccessReview>,
    ) {
        if reviews.len() > 256
            || reviews.iter().any(|r| {
                r.id.len() != 32
                    || match &r.target {
                        AccessTarget::Https { host } => host.len() > 253,
                        AccessTarget::Directory { directory, .. } => directory.len() > 512,
                    }
                    || r.project.len() > 1024
                    || r.execution.as_ref().is_some_and(|v| v.len() > 128)
                    || r.program.as_ref().is_some_and(|v| v.len() > 512)
            })
        {
            return;
        }
        let mut reg = self.registry.write().await;
        let Some(ws) = reg.workspaces.values().find(|w| {
            w.device_id == device
                && w.agent_workspace_id == workspace
                && w.scope_id == scope
                && w.capabilities.exec
        }) else {
            return;
        };
        let mount = ws.mount_id.clone();
        if let Some(dev) = reg
            .devices
            .get_mut(device)
            .filter(|d| d.active_conn_id == Some(conn))
        {
            dev.access.rows.insert(mount, reviews);
        }
    }

    pub(crate) async fn access_result(
        &self,
        device: &str,
        conn: ConnId,
        request: &str,
        applied: bool,
    ) {
        let mut reg = self.registry.write().await;
        if let Some(dev) = reg
            .devices
            .get_mut(device)
            .filter(|d| d.active_conn_id == Some(conn))
            && let Some(reply) = dev.access.waiting.remove(request)
        {
            let _ = reply.send(applied);
        }
    }

    pub(crate) async fn decide_access(
        &self,
        mount: &str,
        id: &str,
        decision: AccessDecision,
    ) -> Option<bool> {
        let (rx, target) = {
            let mut reg = self.registry.write().await;
            let ws = reg.workspaces.get(mount)?;
            let device = ws.device_id.clone();
            let request_id = random_hex_token(16);
            let msg = RelayMessage::AccessDecision {
                request_id: request_id.clone(),
                workspace_id: ws.agent_workspace_id.clone(),
                scope_id: ws.scope_id.clone(),
                id: id.to_string(),
                decision,
            };
            let inbox = &mut reg.devices.get_mut(&device)?.access;
            let row = inbox.rows.get(mount)?.iter().find(|r| r.id == id)?;
            if row.execution.is_none() != (decision == AccessDecision::Revoke) {
                return None;
            }
            inbox.waiting.retain(|_, r| !r.is_closed());
            if inbox.waiting.len() >= 32 {
                return None;
            }
            let (tx, rx) = oneshot::channel();
            inbox.tx.as_ref()?.try_send(msg).ok()?;
            inbox.waiting.insert(request_id, tx);
            (rx, row.target.clone())
        };
        let applied = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .ok()?
            .ok()?;
        self.record_audit(
            "admin",
            mount,
            "access",
            if applied {
                "applied"
            } else {
                "expired or failed"
            },
            0,
            Some(format!("{decision:?} {target:?}")),
        );
        Some(applied)
    }
}
