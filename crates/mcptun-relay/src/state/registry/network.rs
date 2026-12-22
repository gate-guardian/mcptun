use super::*;
use mcptun_protocol::{NetworkDecision, NetworkReview};

#[derive(Debug, Default)]
pub(in crate::state) struct NetworkInbox {
    tx: Option<mpsc::Sender<RelayMessage>>,
    pub(in crate::state) rows: HashMap<String, Vec<NetworkReview>>,
    waiting: HashMap<String, oneshot::Sender<bool>>,
}

impl RelayState {
    pub(crate) async fn network_channel(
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
        dev.network.tx = Some(tx);
        Some(rx)
    }

    pub(crate) async fn network_snapshot(
        &self,
        device: &str,
        conn: ConnId,
        workspace: &str,
        scope: &str,
        reviews: Vec<NetworkReview>,
    ) {
        if reviews.len() > 256
            || reviews.iter().any(|r| {
                r.id.len() != 32
                    || r.host.len() > 253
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
                && w.capabilities.net
        }) else {
            return;
        };
        let mount = ws.mount_id.clone();
        if let Some(dev) = reg
            .devices
            .get_mut(device)
            .filter(|d| d.active_conn_id == Some(conn))
        {
            dev.network.rows.insert(mount, reviews);
        }
    }

    pub(crate) async fn network_result(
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
            && let Some(reply) = dev.network.waiting.remove(request)
        {
            let _ = reply.send(applied);
        }
    }

    pub(crate) async fn decide_network(
        &self,
        mount: &str,
        id: &str,
        decision: NetworkDecision,
    ) -> Option<bool> {
        let (rx, host) = {
            let mut reg = self.registry.write().await;
            let ws = reg.workspaces.get(mount)?;
            let device = ws.device_id.clone();
            let request_id = random_hex_token(16);
            let msg = RelayMessage::NetworkDecision {
                request_id: request_id.clone(),
                workspace_id: ws.agent_workspace_id.clone(),
                scope_id: ws.scope_id.clone(),
                id: id.to_string(),
                decision,
            };
            let inbox = &mut reg.devices.get_mut(&device)?.network;
            let row = inbox.rows.get(mount)?.iter().find(|r| r.id == id)?;
            if row.execution.is_none() != (decision == NetworkDecision::Revoke) {
                return None;
            }
            inbox.waiting.retain(|_, r| !r.is_closed());
            if inbox.waiting.len() >= 32 {
                return None;
            }
            let (tx, rx) = oneshot::channel();
            inbox.tx.as_ref()?.try_send(msg).ok()?;
            inbox.waiting.insert(request_id, tx);
            (rx, row.host.clone())
        };
        let applied = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .ok()?
            .ok()?;
        self.record_audit(
            "admin",
            mount,
            "network",
            if applied {
                "applied"
            } else {
                "expired or failed"
            },
            0,
            Some(format!("{decision:?} {host}")),
        );
        Some(applied)
    }
}
