use futures_util::{SinkExt, StreamExt};
use mcptun_protocol::{
    AgentMessage, MountedWorkspaceInfo, PROTOCOL_VERSION, RelayMessage, WorkspaceRegistration,
};
use tokio::net::TcpStream;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};

pub(crate) enum Registration {
    Pair(String),
    Reconnect(String),
}

pub(crate) struct MockAgent {
    pub socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    pub device_id: String,
    pub device_token: String,
    mounts: Vec<MountedWorkspaceInfo>,
}

impl MockAgent {
    pub async fn connect(
        base: &str,
        name: &str,
        registration: Registration,
        workspaces: Vec<WorkspaceRegistration>,
    ) -> Self {
        let (pair_token, device_token) = match registration {
            Registration::Pair(token) => (Some(token), None),
            Registration::Reconnect(token) => (None, Some(token)),
        };
        let url = base.replacen("http://", "ws://", 1) + "/agent/ws";
        let (mut socket, _) = connect_async(url).await.unwrap();
        let hello = AgentMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
            agent_version: "0.2.0-test".into(),
            device_name: name.into(),
            pair_token,
            device_token: device_token.clone(),
            workspaces,
        };
        socket
            .send(Message::Text(serde_json::to_string(&hello).unwrap().into()))
            .await
            .unwrap();
        let welcome = socket.next().await.unwrap().unwrap().into_text().unwrap();
        let RelayMessage::Welcome {
            device_id,
            device_token: issued,
            workspaces: mounts,
            protocol_version,
        } = serde_json::from_str(&welcome).unwrap()
        else {
            panic!("expected Welcome for {name}");
        };
        assert_eq!(protocol_version, PROTOCOL_VERSION);
        Self {
            socket,
            device_id,
            device_token: issued.or(device_token).expect("missing device token"),
            mounts,
        }
    }

    pub fn mount(&self, local_id: &str) -> &MountedWorkspaceInfo {
        self.mounts
            .iter()
            .find(|m| m.agent_workspace_id == local_id)
            .unwrap_or_else(|| panic!("no mount for {local_id}"))
    }
}
