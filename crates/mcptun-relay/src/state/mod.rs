mod audit;
mod oauth;
mod registry;
mod store;
mod util;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use mcptun_protocol::{ProbeResult, ToolOutcome};
use tokio::sync::RwLock;

pub(crate) use oauth::TOOLS_SCOPE;
use oauth::{OAuthAuthCode, OAuthGrantRecord};
use registry::{ConnectionQueue, DeviceRecord, PairTokenRecord, WorkspaceRecord};

pub type ConnId = u64;

pub use audit::{
    AuditEvent, DeviceSummary, ExtensionSummary, OAuthClientSummary, OAuthGrantSummary,
    StatusSnapshot, WorkspaceSummary,
};
pub use oauth::{
    CreatedStaticClient, OAuthApprovalOutcome, OAuthClientRecord, OAuthPendingAuth,
    OAuthTokenError, OAuthTokenPair, OAuthWorkspaceSnapshot,
};
pub use registry::{AuthorizedWorkspaceContext, McpAuthRejection, MintedPairToken};
pub use store::StorageError;
pub use util::{constant_time_eq_bytes, random_hex_token, sha256_hex, verify_pkce_s256};

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub listen: SocketAddr,
    pub admin_listen: SocketAddr,
    pub public_url: Option<String>,
    pub admin_token: String,
    pub require_mcp_auth: bool,
    pub bootstrap_pair: bool,
}

#[cfg(test)]
fn test_state() -> Arc<RelayState> {
    RelayState::new(RelayConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        public_url: None,
        admin_token: "t".into(),
        require_mcp_auth: false,
        bootstrap_pair: false,
    })
}

impl RelayConfig {
    #[must_use]
    pub fn base_url(&self) -> String {
        if let Some(url) = &self.public_url {
            return url.trim_end_matches('/').to_string();
        }
        let host = if self.listen.ip().is_unspecified() {
            "127.0.0.1".to_string()
        } else if self.listen.is_ipv6() {
            format!("[{}]", self.listen.ip())
        } else {
            self.listen.ip().to_string()
        };
        format!("http://{host}:{}", self.listen.port())
    }
}

/// Lock ordering: `registry` → `oauth` → `pending_calls` → `audit`.
/// Never acquire an earlier lock while holding a later one.
#[derive(Default)]
struct RegistryInner {
    public_url: Option<String>,
    next_conn_id: ConnId,
    pair_tokens: HashMap<String, PairTokenRecord>,
    devices: HashMap<String, DeviceRecord>,
    workspaces: HashMap<String, WorkspaceRecord>,
    revoked_mount_ids: HashSet<String>,
}

#[derive(Default)]
struct OauthInner {
    oauth_clients: HashMap<String, OAuthClientRecord>,
    oauth_pending: HashMap<String, OAuthPendingAuth>,
    oauth_codes: HashMap<String, OAuthAuthCode>,
    oauth_grants: HashMap<String, OAuthGrantRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExpectedResponseKind {
    Tool,
    Probe,
}

#[derive(Debug)]
pub(super) enum PendingResponse {
    Tool(ToolOutcome),
    Probe(ProbeResult),
    ProtocolError(String),
    Timeout,
}

pub struct RelayState {
    pub config: RelayConfig,
    store: store::Store,
    registry: RwLock<RegistryInner>,
    oauth: RwLock<OauthInner>,
    pending_calls: Mutex<HashMap<ConnId, ConnectionQueue>>,
    audit: Mutex<VecDeque<AuditEvent>>,
}

pub struct AuthenticatedAgent {
    pub device_id: String,
    pub conn_id: ConnId,
    pub welcome_frame: String,
    pub mounted_count: usize,
}

pub enum AuthError {
    Rejected(String),
    Revoked,
}

impl RelayState {
    #[must_use]
    pub fn new(config: RelayConfig) -> Arc<Self> {
        Arc::new(Self::empty(config))
    }

    pub fn open(config: RelayConfig, path: &Path) -> anyhow::Result<Arc<Self>> {
        let mut state = Self::empty(config);
        state.store = store::Store::open(
            path,
            state.config.require_mcp_auth,
            state.registry.get_mut(),
            state.oauth.get_mut(),
        )?;
        Ok(Arc::new(state))
    }

    fn empty(config: RelayConfig) -> Self {
        let public_url = config
            .public_url
            .as_deref()
            .map(|u| u.trim_end_matches('/').to_string());
        Self {
            config,
            store: store::Store::default(),
            registry: RwLock::new(RegistryInner {
                public_url,
                ..Default::default()
            }),
            oauth: RwLock::default(),
            pending_calls: Mutex::new(HashMap::new()),
            audit: Mutex::new(VecDeque::with_capacity(audit::MAX_AUDIT_ENTRIES)),
        }
    }

    pub async fn set_public_url(&self, url: String) {
        let mut reg = self.registry.write().await;
        reg.public_url = Some(url.trim_end_matches('/').to_string());
    }

    pub async fn public_base_url(&self) -> String {
        let reg = self.registry.read().await;
        reg.public_url
            .clone()
            .unwrap_or_else(|| self.config.base_url())
    }

    #[must_use]
    pub fn pending_call_count(&self) -> usize {
        self.pending_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .map(ConnectionQueue::len)
            .sum()
    }
}
