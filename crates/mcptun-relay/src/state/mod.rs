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

use audit::AuditEvent;
pub use audit::StatusSnapshot;
pub(crate) use oauth::{OAuthApprovalOutcome, OAuthClientRecord, OAuthPendingAuth};
pub use registry::MintedPairToken;
pub(crate) use registry::{AgentAuthRequest, AuthorizedWorkspaceContext, McpAuthRejection};
pub use store::StorageError;
use util::sha256_hex;
pub use util::{constant_time_eq_bytes, random_hex_token};

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub listen: SocketAddr,
    pub admin_listen: SocketAddr,
    pub public_url: Option<String>,
    pub admin_token: String,
}

#[cfg(test)]
fn test_state() -> Arc<RelayState> {
    RelayState::new(RelayConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        public_url: None,
        admin_token: "t".into(),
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
        state.store = store::Store::open(path, state.registry.get_mut(), state.oauth.get_mut())?;
        Ok(Arc::new(state))
    }

    fn empty(config: RelayConfig) -> Self {
        Self {
            config,
            store: store::Store::default(),
            registry: RwLock::default(),
            oauth: RwLock::default(),
            pending_calls: Mutex::new(HashMap::new()),
            audit: Mutex::new(VecDeque::with_capacity(audit::MAX_AUDIT_ENTRIES)),
        }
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
