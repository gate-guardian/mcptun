//! Mount-owned conversations. Only the local adapter knows how to launch its process.

use std::collections::BTreeMap;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use mcptun_protocol::{ExtensionGrants, WorkspaceMode};
use mcptun_runtime::admission::{MountQuotas, ScopedPermit};
use mcptun_runtime::context::ExecutionContext;
use mcptun_runtime::report::Report;
use mcptun_runtime::session::{SessionLease, SessionSlot};
use serde::Serialize;

use crate::ToolError;
use mcptun_workspace::worktree::managed::Checkout;

pub(crate) const ID_PREFIX: &str = "agent_";
pub type Providers = BTreeMap<String, Arc<dyn Harness>>;
pub type HarnessFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Copy, Serialize)]
pub struct HarnessCapabilities {
    pub adapter: &'static str,
    pub resume: bool,
    pub steer: bool,
    pub cancel: bool,
    pub incremental: bool,
}

pub trait Harness: Send + Sync {
    fn capabilities(&self) -> HarnessCapabilities;
    fn open(&self, root: &Path, permit: ScopedPermit) -> Result<Box<dyn Conversation>, ToolError>;
}

pub trait Conversation: Send + Sync {
    fn turn(&self, ctx: ExecutionContext, prompt: String) -> HarnessFuture<'_, Report>;
    fn is_alive(&self) -> bool;
    fn close(&self) -> HarnessFuture<'_, ()>;

    /// Accept synchronously for this turn only, never queue for a future prompt.
    fn steer(&self, _job_id: &str, _message: &str) -> Result<(), ToolError> {
        Err(unsupported_steer())
    }
}

fn unsupported_steer() -> ToolError {
    ToolError::InvalidInput(
        "this provider does not support steer; wait for completion and use message".into(),
    )
}

struct Session {
    provider: String,
    workspace: Option<Arc<Worktree>>,
    slot: SessionSlot,
    conversation: Arc<OnceLock<Box<dyn Conversation>>>,
    reserved: Option<ScopedPermit>,
}

pub(crate) struct Worktree {
    pub id: String,
    pub checkout: OnceLock<Checkout>,
}

type Sessions = Arc<Mutex<BTreeMap<String, Session>>>;

#[derive(Default)]
pub(crate) struct Agents {
    pub providers: Providers,
    sessions: Sessions,
}

impl std::fmt::Debug for Agents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Agents")
            .field("providers", &self.providers.keys())
            .finish_non_exhaustive()
    }
}

pub(crate) struct Turn {
    pub id: String,
    pub provider: String,
    pub workspace: Option<Arc<Worktree>>,
    sessions: Sessions,
    conversation: Arc<OnceLock<Box<dyn Conversation>>>,
    lease: SessionLease,
    first: bool,
}

impl Turn {
    pub fn queued_abort(&self) -> Box<dyn FnOnce() + Send> {
        if self.first {
            let sessions = Arc::clone(&self.sessions);
            let id = self.id.clone();
            Box::new(move || {
                sessions.lock().unwrap().remove(&id);
            })
        } else {
            Box::new(self.lease.release_handle())
        }
    }

    pub fn open(&self, agents: &Agents, root: &Path) -> Result<&dyn Conversation, ToolError> {
        let root = if let Some(tree) = &self.workspace {
            let checkout = tree.checkout.get().ok_or_else(stale)?;
            checkout
                .root
                .verify_root()
                .map_err(crate::workspace::tool_error)?;
            checkout.root.root()
        } else {
            root
        };
        if self.first {
            // Transfer both quotas to the process owner so an idle exit also frees them.
            let permit = self
                .sessions
                .lock()
                .unwrap()
                .get_mut(&self.id)
                .and_then(|s| s.reserved.take())
                .ok_or_else(stale)?;
            let conversation = agents.providers[&self.provider].open(root, permit)?;
            self.conversation
                .set(conversation)
                .ok()
                .expect("first turn");
        }
        self.conversation.get().map(Box::as_ref).ok_or_else(stale)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        // Admission can fail before the runner starts. Never leave a placeholder session.
        if self.first && self.conversation.get().is_none() {
            self.sessions.lock().unwrap().remove(&self.id);
        }
    }
}

fn stale() -> ToolError {
    ToolError::Conflict("unknown or expired agent_id on this mount; start a new agent".into())
}

impl Agents {
    pub fn bind(
        grants: &ExtensionGrants,
        mut providers: Providers,
        edit: bool,
    ) -> Result<Self, ToolError> {
        if !providers.keys().eq(grants.agents.keys()) {
            return Err(ToolError::InvalidInput(
                "provider and grant sets differ".into(),
            ));
        }
        providers.retain(|id, _| {
            edit || grants.agents[id]
                .workspaces
                .contains(&WorkspaceMode::Current)
        });
        Ok(Self {
            providers,
            ..Self::default()
        })
    }

    fn live(&self) -> MutexGuard<'_, BTreeMap<String, Session>> {
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|_, s| {
            s.slot.active_job().is_some() || s.conversation.get().is_some_and(|c| c.is_alive())
        });
        sessions
    }

    pub fn list(&self) -> Vec<serde_json::Value> {
        self.live()
            .iter()
            .map(|(id, s)| {
                serde_json::json!({
                    "agent_id": id, "provider": s.provider,
                    "workspace": if s.workspace.is_some() {"worktree"} else {"current"},
                    "worktree_id": s.workspace.as_ref().map(|t| &t.id),
                    "active_job_id": s.slot.active_job().as_deref(),
                })
            })
            .collect()
    }

    pub fn start(
        &self,
        provider: String,
        job: &str,
        quotas: &MountQuotas,
        isolated: bool,
    ) -> Result<Turn, ToolError> {
        let mut sessions = self.live();
        let id = format!("{ID_PREFIX}{}", uuid::Uuid::new_v4().simple());
        let workspace = isolated.then(|| {
            Arc::new(Worktree {
                id: format!("wt_{}", uuid::Uuid::new_v4().simple()),
                checkout: OnceLock::new(),
            })
        });
        let session = Session {
            provider: provider.clone(),
            workspace: workspace.clone(),
            slot: SessionSlot::default(),
            conversation: Arc::default(),
            reserved: Some(quotas.try_acquire_agent()?),
        };
        let lease = session.slot.claim(&id, job)?;
        let conversation = Arc::clone(&session.conversation);
        sessions.insert(id.clone(), session);
        Ok(Turn {
            id,
            provider,
            workspace,
            sessions: Arc::clone(&self.sessions),
            conversation,
            lease,
            first: true,
        })
    }

    pub fn message(&self, id: String, job: &str) -> Result<Turn, ToolError> {
        let sessions = self.live();
        let session = sessions.get(&id).ok_or_else(stale)?;
        Ok(Turn {
            lease: session.slot.claim(&id, job)?,
            provider: session.provider.clone(),
            workspace: session.workspace.clone(),
            conversation: Arc::clone(&session.conversation),
            sessions: Arc::clone(&self.sessions),
            id,
            first: false,
        })
    }

    pub fn steer(&self, id: &str, job: &str, message: &str) -> Result<(), ToolError> {
        let sessions = self.live();
        let session = sessions.get(id).ok_or_else(stale)?;
        if session.slot.active_job().as_deref() != Some(job) {
            return Err(ToolError::Conflict(
                "job_id is not this agent's active turn".into(),
            ));
        }
        if !self.providers[&session.provider].capabilities().steer {
            return Err(unsupported_steer());
        }
        session
            .conversation
            .get()
            .ok_or_else(|| {
                ToolError::Busy("agent is still starting; retry steer once running".into())
            })?
            .steer(job, message)
    }

    pub fn reap(&self) {
        drop(self.live());
    }

    pub async fn close(&self, id: &str) -> Result<(), ToolError> {
        let session = {
            let mut sessions = self.live();
            let session = sessions.get(id).ok_or_else(stale)?;
            if let Some(job) = session.slot.active_job() {
                return Err(ToolError::Busy(format!(
                    "agent is busy with job '{job}'; wait or use jobs.cancel first"
                )));
            }
            sessions.remove(id).unwrap()
        };
        if let Some(c) = session.conversation.get() {
            c.close().await;
        }
        Ok(())
    }

    pub async fn shutdown(&self) {
        let sessions = std::mem::take(&mut *self.sessions.lock().unwrap());
        for s in sessions.into_values() {
            if let Some(c) = s.conversation.get() {
                c.close().await;
            }
        }
    }
}
