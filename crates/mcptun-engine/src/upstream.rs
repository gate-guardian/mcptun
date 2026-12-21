//! One connection per configured shared service, or per explicitly opened session.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mcptun_protocol::{ExtensionGrants, ToolDefinition};
use mcptun_runtime::admission::{McpPermit, MountQuotas};
use mcptun_runtime::context::ExecutionContext;
use mcptun_runtime::report::{Outcome, Report};
use mcptun_runtime::session::{SessionLease, SessionSlot};
use serde_json::{Value, json};
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::timeout;

use crate::{ToolError, WorkspaceEngine};

pub type Services = BTreeMap<String, Arc<dyn Service>>;
pub type Rpc<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub trait Service: Send + Sync {
    fn independent(&self) -> bool;
    fn connect(&self) -> Rpc<'_, Result<Box<dyn Client>, ToolError>>;
}

pub trait Client: Send {
    fn running(&mut self) -> bool;
    fn catalog(&mut self) -> Rpc<'_, Result<Vec<ToolDefinition>, ToolError>>;
    fn call(&mut self, tool: String, args: Value) -> Rpc<'_, Report>;
    /// True only if the adapter confirmed termination.
    fn cancel(&mut self) -> Rpc<'_, bool>;
    fn close(&mut self) -> Rpc<'_, ()>;
}

const DISCOVERY: Duration = Duration::from_secs(15);
const SHARED_IDLE: Duration = Duration::from_secs(300);
struct Live {
    client: Box<dyn Client>,
    _permit: McpPermit,
    touched: Instant,
}

impl Live {
    async fn close(mut self) {
        let _ = timeout(Duration::from_secs(1), self.client.close()).await;
    }
}

#[derive(Default)]
struct Instance {
    slot: SessionSlot,
    live: AsyncMutex<Option<Live>>,
    reaper: std::sync::OnceLock<()>,
}

struct Server {
    service: Arc<dyn Service>,
    shared: Arc<Instance>,
}

#[derive(Default)]
pub(crate) struct Upstreams {
    servers: BTreeMap<String, Server>,
    sessions: Mutex<BTreeMap<String, (String, Arc<Instance>)>>,
}

impl std::fmt::Debug for Upstreams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstreams")
            .field("servers", &self.servers.keys())
            .finish()
    }
}

fn expired() -> ToolError {
    ToolError::Conflict(
        "unknown, closed or expired MCP session on this server; use mcp.open".into(),
    )
}

fn discovery_timeout() -> ToolError {
    ToolError::Busy("MCP discovery timed out; check the local service".into())
}

pub(crate) struct Selection {
    instance: Arc<Instance>,
    service: Arc<dyn Service>,
    explicit: bool,
    transient: bool,
    pub lease: Option<SessionLease>,
}

impl Upstreams {
    pub fn bind(grants: &ExtensionGrants, services: Services) -> Result<Self, ToolError> {
        if !services.keys().eq(grants.mcp.keys()) {
            return Err(ToolError::InvalidInput(
                "MCP service and grant sets differ".into(),
            ));
        }
        Ok(Self {
            servers: services
                .into_iter()
                .map(|(id, service)| {
                    (
                        id,
                        Server {
                            service,
                            shared: Default::default(),
                        },
                    )
                })
                .collect(),
            ..Default::default()
        })
    }

    fn server(&self, name: &str) -> Result<&Server, ToolError> {
        self.servers.get(name).ok_or_else(|| {
            ToolError::PermissionDenied("unknown MCP server on this mount; use mcp.list".into())
        })
    }

    fn sessions(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, (String, Arc<Instance>)>> {
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|_, (_, inst)| {
            inst.slot.active_job().is_some() || !inst.live.try_lock().is_ok_and(|v| v.is_none())
        });
        sessions
    }

    pub fn list(&self) -> Value {
        let sessions = self.sessions();
        let servers: Vec<_> = self.servers.iter().map(|(name, server)| {
            let independent = server.service.independent();
            let ids: Vec<_> = sessions.iter().filter(|(_, (s, _))| s == name)
                .map(|(id, (_, inst))| json!({"session_id":id,"active_job_id":inst.slot.active_job().as_deref()})).collect();
            let ready = if independent { !ids.is_empty() } else {
                server.shared.live.try_lock().is_ok_and(|live| live.is_some())
            };
            json!({"server":name, "lifecycle":if independent {"session"} else {"shared"}, "ready":ready, "sessions":ids})
        }).collect();
        json!({"servers":servers})
    }

    pub async fn open(&self, engine: &WorkspaceEngine, name: &str) -> Result<String, ToolError> {
        let server = self.server(name)?;
        if !server.service.independent() {
            return Err(ToolError::InvalidInput(
                "shared MCP servers need no session_id".into(),
            ));
        }
        let instance = Arc::new(Instance::default());
        let live = connect(&server.service, &engine.quotas).await?;
        *instance.live.lock().await = Some(live);
        let id = format!("mcp_{}", uuid::Uuid::new_v4().simple());
        let mut sessions = self.sessions();
        engine.check_root_live()?;
        sessions.insert(id.clone(), (name.to_owned(), instance.clone()));
        reap(&instance, false);
        Ok(id)
    }

    pub fn select(
        &self,
        name: &str,
        session_id: Option<&str>,
        job: Option<&str>,
    ) -> Result<Selection, ToolError> {
        let server = self.server(name)?;
        let (instance, lease) = match (server.service.independent(), session_id) {
            (false, None) => (server.shared.clone(), None),
            (false, Some(_)) => {
                return Err(ToolError::InvalidInput(
                    "omit session_id for shared MCP servers".into(),
                ));
            }
            (true, None) if job.is_some() => {
                return Err(ToolError::InvalidInput(
                    "session_id required; call mcp.open first".into(),
                ));
            }
            (true, None) => (Arc::new(Instance::default()), None),
            (true, Some(id)) => {
                let sessions = self.sessions.lock().unwrap();
                let (_, instance) = sessions
                    .get(id)
                    .filter(|(s, _)| s == name)
                    .ok_or_else(expired)?;
                if instance.live.try_lock().is_ok_and(|v| v.is_none()) {
                    return Err(expired());
                }
                let lease = instance.slot.claim(id, job.unwrap_or("discovery"))?;
                (instance.clone(), Some(lease))
            }
        };
        Ok(Selection {
            instance,
            service: server.service.clone(),
            explicit: session_id.is_some(),
            transient: server.service.independent() && session_id.is_none(),
            lease,
        })
    }

    pub async fn close(&self, id: &str) -> Result<(), ToolError> {
        let instance = {
            let mut sessions = self.sessions.lock().unwrap();
            let (_, inst) = sessions.get(id).ok_or_else(expired)?;
            if let Some(job) = inst.slot.active_job() {
                return Err(ToolError::Busy(format!(
                    "session busy with '{job}'; wait or cancel the job first"
                )));
            }
            sessions.remove(id).unwrap().1
        };
        if let Some(live) = instance.live.lock().await.take() {
            live.close().await;
        }
        Ok(())
    }

    pub async fn shutdown(&self) {
        let sessions = std::mem::take(&mut *self.sessions.lock().unwrap());
        let mut closing = tokio::task::JoinSet::new();
        for instance in sessions
            .into_values()
            .map(|(_, i)| i)
            .chain(self.servers.values().map(|s| s.shared.clone()))
        {
            closing.spawn(async move {
                if let Some(live) = instance.live.lock().await.take() {
                    live.close().await;
                }
            });
        }
        while closing.join_next().await.is_some() {}
    }
}

fn reap(instance: &Arc<Instance>, shared: bool) {
    if instance.reaper.set(()).is_err() {
        return;
    }
    let weak = Arc::downgrade(instance);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let Some(instance) = weak.upgrade() else {
                break;
            };
            let Ok(mut lock) = instance.live.try_lock() else {
                continue;
            };
            let Some(live) = lock.as_mut() else {
                if shared { continue } else { break }
            };
            if instance.slot.active_job().is_none()
                && (!live.client.running() || (shared && live.touched.elapsed() >= SHARED_IDLE))
            {
                lock.take().unwrap().close().await;
                if !shared {
                    break;
                }
            }
        }
    });
}

async fn connect(service: &Arc<dyn Service>, quotas: &MountQuotas) -> Result<Live, ToolError> {
    let permit = quotas.try_acquire_mcp(service.independent())?;
    let client = timeout(DISCOVERY, service.connect())
        .await
        .map_err(|_| discovery_timeout())??;
    Ok(Live {
        client,
        _permit: permit,
        touched: Instant::now(),
    })
}

impl Selection {
    async fn checkout(
        &self,
        engine: &WorkspaceEngine,
    ) -> Result<(tokio::sync::MutexGuard<'_, Option<Live>>, Live), ToolError> {
        let mut lock = self.instance.live.lock().await;
        engine.check_root_live()?;
        if let Some(mut live) = lock.take()
            && live.client.running()
        {
            return Ok((lock, live));
        }
        if self.explicit {
            return Err(expired());
        }
        let live = connect(&self.service, &engine.quotas).await?;
        if !self.transient {
            reap(&self.instance, true);
        }
        Ok((lock, live))
    }

    pub async fn catalog(
        &self,
        engine: &WorkspaceEngine,
    ) -> Result<Vec<ToolDefinition>, ToolError> {
        timeout(DISCOVERY, async {
            let (mut lock, mut live) = self.checkout(engine).await?;
            let tools = live.client.catalog().await?;
            if self.transient {
                live.close().await;
            } else {
                live.touched = Instant::now();
                *lock = Some(live);
            }
            Ok(tools)
        })
        .await
        .map_err(|_| discovery_timeout())?
    }

    pub async fn invoke(
        &self,
        engine: &WorkspaceEngine,
        ctx: &ExecutionContext,
        tool: String,
        args: Value,
    ) -> Result<Report, ToolError> {
        let prepare = async {
            let (mut lock, mut live) = self.checkout(engine).await?;
            let tools = timeout(DISCOVERY, live.client.catalog())
                .await
                .map_err(|_| discovery_timeout())??;
            if !tools.iter().any(|t| t.name == tool) {
                *lock = Some(live);
                return Err(ToolError::InvalidInput(
                    "MCP tool no longer advertised; use mcp.search".into(),
                ));
            }
            Ok((lock, live))
        };
        let (mut lock, mut live) = tokio::select! {
            biased;
            _ = ctx.cancel.notified() => return Ok(Outcome::Cancelled.into()),
            _ = ctx.sleep_until_deadline() => return Ok(Outcome::Timeout.into()),
            prepared = prepare => prepared?,
        };
        engine.check_root_live()?;
        let response = tokio::select! {
            biased;
            _ = ctx.cancel.notified() => None,
            _ = ctx.sleep_until_deadline() => None,
            report = live.client.call(tool, args) => Some(report),
        };
        match response {
            Some(report) if !matches!(report.outcome, Outcome::Unknown { .. }) => {
                live.touched = Instant::now();
                *lock = Some(live);
                Ok(report)
            }
            Some(report) => {
                live.close().await;
                Ok(report)
            }
            None => {
                let confirmed = timeout(Duration::from_secs(1), live.client.cancel())
                    .await
                    .unwrap_or(false);
                live.close().await;
                let outcome = if confirmed {
                    if ctx.is_cancelled() {
                        Outcome::Cancelled
                    } else {
                        Outcome::Timeout
                    }
                } else {
                    Outcome::Unknown {
                        error: "MCP stop unconfirmed; inspect upstream state before retrying"
                            .into(),
                    }
                };
                Ok(Report::execution(
                    "MCP stop requested; completed changes may remain".into(),
                    outcome,
                    None,
                    None,
                ))
            }
        }
    }
}
