use crate::{Mount, ToolError};
use mcptun_sandbox::SensitiveScanCache;
use mcptun_workspace::WorkspaceHandle;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
const MAX_ACTIVE: usize = 32;
const IDLE: Duration = Duration::from_secs(15 * 60);

pub(crate) struct Workspace {
    handle: Arc<WorkspaceHandle>,
    pub scan: SensitiveScanCache,
}
impl std::ops::Deref for Workspace {
    type Target = WorkspaceHandle;
    fn deref(&self) -> &WorkspaceHandle {
        &self.handle
    }
}
impl Workspace {
    // File reads can hold only the handle. Both leases protect the cache entry.
    fn idle(self: &Arc<Self>) -> bool {
        Arc::strong_count(self) == 1 && Arc::strong_count(&self.handle) == 1
    }

    pub async fn invalidated(
        &self,
        environment: &crate::execution::environment::Environment,
    ) -> ToolError {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if let Err(error) = self
                .verify()
                .map_err(crate::workspace::tool_error)
                .and_then(|()| environment.verify())
            {
                return error;
            }
        }
    }
}
#[derive(Default)]
struct Pool {
    entries: BTreeMap<String, (Arc<Workspace>, Instant)>,
    reaping: bool,
}

#[derive(Default)]
pub(crate) struct WorkspacePool {
    pool: Arc<Mutex<Pool>>,
}
impl std::fmt::Debug for WorkspacePool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspacePool").finish_non_exhaustive()
    }
}
impl WorkspacePool {
    pub fn release_idle(&self, key: &str) {
        let mut pool = self.pool.lock().unwrap();
        if pool.entries.get(key).is_some_and(|(ws, _)| ws.idle()) {
            pool.entries.remove(key);
        }
    }
    fn start_reaper(&self, pool: &mut Pool) {
        if pool.reaping {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        pool.reaping = true;
        let weak = Arc::downgrade(&self.pool);
        handle.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                let Some(pool) = weak.upgrade() else { break };
                let mut guard = pool.lock().unwrap();
                guard.entries.retain(|_, (ws, last)| {
                    if !ws.idle() {
                        return true;
                    }
                    if last.elapsed() > Duration::from_secs(300) {
                        ws.scan.release_watches();
                    }
                    last.elapsed() < IDLE
                });
                if guard.entries.is_empty() {
                    guard.reaping = false;
                    break;
                }
            }
        });
    }
}

impl Mount {
    pub(crate) fn resolve_handle(
        &self,
        path: &str,
    ) -> Result<(Arc<WorkspaceHandle>, String), mcptun_workspace::WorkspaceError> {
        let (ws, relative) = self
            .target(path)
            .map_err(crate::workspace::workspace_error)?;
        Ok((ws.handle.clone(), relative))
    }
    pub fn project_names(&self) -> Option<Vec<&str>> {
        self.workspaces.projects.project_names()
    }
    pub(crate) fn collection_root(&self, path: &str) -> Result<bool, ToolError> {
        self.workspaces
            .projects
            .collection_root(path)
            .map_err(crate::workspace::tool_error)
    }
    pub(crate) fn target(&self, path: &str) -> Result<(Arc<Workspace>, String), ToolError> {
        self.check_root_live()?;
        let (key, relative) = self
            .workspaces
            .projects
            .route(path)
            .map_err(crate::workspace::tool_error)?;
        let mut pool = self.execution.resources.pool.lock().unwrap();
        self.execution.resources.start_reaper(&mut pool);
        if let Some((ws, last)) = pool.entries.get_mut(&key) {
            ws.verify().map_err(crate::workspace::tool_error)?;
            *last = Instant::now();
            return Ok((Arc::clone(ws), relative));
        }
        if pool.entries.len() >= MAX_ACTIVE {
            let oldest = pool
                .entries
                .iter()
                .filter(|(_, (ws, _))| ws.idle())
                .min_by_key(|(_, (_, t))| *t)
                .map(|(k, _)| k.clone())
                .ok_or_else(|| {
                    ToolError::Busy("all workspaces busy; finish a job or close a session".into())
                })?;
            pool.entries.remove(&oldest);
        }
        let (root, checkout) = if let Some(id) = key.strip_prefix(".worktrees/") {
            let checkout = self
                .workspaces
                .worktrees
                .open(self, id, false)
                .map_err(crate::workspace::tool_error)?;
            (checkout.root.clone(), Some(checkout))
        } else {
            (
                self.workspaces
                    .projects
                    .project_root(&key)
                    .map_err(crate::workspace::tool_error)?,
                None,
            )
        };
        let ws = Arc::new(Workspace {
            scan: SensitiveScanCache::new(
                root.root(),
                self.execution.scan_budget,
                mcptun_workspace::policy::mask_for_execution,
            ),
            handle: Arc::new(WorkspaceHandle {
                root,
                prefix: key.clone(),
                checkout,
            }),
        });
        pool.entries.insert(key, (Arc::clone(&ws), Instant::now()));
        Ok((ws, relative))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcptun_protocol::{Capabilities, ToolOutcome};
    use mcptun_workspace::Collection;
    use serde_json::json;

    #[tokio::test]
    async fn listing_is_lazy_and_eviction_keeps_active_leases_and_write_receipts() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..=MAX_ACTIVE {
            std::fs::create_dir(dir.path().join(i.to_string())).unwrap()
        }
        let approval = Collection::discover(dir.path()).unwrap();
        let mount = Arc::new(
            Mount::open_collection(dir.path(), Capabilities::read_write(), approval).unwrap(),
        );
        let ToolOutcome::Report { structured, .. } = mount.call("workspace", json!({})).await
        else {
            panic!()
        };
        assert_eq!(structured["projects"].as_array().unwrap().len(), 32);
        assert!(
            mount
                .execution
                .resources
                .pool
                .lock()
                .unwrap()
                .entries
                .is_empty()
        );
        let (active, _) = mount.target("0").unwrap();
        let args = json!({"request_key":"eviction","writes":[{"path":"1/test","content":"first"}]});
        let result = mount.call("change_files", args.clone()).await;
        assert!(matches!(
            result,
            ToolOutcome::Report {
                is_error: false,
                ..
            }
        ));
        for i in 2..=MAX_ACTIVE {
            mount.target(&i.to_string()).unwrap();
        }
        assert!(
            !mount
                .execution
                .resources
                .pool
                .lock()
                .unwrap()
                .entries
                .contains_key("1")
        );
        assert!(Arc::ptr_eq(&active, &mount.target("0").unwrap().0));
        std::fs::write(dir.path().join("1/test"), "newer").unwrap();
        let retry = mount.call("change_files", args).await;
        assert!(matches!(
            retry,
            ToolOutcome::Report {
                is_error: false,
                ..
            }
        ));
        assert_eq!(
            std::fs::read_to_string(dir.path().join("1/test")).unwrap(),
            "newer"
        );
    }
}
