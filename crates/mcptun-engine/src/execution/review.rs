//! Grants belong to a bound Agent mount. The Relay can only answer live opaque IDs.
use mcptun_protocol::{AccessDecision, AccessReview, AccessTarget};
use mcptun_sandbox::network::NetworkReviewer;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;

const LIMIT: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Grant {
    fingerprint: String,
    review: AccessReview,
}

#[derive(Debug)]
struct Pending {
    fingerprint: String,
    review: AccessReview,
    answer: watch::Sender<bool>,
    expires: tokio::time::Instant,
}

#[derive(Debug, Default)]
struct State {
    file: Option<PathBuf>,
    grants: Vec<Grant>,
    pending: BTreeMap<String, Pending>,
    // One proxy lifetime is one job or persistent shell.
    decisions: BTreeMap<String, BTreeMap<AccessTarget, bool>>,
}

#[derive(Debug, Default)]
pub(crate) struct Reviews {
    state: Mutex<State>,
    changed: watch::Sender<()>,
}

fn id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

impl Reviews {
    pub(crate) fn bind(&self, path: &Path) -> std::io::Result<()> {
        let mut state = self.state.lock().unwrap();
        if let Some(bound) = &state.file {
            if bound != path {
                return Err(std::io::Error::other(
                    "access approvals already bound to another mount",
                ));
            }
            return Ok(());
        }
        let grants: Vec<Grant> = match std::fs::read(path) {
            Ok(data) => {
                let mut rows: Vec<serde_json::Value> = serde_json::from_slice(&data)?;
                // v9 directory grants omitted the access level and expire on upgrade.
                rows.retain(|r| {
                    r["review"].get("directory").is_none() || r["review"].get("writable").is_some()
                });
                serde_json::from_value(serde_json::Value::Array(rows))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        state.file = Some(path.to_owned());
        state.grants = grants;
        Ok(())
    }

    fn decide(&self, key: &str, decision: AccessDecision) -> bool {
        let mut state = self.state.lock().unwrap();
        if decision == AccessDecision::Revoke {
            let mut grants = state.grants.clone();
            grants.retain(|g| g.review.id != key);
            if grants.len() == state.grants.len() || !state.save(grants) {
                return false;
            }
        } else {
            let Some(p) = state.pending.get(key) else {
                return false;
            };
            if p.expires <= tokio::time::Instant::now() || p.answer.receiver_count() == 0 {
                return false;
            }
            let target = p.review.target.clone();
            let fingerprint = p.fingerprint.clone();
            let execution = p.review.execution.clone().unwrap();
            let is_directory = matches!(target, AccessTarget::Directory { .. });
            match decision {
                AccessDecision::Once | AccessDecision::Project if is_directory => return false,
                AccessDecision::AutoMount if !is_directory => return false,
                _ => {}
            }
            let persistent = matches!(
                decision,
                AccessDecision::Project | AccessDecision::AutoMount
            );
            if persistent {
                let mut grants = state.grants.clone();
                if let AccessTarget::Directory { directory, .. } = &target {
                    // Keep automatic roots disjoint. A narrower approval replaces a
                    // broader one, so revoking the narrow grant cannot expose it again.
                    let path = Path::new(directory);
                    grants.retain(|grant| {
                        let AccessTarget::Directory {
                            directory: previous,
                            ..
                        } = &grant.review.target
                        else {
                            return true;
                        };
                        grant.fingerprint != fingerprint
                            || !(path.starts_with(previous)
                                || Path::new(previous).starts_with(path))
                    });
                }
                grants.push(Grant {
                    fingerprint: fingerprint.clone(),
                    review: AccessReview {
                        id: id(),
                        project: p.review.project.clone(),
                        target: target.clone(),
                        execution: None,
                        program: None,
                    },
                });
                if !state.save(grants) {
                    return false;
                }
            }
            let allow = decision != AccessDecision::Deny;
            if matches!(decision, AccessDecision::Execution | AccessDecision::Deny) {
                state
                    .decisions
                    .entry(execution)
                    .or_default()
                    .insert(target.clone(), allow);
            }
            state.pending.retain(|k, p| {
                if k == key
                    || (persistent && p.fingerprint == fingerprint && p.review.target == target)
                {
                    p.answer.send_replace(allow);
                    return false;
                }
                true
            });
        }
        self.changed.send_replace(());
        true
    }
}

fn covers(saved: &AccessTarget, target: &AccessTarget) -> bool {
    match (saved, target) {
        (
            AccessTarget::Directory {
                directory: a,
                device: d,
                inode: i,
                writable: true,
            },
            AccessTarget::Directory {
                directory: b,
                device: e,
                inode: j,
                ..
            },
        ) => (a, d, i) == (b, e, j),
        _ => saved == target,
    }
}

impl State {
    fn decision(&self, execution: &str, fingerprint: &str, target: &AccessTarget) -> Option<bool> {
        self.decisions
            .get(execution)
            .and_then(|d| d.get(target))
            .copied()
            .or_else(|| {
                self.grants
                    .iter()
                    .any(|g| g.fingerprint == fingerprint && covers(&g.review.target, target))
                    .then_some(true)
            })
    }

    fn save(&mut self, grants: Vec<Grant>) -> bool {
        let Some(path) = self.file.as_ref() else {
            return false;
        };
        if grants.len() > LIMIT {
            return false;
        }
        let write = || -> std::io::Result<()> {
            let parent = path.parent().unwrap();
            std::fs::create_dir_all(parent)?;
            let file = tempfile::NamedTempFile::new_in(parent)?;
            serde_json::to_writer(file.as_file(), &grants)?;
            file.as_file().sync_all()?;
            file.persist(path)?;
            Ok(())
        };
        if write().is_err() {
            return false;
        }
        self.grants = grants;
        true
    }
}

#[derive(Debug)]
pub(super) struct ExecutionReview {
    pub reviews: Arc<Reviews>,
    pub project: String,
    pub fingerprint: String,
    pub execution: String,
    pub program: String,
}

impl Drop for ExecutionReview {
    fn drop(&mut self) {
        let mut state = self.reviews.state.lock().unwrap();
        state.decisions.remove(&self.execution);
        state
            .pending
            .retain(|_, p| p.review.execution.as_ref() != Some(&self.execution));
        self.reviews.changed.send_replace(());
    }
}

impl ExecutionReview {
    pub(super) fn directories(&self) -> Vec<mcptun_sandbox::Directory> {
        let state = self.reviews.state.lock().unwrap();
        state
            .grants
            .iter()
            .filter(|g| g.fingerprint == self.fingerprint)
            .filter_map(|g| match &g.review.target {
                AccessTarget::Directory {
                    directory,
                    device,
                    inode,
                    writable,
                } => Some(mcptun_sandbox::Directory {
                    name: directory.clone(),
                    device: *device,
                    inode: *inode,
                    writable: *writable,
                }),
                _ => None,
            })
            .collect()
    }

    pub(super) fn approved(&self, target: &AccessTarget) -> bool {
        self.reviews
            .state
            .lock()
            .unwrap()
            .decision(&self.execution, &self.fingerprint, target)
            == Some(true)
    }

    pub(super) async fn request(&self, target: AccessTarget) -> bool {
        let (key, mut answer, expires) = {
            let mut state = self.reviews.state.lock().unwrap();
            if let Some(allow) = state.decision(&self.execution, &self.fingerprint, &target) {
                return allow;
            }
            if let Some((key, p)) = state.pending.iter().find(|(_, p)| {
                p.review.execution.as_ref() == Some(&self.execution) && p.review.target == target
            }) {
                (key.clone(), p.answer.subscribe(), p.expires)
            } else {
                if state.pending.len() >= LIMIT
                    || state
                        .decisions
                        .get(&self.execution)
                        .is_some_and(|d| d.len() >= LIMIT)
                {
                    return false;
                }
                let key = id();
                let (tx, rx) = watch::channel(false);
                let expires = tokio::time::Instant::now() + Duration::from_secs(60);
                let review = AccessReview {
                    id: key.clone(),
                    target,
                    project: self.project.clone(),
                    execution: Some(self.execution.clone()),
                    program: Some(self.program.clone()),
                };
                state.pending.insert(
                    key.clone(),
                    Pending {
                        fingerprint: self.fingerprint.clone(),
                        review,
                        answer: tx,
                        expires,
                    },
                );
                self.reviews.changed.send_replace(());
                (key, rx, expires)
            }
        };
        if tokio::time::timeout_at(expires, answer.changed())
            .await
            .is_err()
        {
            let mut state = self.reviews.state.lock().unwrap();
            if state.pending.remove(&key).is_some() {
                self.reviews.changed.send_replace(());
            }
        }
        *answer.borrow()
    }
}

impl NetworkReviewer for ExecutionReview {
    fn ask(&self, host: String) -> std::pin::Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(self.request(AccessTarget::Https { host }))
    }
}

impl crate::Mount {
    pub fn enable_access_review(&mut self) {
        if self.capabilities().exec && !self.capabilities().is_full_access() {
            self.execution.reviews = Some(Arc::default());
        }
    }
    pub fn watch_access(&self) -> Option<watch::Receiver<()>> {
        self.execution
            .reviews
            .as_ref()
            .map(|r| r.changed.subscribe())
    }
    pub fn access_reviews(&self) -> Vec<AccessReview> {
        let Some(r) = &self.execution.reviews else {
            return vec![];
        };
        let state = r.state.lock().unwrap();
        state
            .pending
            .values()
            .map(|p| p.review.clone())
            .chain(state.grants.iter().map(|g| g.review.clone()))
            .collect()
    }
    pub fn decide_access(&self, key: &str, decision: AccessDecision) -> bool {
        self.execution
            .reviews
            .as_ref()
            .is_some_and(|r| r.decide(key, decision))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn execution(reviews: &Arc<Reviews>, name: &str, project: &str) -> ExecutionReview {
        ExecutionReview {
            reviews: reviews.clone(),
            project: project.into(),
            fingerprint: project.into(),
            execution: name.into(),
            program: "gradlew".into(),
        }
    }

    #[test]
    fn old_directory_grants_require_new_consent_but_https_grants_survive() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("grants.json");
        std::fs::write(&file,r#"[
            {"fingerprint":"app","review":{"id":"a","project":"app","directory":"~/build","device":1,"inode":2}},
            {"fingerprint":"app","review":{"id":"b","project":"app","host":"example.org"}}
        ]"#).unwrap();
        let reviews = Arc::new(Reviews::default());
        reviews.bind(&file).unwrap();
        let launch = execution(&reviews, "job_1", "app");
        assert!(launch.directories().is_empty());
        assert!(launch.approved(&AccessTarget::Https {
            host: "example.org".into()
        }));
    }

    #[tokio::test]
    async fn coalesce_retries_and_revoke_saved_grants_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("network.json");
        let open = || {
            let reviews = Arc::new(Reviews::default());
            reviews.bind(&file).unwrap();
            reviews
        };
        let reviews = open();
        let host = AccessTarget::Https {
            host: "services.gradle.org".into(),
        };
        let first = execution(&reviews, "job_first", "alpha");
        let second = execution(&reviews, "job_second", "alpha");
        let (a, b, c, ()) = tokio::join!(biased;
            first.request(host.clone()),first.request(host.clone()),second.request(host.clone()),async {
                let (one,two)={
                    let state=reviews.state.lock().unwrap();
                    assert_eq!(state.pending.len(),2);
                    let key=|name|state.pending.values().find(|p|p.review.execution.as_deref()==Some(name)).unwrap().review.id.clone();
                    (key("job_first"),key("job_second"))
                };
                assert!(reviews.decide(&one,AccessDecision::Execution));
                assert!(!reviews.decide(&one,AccessDecision::Project));
                assert!(reviews.decide(&two,AccessDecision::Deny));
            }
        );
        assert!(a && b && !c);
        assert!(first.request(host.clone()).await);
        assert!(!second.request(host.clone()).await);
        drop(first);
        drop(second);
        assert!(reviews.state.lock().unwrap().decisions.is_empty());
        let save = execution(&reviews, "job_save", "alpha");
        let (ok, ()) = tokio::join!(biased;save.request(host.clone()),async {
            let key=reviews.state.lock().unwrap().pending.keys().next().unwrap().clone();
            assert!(reviews.decide(&key,AccessDecision::Project));
        });
        assert!(ok);
        let restored = open();
        let shell = execution(&restored, "sess_1", "alpha");
        assert!(shell.request(host.clone()).await);
        let other = execution(&restored, "job_other", "beta");
        let (ok, ()) = tokio::join!(biased;other.request(host.clone()),async {
            let key=restored.state.lock().unwrap().pending.keys().next().unwrap().clone();
            assert!(restored.decide(&key,AccessDecision::Deny));
        });
        assert!(!ok);
        let key = restored.state.lock().unwrap().grants[0].review.id.clone();
        assert!(restored.decide(&key, AccessDecision::Revoke));
        assert!(open().state.lock().unwrap().grants.is_empty());
    }
}
