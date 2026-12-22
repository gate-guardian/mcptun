//! Grants belong to a bound Agent mount. The Relay can only answer live opaque IDs.
use mcptun_protocol::{NetworkDecision, NetworkReview};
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
    review: NetworkReview,
}

#[derive(Debug)]
struct Pending {
    fingerprint: String,
    review: NetworkReview,
    answer: watch::Sender<bool>,
    expires: tokio::time::Instant,
}

#[derive(Debug, Default)]
struct State {
    file: Option<PathBuf>,
    grants: Vec<Grant>,
    pending: BTreeMap<String, Pending>,
    // One proxy lifetime is one job or persistent shell.
    decisions: BTreeMap<String, BTreeMap<String, bool>>,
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
                    "network approvals already bound to another mount",
                ));
            }
            return Ok(());
        }
        let grants = match std::fs::read(path) {
            Ok(data) => serde_json::from_slice(&data)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        state.file = Some(path.to_owned());
        state.grants = grants;
        Ok(())
    }

    fn decide(&self, key: &str, decision: NetworkDecision) -> bool {
        let mut state = self.state.lock().unwrap();
        if decision == NetworkDecision::Revoke {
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
            let host = p.review.host.clone();
            let fingerprint = p.fingerprint.clone();
            let execution = p.review.execution.clone().unwrap();
            if decision == NetworkDecision::Project {
                let mut grants = state.grants.clone();
                grants.push(Grant {
                    fingerprint: fingerprint.clone(),
                    review: NetworkReview {
                        id: id(),
                        project: p.review.project.clone(),
                        host: host.clone(),
                        execution: None,
                        program: None,
                    },
                });
                if !state.save(grants) {
                    return false;
                }
            }
            let allow = decision != NetworkDecision::Deny;
            if matches!(decision, NetworkDecision::Execution | NetworkDecision::Deny) {
                state
                    .decisions
                    .entry(execution)
                    .or_default()
                    .insert(host.clone(), allow);
            }
            state.pending.retain(|k, p| {
                if k == key
                    || (decision == NetworkDecision::Project
                        && p.fingerprint == fingerprint
                        && p.review.host == host)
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

impl State {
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
    async fn request(&self, host: String) -> bool {
        let (key, mut answer, expires) = {
            let mut state = self.reviews.state.lock().unwrap();
            let decisions = state.decisions.get(&self.execution);
            if let Some(allow) = decisions.and_then(|d| d.get(&host)) {
                return *allow;
            }
            if state
                .grants
                .iter()
                .any(|g| g.fingerprint == self.fingerprint && g.review.host == host)
            {
                return true;
            }
            if let Some((key, p)) = state.pending.iter().find(|(_, p)| {
                p.review.execution.as_ref() == Some(&self.execution) && p.review.host == host
            }) {
                (key.clone(), p.answer.subscribe(), p.expires)
            } else {
                if state.pending.len() >= LIMIT || decisions.is_some_and(|d| d.len() >= LIMIT) {
                    return false;
                }
                let key = id();
                let (tx, rx) = watch::channel(false);
                let expires = tokio::time::Instant::now() + Duration::from_secs(60);
                let review = NetworkReview {
                    id: key.clone(),
                    host,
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
        Box::pin(self.request(host))
    }
}

impl crate::Mount {
    pub fn enable_network_review(&mut self) {
        if self.capabilities().net {
            self.execution.reviews = Some(Arc::default());
        }
    }
    pub fn watch_network(&self) -> Option<watch::Receiver<()>> {
        self.execution
            .reviews
            .as_ref()
            .map(|r| r.changed.subscribe())
    }
    pub fn network_reviews(&self) -> Vec<NetworkReview> {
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
    pub fn decide_network(&self, key: &str, decision: NetworkDecision) -> bool {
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
        let host = "services.gradle.org";
        let first = execution(&reviews, "job_first", "alpha");
        let second = execution(&reviews, "job_second", "alpha");
        let (a, b, c, ()) = tokio::join!(biased;
            first.request(host.into()),first.request(host.into()),second.request(host.into()),async {
                let (one,two)={
                    let state=reviews.state.lock().unwrap();
                    assert_eq!(state.pending.len(),2);
                    let key=|name|state.pending.values().find(|p|p.review.execution.as_deref()==Some(name)).unwrap().review.id.clone();
                    (key("job_first"),key("job_second"))
                };
                assert!(reviews.decide(&one,NetworkDecision::Execution));
                assert!(!reviews.decide(&one,NetworkDecision::Project));
                assert!(reviews.decide(&two,NetworkDecision::Deny));
            }
        );
        assert!(a && b && !c);
        assert!(first.request(host.into()).await);
        assert!(!second.request(host.into()).await);
        drop(first);
        drop(second);
        assert!(reviews.state.lock().unwrap().decisions.is_empty());
        let save = execution(&reviews, "job_save", "alpha");
        let (ok, ()) = tokio::join!(biased;save.request(host.into()),async {
            let key=reviews.state.lock().unwrap().pending.keys().next().unwrap().clone();
            assert!(reviews.decide(&key,NetworkDecision::Project));
        });
        assert!(ok);
        let restored = open();
        let shell = execution(&restored, "sess_1", "alpha");
        assert!(shell.request(host.into()).await);
        let other = execution(&restored, "job_other", "beta");
        let (ok, ()) = tokio::join!(biased;other.request(host.into()),async {
            let key=restored.state.lock().unwrap().pending.keys().next().unwrap().clone();
            assert!(restored.decide(&key,NetworkDecision::Deny));
        });
        assert!(!ok);
        let key = restored.state.lock().unwrap().grants[0].review.id.clone();
        assert!(restored.decide(&key, NetworkDecision::Revoke));
        assert!(open().state.lock().unwrap().grants.is_empty());
    }
}
