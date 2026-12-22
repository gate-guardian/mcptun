//! A review freezes versions, never caller-supplied bytes or host paths.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD};

use serde_json::{Value, json};
use similar::TextDiff;

use super::snapshot::{self, Blob, Files, Version};
use super::{WorkspaceError, WorktreeHost, managed};
use crate::publication::{Publication, publish};
use crate::repository::git;

const MAX_REVIEWS: usize = 16;
const PREVIEW: usize = 32 * 1024;

#[derive(Debug, Clone)]
struct Change {
    before: Option<Version>,
    after: Option<Version>,
}

#[derive(Debug)]
pub(super) struct Review {
    id: String,
    tree: String,
    root: String,
    created: Instant,
    changes: BTreeMap<String, Change>,
}

fn changed<'a>(base: &'a Files, files: &'a Files) -> impl Iterator<Item = &'a String> {
    base.keys()
        .chain(files.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|path| base.get(*path) != files.get(*path))
}

fn patch(path: &str, old: Option<&Blob>, new: Option<&Blob>) -> String {
    let left = old.map_or(&[][..], |b| b.bytes.as_slice());
    let right = new.map_or(&[][..], |b| b.bytes.as_slice());
    let file_mode = |b: Option<&Blob>| match b {
        Some(blob) if blob.version.executable => "100755",
        Some(_) => "100644",
        None => "absent",
    };
    let mut diff = format!("diff --git a/{path} b/{path}\n");
    if file_mode(old) != file_mode(new) {
        diff.push_str(&format!(
            "old mode {}\nnew mode {}\n",
            file_mode(old),
            file_mode(new)
        ));
    }
    if let (Ok(a), Ok(b)) = (std::str::from_utf8(left), std::str::from_utf8(right))
        && !a.contains('\0')
        && !b.contains('\0')
    {
        let delta = TextDiff::configure()
            .timeout(Duration::from_millis(100))
            .diff_lines(a, b);
        diff.push_str(
            &delta
                .unified_diff()
                .header(&format!("a/{path}"), &format!("b/{path}"))
                .to_string(),
        );
    } else {
        diff.push_str(&format!(
            "binary base64\n-{}\n+{}\n",
            STANDARD.encode(left),
            STANDARD.encode(right)
        ));
    }
    diff
}

pub async fn diff(
    host: Arc<impl WorktreeHost>,
    id: String,
    max_bytes: usize,
    save_diff: impl FnOnce(&[u8]) -> Result<Value, WorkspaceError> + Send + 'static,
) -> Result<(Value, String), WorkspaceError> {
    if !host.access().read {
        return Err(WorkspaceError::PermissionDenied(
            "worktree diff requires read".into(),
        ));
    }
    let _operation = host.store().operation.lock().await;
    let tree = host.store().open(host.as_ref(), &id, false)?;
    let base = tree.baseline(&host.git_path(), &tree.parent).await?;
    let current = snapshot::visible(&host.git_path(), &tree.root, &base).await?;
    let host = host.clone();
    snapshot::blocking(move || {
        let mut review = Review {
            id: format!("change_{}", uuid::Uuid::new_v4().simple()),
            tree: id.clone(),
            root: tree.root.root_fingerprint().into(),
            created: Instant::now(),
            changes: BTreeMap::new(),
        };
        let mut files = Vec::new();
        let mut full = String::new();
        let mut preview = String::new();
        let mut remaining = PREVIEW;
        let mut truncated = false;
        for path in changed(&base, &current) {
            let old = base.get(path);
            let new = current.get(path);
            let change = Change {
                before: old.map(|v| v.version.clone()),
                after: new.map(|v| v.version.clone()),
            };
            let kind = if old.is_none() {
                "added"
            } else if new.is_none() {
                "deleted"
            } else {
                "modified"
            };
            let text = patch(path, old, new);
            if full.len() + text.len() > max_bytes {
                return Err(WorkspaceError::InvalidInput(
                    "full diff exceeds 64 MiB; reduce the changes before reviewing".into(),
                ));
            }
            let n = text.floor_char_boundary(remaining.min(8192).min(text.len()));
            remaining -= n;
            truncated |= n < text.len();
            preview.push_str(&text[..n]);
            if n < text.len() {
                preview.push_str("\n[truncated]\n");
            }
            files.push(json!({"path":path,"kind":kind,"truncated":n<text.len()}));
            full.push_str(&text);
            review.changes.insert(path.clone(), change);
        }
        let mut result = json!({"worktree_id":id,"change_id":review.id,"commit":tree.commit(),
            "base":tree.base(),"files":files,"truncated":truncated});

        tree.root.verify_root()?;
        if truncated {
            result["outputs"] = json!([save_diff(full.as_bytes())?]);
        }
        let mut reviews = host.store().reviews.lock().unwrap();
        if reviews.len() == MAX_REVIEWS {
            reviews.pop_front();
        }
        reviews.push_back(review);
        Ok((result, preview))
    })
    .await
}

pub async fn apply(
    host: Arc<impl WorktreeHost>,
    id: String,
    paths: Vec<String>,
) -> Result<Value, WorkspaceError> {
    if paths.is_empty()
        || paths.len() > 50
        || paths.iter().collect::<BTreeSet<_>>().len() != paths.len()
    {
        return Err(WorkspaceError::InvalidInput(
            "select 1 to 50 distinct paths from worktrees.diff".into(),
        ));
    }
    let (tree_id, root, changes) = {
        let reviews = host.store().reviews.lock().unwrap();
        let review = reviews
            .iter()
            .find(|r| r.id == id && r.created.elapsed() < Duration::from_secs(3600))
            .ok_or_else(|| {
                WorkspaceError::Conflict(
                    "unknown or expired change_id; run worktrees.diff again".into(),
                )
            })?;
        let changes = paths
            .iter()
            .map(|path| {
                review.changes.get(path).cloned().ok_or_else(|| {
                    WorkspaceError::InvalidInput(format!("'{path}' is not part of this review"))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        (review.tree.clone(), review.root.clone(), changes)
    };
    let _operation = host.store().operation.lock().await;
    let tree = host.store().open(host.as_ref(), &tree_id, false)?;
    if tree.root.root_fingerprint() != root {
        return Err(WorkspaceError::Conflict(
            "worktree replaced; review again".into(),
        ));
    }
    let base = tree.baseline(&host.git_path(), &tree.parent).await?;
    let host = host.clone();
    snapshot::blocking(move || {
        let lock = tree.parent.publication_lock()?;
        let _edit = lock
            .lock()
            .map_err(|_| WorkspaceError::Internal("edit lock poisoned".into()))?;
        host.check_root_live()?;
        let source = |path: &str, change: &Change| {
            tree.root.verify_root()?;
            let source = snapshot::read(&tree.root, path)?;
            if source.as_ref().map(|b| &b.version) != change.after.as_ref()
                || base.get(path).map(|b| &b.version) != change.before.as_ref()
            {
                return Err(WorkspaceError::Conflict(format!(
                    "'{path}' changed since review; run worktrees.diff again"
                )));
            }
            Ok(source)
        };
        let mut batch = Vec::new();
        for (path, change) in paths.iter().zip(&changes) {
            let file = source(path, change)?;
            batch.push(Publication {
                path,
                expected: change
                    .before
                    .as_ref()
                    .map(|v| (v.sha256.as_str(), v.executable)),
                content: file.map(|b| (b.bytes, b.version.executable)),
            });
        }
        let applied = publish(&tree.parent, host.access(), batch, |path| {
            host.check_root_live()?;
            tree.parent.verify_root()?;
            let index = paths.iter().position(|p| p == path).unwrap();
            source(path, &changes[index]).map(|_| ())
        })?;
        let unchanged: Vec<_> = paths.iter().filter(|p| !applied.contains(p)).collect();
        Ok(json!({"worktree_id":tree_id,"change_id":id,"applied":applied,"unchanged":unchanged}))
    })
    .await
}

pub async fn remove(
    host: &impl WorktreeHost,
    id: String,
    discard: bool,
) -> Result<Value, WorkspaceError> {
    if !host.access().edit {
        return Err(WorkspaceError::PermissionDenied(
            "worktree removal requires edit".into(),
        ));
    }

    let tree = host.store().open(host, &id, true)?;
    let _operation = host.store().operation.lock().await;
    let base = tree.baseline(&host.git_path(), &tree.parent).await?;
    if !discard {
        let current = snapshot::visible(&host.git_path(), &tree.root, &base).await?;
        for path in changed(&base, &current) {
            if snapshot::read(&tree.parent, path)?.as_ref() != current.get(path) {
                return Err(WorkspaceError::Conflict(
                    "undelivered changes remain; apply them or explicitly set discard=true".into(),
                ));
            }
        }
        if !git(
            &host.git_path(),
            &tree.root,
            &[
                "ls-files",
                "--others",
                "--ignored",
                "--exclude-standard",
                "-z",
            ],
        )
        .await?
        .is_empty()
        {
            return Err(WorkspaceError::Conflict(
                "ignored files remain; inspect locally or set discard=true".into(),
            ));
        }
    }
    host.check_root_live()?;
    tree.state().verify_root()?;
    tree.root.verify_root()?;
    managed::unregister(&host.git_path(), &tree.parent, tree.root.root()).await?;
    tree.clear_metadata()?;
    host.store()
        .reviews
        .lock()
        .unwrap()
        .retain(|review| review.tree != id);
    Ok(json!({"worktree_id":id,"removed":true}))
}
