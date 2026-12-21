//! A review freezes versions, never caller-supplied bytes or host paths.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use mcptun_runtime::artifact::MAX_ARTIFACT_BYTES;
use serde_json::{Value, json};
use similar::TextDiff;

use super::snapshot::{self, Blob, Files, Version};
use super::{ToolError, WorkspaceEngine, managed};
use crate::tools::publication::{Publication, publish};
use crate::workspace::repository::git;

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

pub(super) async fn diff(engine: Arc<WorkspaceEngine>, id: String) -> Result<Value, ToolError> {
    if !engine.capabilities().read {
        return Err(ToolError::PermissionDenied(
            "worktree diff requires read".into(),
        ));
    }
    let _operation = engine.worktrees.operation.lock().await;
    let tree = engine.worktrees.open(&engine, &id, false)?;
    let base = tree.baseline(&engine.root).await?;
    let current = snapshot::visible(&tree.root, &base).await?;
    let engine = engine.clone();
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
            if full.len() + text.len() > MAX_ARTIFACT_BYTES {
                return Err(ToolError::InvalidInput(
                    "full diff exceeds 64 MiB; reduce the changes before reviewing".into(),
                ));
            }
            let n = text.floor_char_boundary(remaining.min(8192).min(text.len()));
            remaining -= n;
            truncated |= n < text.len();
            files.push(
                json!({"path":path,"kind":kind,"before":change.before,"after":change.after,
                "preview":&text[..n],"truncated":n < text.len()}),
            );
            full.push_str(&text);
            review.changes.insert(path.clone(), change);
        }
        let mut result = json!({"worktree_id":id,"change_id":review.id,"commit":tree.commit(),
            "base":tree.base(),"files":files,"truncated":truncated});
        if truncated {
            result["artifact"] = json!(engine.artifacts.put(
                "changes.diff",
                "text/plain",
                full.as_bytes()
            )?);
        }
        tree.root.verify_root()?;
        let mut reviews = engine.worktrees.reviews.lock().unwrap();
        if reviews.len() == MAX_REVIEWS {
            reviews.pop_front();
        }
        reviews.push_back(review);
        Ok(result)
    })
    .await
}

pub(super) async fn apply(
    engine: Arc<WorkspaceEngine>,
    id: String,
    paths: Vec<String>,
) -> Result<Value, ToolError> {
    if paths.is_empty()
        || paths.len() > 50
        || paths.iter().collect::<BTreeSet<_>>().len() != paths.len()
    {
        return Err(ToolError::InvalidInput(
            "select 1 to 50 distinct paths from worktrees.diff".into(),
        ));
    }
    let (tree_id, root, changes) = {
        let reviews = engine.worktrees.reviews.lock().unwrap();
        let review = reviews
            .iter()
            .find(|r| r.id == id && r.created.elapsed() < Duration::from_secs(3600))
            .ok_or_else(|| {
                ToolError::Conflict("unknown or expired change_id; run worktrees.diff again".into())
            })?;
        let changes = paths
            .iter()
            .map(|path| {
                review.changes.get(path).cloned().ok_or_else(|| {
                    ToolError::InvalidInput(format!("'{path}' is not part of this review"))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        (review.tree.clone(), review.root.clone(), changes)
    };
    let _operation = engine.worktrees.operation.lock().await;
    let tree = engine.worktrees.open(&engine, &tree_id, false)?;
    if tree.root.root_fingerprint() != root {
        return Err(ToolError::Conflict(
            "worktree replaced; review again".into(),
        ));
    }
    let base = tree.baseline(&engine.root).await?;
    let engine = engine.clone();
    snapshot::blocking(move || {
        let _edit = engine
            .edit_lock
            .lock()
            .map_err(|_| ToolError::Internal("edit lock poisoned".into()))?;
        engine.check_root_live()?;
        let source = |path: &str, change: &Change| {
            tree.root.verify_root()?;
            let source = snapshot::read(&tree.root, path)?;
            if source.as_ref().map(|b| &b.version) != change.after.as_ref()
                || base.get(path).map(|b| &b.version) != change.before.as_ref()
            {
                return Err(ToolError::Conflict(format!(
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
        let applied = publish(&engine.root, engine.capabilities(), batch, |path| {
            engine.check_root_live()?;
            let index = paths.iter().position(|p| p == path).unwrap();
            source(path, &changes[index]).map(|_| ())
        })?;
        let unchanged: Vec<_> = paths.iter().filter(|p| !applied.contains(p)).collect();
        Ok(json!({"worktree_id":tree_id,"change_id":id,"applied":applied,"unchanged":unchanged}))
    })
    .await
}

pub(super) async fn remove(
    engine: &WorkspaceEngine,
    id: String,
    discard: bool,
) -> Result<Value, ToolError> {
    if !engine.capabilities().edit {
        return Err(ToolError::PermissionDenied(
            "worktree removal requires edit".into(),
        ));
    }
    engine.agents.reap();
    let tree = engine.worktrees.open(engine, &id, true)?;
    let _operation = engine.worktrees.operation.lock().await;
    let base = tree.baseline(&engine.root).await?;
    if !discard {
        let current = snapshot::visible(&tree.root, &base).await?;
        for path in changed(&base, &current) {
            if snapshot::read(&engine.root, path)?.as_ref() != current.get(path) {
                return Err(ToolError::Conflict(
                    "undelivered changes remain; apply them or explicitly set discard=true".into(),
                ));
            }
        }
        if !git(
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
            return Err(ToolError::Conflict(
                "ignored files remain; inspect locally or set discard=true".into(),
            ));
        }
    }
    engine.check_root_live()?;
    tree.state().verify_root()?;
    tree.root.verify_root()?;
    managed::unregister(&engine.root, tree.root.root()).await?;
    tree.clear_metadata()?;
    engine
        .worktrees
        .reviews
        .lock()
        .unwrap()
        .retain(|review| review.tree != id);
    Ok(json!({"worktree_id":id,"removed":true}))
}
