//! One store per mount. IDs index open anonymous files, never host paths.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Cursor, Write};
use std::os::unix::fs::FileExt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use image::{ImageFormat, ImageReader, Limits};
use mcptun_protocol::{ContentBlock, ToolOutcome, encoded_size};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::ToolError;

pub const MAX_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_ARTIFACT_READ_BYTES: usize = 512 * 1024;
const MAX_ITEMS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArtifactRef {
    pub artifact_id: String,
    pub name: String,
    pub mime_type: String,
    pub length: usize,
    pub sha256: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactChunk {
    pub artifact: ArtifactRef,
    pub offset: usize,
    pub bytes: Vec<u8>,
    pub preview: bool,
}

#[derive(Debug)]
struct Entry {
    meta: ArtifactRef,
    file: File,
    deadline: Instant,
}

#[derive(Debug)]
pub struct ArtifactStore {
    entries: Arc<Mutex<HashMap<String, Arc<Entry>>>>,
    byte_limit: usize,
    ttl: Duration,
}

impl Default for ArtifactStore {
    fn default() -> Self {
        Self::with_limits(256 * 1024 * 1024, Duration::from_secs(3600))
    }
}

impl ArtifactStore {
    pub fn with_limits(byte_limit: usize, ttl: Duration) -> Self {
        Self {
            entries: Default::default(),
            byte_limit,
            ttl,
        }
    }

    fn live(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<Entry>>> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        entries.retain(|_, entry| entry.deadline > now);
        entries
    }

    pub fn put(&self, name: &str, mime_type: &str, bytes: &[u8]) -> Result<ArtifactRef, ToolError> {
        if bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(ToolError::Busy(
                "artifact exceeds 64 MiB per-item limit".into(),
            ));
        }
        if mime_type.is_empty() || mime_type.len() > 128 || mime_type.chars().any(char::is_control)
        {
            return Err(ToolError::InvalidInput(
                "invalid artifact media type".into(),
            ));
        }
        let name: String = name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect();
        let mut entries = self.live();
        let used: usize = entries.values().map(|e| e.meta.length).sum();
        if entries.len() >= MAX_ITEMS || bytes.len() > self.byte_limit.saturating_sub(used) {
            return Err(ToolError::Busy("mount artifact quota exhausted".into()));
        }
        // A write failure, cancellation or process exit leaves no named partial file.
        let mut file = tempfile::tempfile()?;
        file.write_all(bytes)?;
        let deadline = Instant::now() + self.ttl;
        let meta = ArtifactRef {
            artifact_id: format!("artifact_{}", uuid::Uuid::new_v4().simple()),
            name: if name.is_empty() {
                "artifact".into()
            } else {
                name
            },
            mime_type: mime_type.into(),
            length: bytes.len(),
            sha256: hex::encode(Sha256::digest(bytes)),
            expires_at_ms: (SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                + self.ttl)
                .as_millis() as u64,
        };
        entries.insert(
            meta.artifact_id.clone(),
            Arc::new(Entry {
                meta: meta.clone(),
                file,
                deadline,
            }),
        );
        drop(entries);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(&self.entries);
            let id = meta.artifact_id.clone();
            runtime.spawn(async move {
                tokio::time::sleep_until(deadline.into()).await;
                if let Some(entries) = weak.upgrade() {
                    entries
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&id);
                }
            });
        }
        Ok(meta)
    }

    /// Release a provisional artifact when its parent operation fails before delivery.
    pub fn discard_unpublished(&self, artifact: &ArtifactRef) {
        self.live().remove(&artifact.artifact_id);
    }

    pub fn read(
        &self,
        id: &str,
        offset: usize,
        limit: usize,
        preview: bool,
    ) -> Result<ArtifactChunk, ToolError> {
        if !(1..=MAX_ARTIFACT_READ_BYTES).contains(&limit) || (preview && offset != 0) {
            return Err(ToolError::InvalidInput(format!(
                "max_bytes must be 1..={MAX_ARTIFACT_READ_BYTES}; thumbnail requires offset=0"
            )));
        }
        let entry = self.live().get(id).cloned().ok_or_else(|| ToolError::InvalidInput(
            "artifact unavailable (missing, expired or outside this mount); do not repeat the operation".into()
        ))?;
        let remaining = entry.meta.length.checked_sub(offset).ok_or_else(|| {
            ToolError::InvalidInput(format!(
                "offset exceeds artifact length {}",
                entry.meta.length
            ))
        })?;
        let mut bytes = vec![
            0;
            if preview {
                remaining
            } else {
                remaining.min(limit)
            }
        ];
        entry.file.read_exact_at(&mut bytes, offset as u64)?;
        if preview {
            bytes = thumbnail(&entry.meta.mime_type, &bytes)?;
            if bytes.len() > limit {
                return Err(ToolError::InvalidInput(format!(
                    "thumbnail requires max_bytes >= {}",
                    bytes.len()
                )));
            }
        }
        Ok(ArtifactChunk {
            artifact: entry.meta.clone(),
            offset,
            bytes,
            preview,
        })
    }

    pub async fn fit(self: &Arc<Self>, outcome: ToolOutcome, budget: usize) -> ToolOutcome {
        self.fit_result(outcome, budget, false).await
    }

    /// Job plan transcripts cannot carry inline media. Retain the original bytes
    /// even for small blocks that would fit in a standalone tool response.
    pub async fn for_transcript(
        self: &Arc<Self>,
        outcome: ToolOutcome,
        budget: usize,
    ) -> ToolOutcome {
        self.fit_result(outcome, budget, true).await
    }

    async fn fit_result(
        self: &Arc<Self>,
        outcome: ToolOutcome,
        budget: usize,
        transcript: bool,
    ) -> ToolOutcome {
        let media = transcript
            && matches!(&outcome, ToolOutcome::Report { content, .. }
            if content.iter().any(|b| !matches!(b, ContentBlock::Text { .. })));
        if !media && encoded_size(&outcome) <= budget {
            return outcome;
        }
        let fallback = unavailable(&outcome);
        if matches!(outcome, ToolOutcome::Rejected { .. }) {
            return fallback;
        }
        let store = Arc::clone(self);
        tokio::task::spawn_blocking(move || store.externalize(outcome, budget, transcript))
            .await
            .ok()
            .flatten()
            .unwrap_or(fallback)
    }

    /// Called only after measuring the entire encoded response. Keep small blocks
    /// in order and store large binary blocks as original bytes, not Base64.
    fn externalize(
        &self,
        outcome: ToolOutcome,
        budget: usize,
        transcript: bool,
    ) -> Option<ToolOutcome> {
        let ToolOutcome::Report {
            phase,
            is_error,
            mut content,
            mut structured,
        } = outcome
        else {
            return None;
        };
        let mut refs = Vec::new();
        let mut blocks = Vec::new();
        let mut missing = Vec::new();
        let mut add = |result: Result<ArtifactRef, ToolError>, blocks: &mut Vec<ContentBlock>| {
            match result {
                Ok(meta) => {
                    blocks.push(ContentBlock::Text { text: format!(
                        "artifact_id={} name={} mime_type={} length={} sha256={} expires_at_ms={}",
                        meta.artifact_id, meta.name, meta.mime_type, meta.length, meta.sha256, meta.expires_at_ms
                    ) });
                    blocks.push(ContentBlock::ResourceLink {
                        uri: format!("mcptun://artifact/{}", meta.artifact_id),
                        name: meta.name.clone(),
                        mime_type: meta.mime_type.clone(),
                    });
                    refs.push(meta);
                }
                Err(err) => {
                    let text = format!("Content unavailable: {err}; do not repeat the operation.");
                    missing.push(text.clone());
                    blocks.push(ContentBlock::Text { text });
                }
            }
        };
        let mut inline = (budget / 4).min(128 * 1024);
        if encoded_size(&structured) > inline {
            let details = self.put_json("details.json", &structured);
            structured = conclusion(&structured);
            add(details, &mut blocks);
        }
        if content.len() > 128 {
            add(self.put_json("content.json", &content), &mut blocks);
            content.clear();
        }
        for block in content {
            let size = encoded_size(&block);
            if size <= inline && (!transcript || matches!(block, ContentBlock::Text { .. })) {
                inline -= size;
                blocks.push(block);
                continue;
            }
            let result = match block {
                ContentBlock::Text { text } => {
                    self.put("result.txt", "text/plain; charset=utf-8", text.as_bytes())
                }
                ContentBlock::Image { data, mime_type }
                | ContentBlock::Audio { data, mime_type } => {
                    if data.len() > MAX_ARTIFACT_BYTES.div_ceil(3) * 4 {
                        Err(ToolError::Busy("media exceeds artifact size limit".into()))
                    } else {
                        STANDARD
                            .decode(data)
                            .map_err(|_| ToolError::InvalidInput("invalid Base64 media".into()))
                            .and_then(|bytes| self.put("media", &mime_type, &bytes))
                    }
                }
                ContentBlock::ResourceLink { .. } => {
                    Err(ToolError::InvalidInput("oversized resource link".into()))
                }
            };
            add(result, &mut blocks);
        }
        if !refs.is_empty() {
            structured.insert("artifacts".into(), json!(refs));
        }
        if !missing.is_empty() {
            structured.insert("content_unavailable".into(), json!(missing));
        }
        let fitted = ToolOutcome::Report {
            phase,
            is_error,
            content: blocks,
            structured,
        };
        if encoded_size(&fitted) <= budget {
            return Some(fitted);
        }
        let mut entries = self.live();
        for meta in refs {
            entries.remove(&meta.artifact_id);
        }
        None
    }

    fn put_json(&self, name: &str, value: &impl Serialize) -> Result<ArtifactRef, ToolError> {
        if encoded_size(value) > MAX_ARTIFACT_BYTES {
            return Err(ToolError::Busy("JSON exceeds artifact size limit".into()));
        }
        let data = serde_json::to_vec(value)
            .map_err(|_| ToolError::Internal("could not encode artifact".into()))?;
        self.put(name, "application/json", &data)
    }
}

pub(crate) fn conclusion(facts: &Map<String, Value>) -> Map<String, Value> {
    facts
        .iter()
        .filter(|(k, v)| {
            matches!(
                k.as_str(),
                "status"
                    | "result"
                    | "failed_index"
                    | "changed"
                    | "diff_truncated"
                    | "job_id"
                    | "session_id"
                    | "agent_id"
                    | "worktree_id"
                    | "change_id"
                    | "exit_code"
                    | "error_code"
                    | "evidence"
                    | "history_expired"
                    | "truncated"
            ) && encoded_size(v) <= 4096
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Transport failure must never turn an accepted operation into a rejection.
pub fn unavailable(outcome: &ToolOutcome) -> ToolOutcome {
    match outcome {
        ToolOutcome::Rejected { status, .. } => ToolOutcome::Rejected {
            status: *status,
            message: "Rejection details exceeded the response budget".into(),
        },
        ToolOutcome::Report {
            phase,
            is_error,
            structured,
            ..
        } => {
            let mut structured = conclusion(structured);
            let text =
                "Content unavailable within the response budget. Do not repeat the operation.";
            structured.insert("content_unavailable".into(), json!([text]));
            ToolOutcome::Report {
                phase: *phase,
                is_error: *is_error,
                structured,
                content: vec![ContentBlock::Text { text: text.into() }],
            }
        }
    }
}

fn thumbnail(mime: &str, bytes: &[u8]) -> Result<Vec<u8>, ToolError> {
    let unavailable = || {
        ToolError::InvalidInput(
            "thumbnail unavailable; read original bytes without thumbnail".into(),
        )
    };
    let format = match mime {
        "image/png" => ImageFormat::Png,
        "image/jpeg" => ImageFormat::Jpeg,
        _ => return Err(unavailable()),
    };
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    let mut limits = Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(64 * 1024 * 1024);
    reader.limits(limits);
    let image = reader.decode().map_err(|_| unavailable())?;
    let mut out = Cursor::new(Vec::new());
    image
        .thumbnail(320, 320)
        .to_rgba8()
        .write_to(&mut out, ImageFormat::Png)
        .map_err(|_| unavailable())?;
    Ok(out.into_inner())
}

#[cfg(test)]
mod tests;
