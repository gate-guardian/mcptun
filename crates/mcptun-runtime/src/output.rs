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

pub const MAX_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_OUTPUT_READ_BYTES: usize = 512 * 1024;
const MAX_ITEMS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OutputRef {
    pub path: String,
    pub name: String,
    pub mime_type: String,
    pub length: usize,
    pub complete: bool,
    pub sha256: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputChunk {
    pub output: OutputRef,
    pub offset: usize,
    pub bytes: Vec<u8>,
    pub preview: bool,
    pub text: bool,
}

// Index every 512th newline during the existing digest pass. Even a log
// consisting entirely of line feeds needs less than 1 MiB of offsets.
const LINE_STRIDE: usize = 512;

#[derive(Debug, Default)]
struct LineIndex {
    breaks: usize,
    offsets: Vec<u32>,
    unterminated: bool,
}

impl LineIndex {
    fn extend(&mut self, start: usize, bytes: &[u8]) {
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'\n' {
                self.breaks += 1;
                if self.breaks.is_multiple_of(LINE_STRIDE) {
                    self.offsets.push((start + i + 1) as u32);
                }
            }
        }
        self.unterminated = !bytes.is_empty() && !bytes.ends_with(b"\n");
    }
}

/// Each consumer pins its entry and advances a private positional cursor.
pub struct OutputReader {
    entry: Arc<Entry>,
    offset: u64,
}

impl std::io::Read for OutputReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.entry.file.read_at(buf, self.offset)?;
        self.offset += n as u64;
        Ok(n)
    }
}

impl OutputReader {
    pub fn meta(&self) -> &OutputRef {
        &self.entry.meta
    }

    pub fn total_lines(&self) -> usize {
        self.entry.lines.breaks + usize::from(self.entry.lines.unterminated)
    }

    /// Position before the requested line, returning the number of lines skipped.
    pub fn seek_near_line(&mut self, first: usize) -> usize {
        let offsets = &self.entry.lines.offsets;
        let blocks = (first.saturating_sub(1) / LINE_STRIDE).min(offsets.len());
        self.offset = if blocks == 0 {
            0
        } else {
            offsets[blocks - 1] as u64
        };
        blocks * LINE_STRIDE
    }
}

#[derive(Debug)]
struct Entry {
    text: bool,
    lines: LineIndex,
    meta: OutputRef,
    file: File,
    deadline: Instant,
}

#[derive(Debug)]
pub struct OutputStore {
    entries: Arc<Mutex<HashMap<String, Arc<Entry>>>>,
    byte_limit: usize,
    ttl: Duration,
}

impl Default for OutputStore {
    fn default() -> Self {
        Self::with_limits(256 * 1024 * 1024, Duration::from_secs(3600))
    }
}

impl OutputStore {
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

    pub fn put(&self, name: &str, mime_type: &str, bytes: &[u8]) -> Result<OutputRef, ToolError> {
        self.store_bytes(name, mime_type, bytes, true)
    }

    pub fn store_bytes(
        &self,
        name: &str,
        mime_type: &str,
        bytes: &[u8],
        complete: bool,
    ) -> Result<OutputRef, ToolError> {
        if bytes.len() > MAX_OUTPUT_BYTES {
            return Err(ToolError::Busy(
                "output exceeds 64 MiB per-item limit".into(),
            ));
        }
        if mime_type.is_empty() || mime_type.len() > 128 || mime_type.chars().any(char::is_control)
        {
            return Err(ToolError::InvalidInput("invalid output media type".into()));
        }
        let name: String = name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect();
        let media = mime_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let text =
            (media.starts_with("text/") || media == "application/json" || media.ends_with("+json"))
                && !bytes.contains(&0)
                && std::str::from_utf8(bytes).is_ok();
        let mut file = tempfile::tempfile()?;
        file.write_all(bytes)?;
        let mut lines = LineIndex::default();
        if text {
            lines.extend(0, bytes);
        }
        self.publish(
            file,
            name,
            (mime_type, text, lines),
            bytes.len(),
            hex::encode(Sha256::digest(bytes)),
            complete,
        )
    }

    /// Adopt a finished anonymous log without copying it back into memory.
    pub fn finish_log(
        &self,
        file: File,
        name: &str,
        length: usize,
        complete: bool,
    ) -> Result<OutputRef, ToolError> {
        if file.metadata()?.len() != length as u64 || length > MAX_OUTPUT_BYTES {
            return Err(ToolError::Internal("incomplete output capture".into()));
        }
        let mut digest = Sha256::new();
        let mut buf = vec![0; 65536];
        let mut offset = 0;
        let mut lines = LineIndex::default();
        let mut carry = 0;
        let mut text = true;
        while offset < length {
            let end = buf.len().min(carry + length - offset);
            file.read_exact_at(&mut buf[carry..end], offset as u64)?;
            digest.update(&buf[carry..end]);
            if text {
                lines.extend(offset, &buf[carry..end]);
            }
            offset += end - carry;
            if text {
                text = !buf[..end].contains(&0);
                carry = 0;
                if let Err(e) = std::str::from_utf8(&buf[..end]) {
                    text &= e.error_len().is_none();
                    if text {
                        carry = end - e.valid_up_to();
                        buf.copy_within(e.valid_up_to()..end, 0);
                    }
                }
            }
        }
        text &= carry == 0;
        let mime = if text {
            "text/plain"
        } else {
            "application/octet-stream"
        };
        self.publish(
            file,
            name.into(),
            (mime, text, lines),
            length,
            hex::encode(digest.finalize()),
            complete,
        )
    }

    fn publish(
        &self,
        file: File,
        name: String,
        (mime_type, text, lines): (&str, bool, LineIndex),
        length: usize,
        sha256: String,
        complete: bool,
    ) -> Result<OutputRef, ToolError> {
        let mut entries = self.live();
        let used: usize = entries.values().map(|e| e.meta.length).sum();
        if entries.len() >= MAX_ITEMS || length > self.byte_limit.saturating_sub(used) {
            return Err(ToolError::Busy("mount output quota exhausted".into()));
        }
        let deadline = Instant::now() + self.ttl;
        let name = if matches!(name.as_str(), "" | "." | "..") {
            "output".into()
        } else {
            name
        };
        let meta = OutputRef {
            path: format!(
                "mcptun://output/{}/{}",
                uuid::Uuid::new_v4().simple(),
                name.replace(
                    |c: char| !c.is_ascii_alphanumeric() && !matches!(c, '.' | '-' | '_'),
                    "_"
                )
            ),
            name,
            mime_type: mime_type.into(),
            length,
            complete,
            sha256,
            expires_at_ms: (SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                + self.ttl)
                .as_millis() as u64,
        };
        entries.insert(
            meta.path.clone(),
            Arc::new(Entry {
                text,
                lines,
                meta: meta.clone(),
                file,
                deadline,
            }),
        );
        drop(entries);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(&self.entries);
            let id = meta.path.clone();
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

    /// Release a provisional output when its parent operation fails before delivery.
    pub fn discard_unpublished(&self, output: &OutputRef) {
        self.live().remove(&output.path);
    }

    fn entry(&self, path: &str) -> Result<Arc<Entry>, ToolError> {
        self.live().get(path).cloned().ok_or_else(|| {
            ToolError::InvalidInput("output unavailable (missing, expired or outside this mount); do not repeat the operation".into())
        })
    }

    pub fn is_text(&self, path: &str) -> Result<bool, ToolError> {
        Ok(self.entry(path)?.text)
    }

    pub fn open_text(&self, path: &str) -> Result<OutputReader, ToolError> {
        let entry = self.entry(path)?;
        if !entry.text {
            return Err(ToolError::InvalidInput(
                "binary output; use read_files with offset=0".into(),
            ));
        }
        Ok(OutputReader { entry, offset: 0 })
    }

    pub fn read(
        &self,
        id: &str,
        offset: usize,
        max_bytes: Option<usize>,
        preview: bool,
    ) -> Result<OutputChunk, ToolError> {
        if max_bytes.is_some_and(|n| !(1..=MAX_OUTPUT_READ_BYTES).contains(&n))
            || (preview && offset != 0)
        {
            return Err(ToolError::InvalidInput(format!(
                "max_bytes must be 1..={MAX_OUTPUT_READ_BYTES}; thumbnail requires offset=0"
            )));
        }
        let entry = self.entry(id)?;
        let limit = max_bytes.unwrap_or(if entry.text {
            16 * 1024
        } else {
            MAX_OUTPUT_READ_BYTES
        });
        let remaining = entry.meta.length.checked_sub(offset).ok_or_else(|| {
            ToolError::InvalidInput(format!(
                "offset exceeds output length {}",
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

        if entry.text && !preview {
            // A page of escaped control characters can exceed the 1 MiB wire
            // budget. Leave room for routing and metadata, avoiding another spill.
            let limit = if bytes.len() > 150 * 1024
                && encoded_size(&String::from_utf8_lossy(&bytes)) > 900 * 1024
            {
                150 * 1024
            } else {
                limit
            };
            bytes.truncate(limit);
            // The source was validated at insertion. Only page edges can split a character.
            if let Err(err) = std::str::from_utf8(&bytes) {
                if err.error_len().is_some() {
                    return Err(ToolError::InvalidInput(
                        "offset splits a UTF-8 character; use next_offset from the previous page"
                            .into(),
                    ));
                }
                if err.valid_up_to() == 0 {
                    return Err(ToolError::InvalidInput(
                        "max_bytes splits the first UTF-8 character; retry with max_bytes >= 4"
                            .into(),
                    ));
                }
                bytes.truncate(err.valid_up_to());
            }
        }
        if preview {
            bytes = thumbnail(&entry.meta.mime_type, &bytes)?;
            if bytes.len() > limit {
                return Err(ToolError::InvalidInput(format!(
                    "thumbnail requires max_bytes >= {}",
                    bytes.len()
                )));
            }
        }
        Ok(OutputChunk {
            output: entry.meta.clone(),
            offset,
            bytes,
            preview,
            text: entry.text && !preview,
        })
    }

    pub async fn fit(self: &Arc<Self>, outcome: ToolOutcome, budget: usize) -> ToolOutcome {
        if encoded_size(&outcome) <= budget {
            return outcome;
        }
        let fallback = unavailable(&outcome);
        if matches!(outcome, ToolOutcome::Rejected { .. }) {
            return fallback;
        }
        let store = Arc::clone(self);
        tokio::task::spawn_blocking(move || store.externalize(outcome, budget))
            .await
            .ok()
            .flatten()
            .unwrap_or(fallback)
    }

    /// Called only after measuring the entire encoded response. Keep small blocks
    /// in order and store large binary blocks as original bytes, not Base64.
    fn externalize(&self, outcome: ToolOutcome, budget: usize) -> Option<ToolOutcome> {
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
        let mut add =
            |result: Result<OutputRef, ToolError>, blocks: &mut Vec<ContentBlock>| match result {
                Ok(meta) => {
                    blocks.push(ContentBlock::Text {
                        text: format!(
                            "path={} name={} mime_type={} length={} sha256={} expires_at_ms={}",
                            meta.path,
                            meta.name,
                            meta.mime_type,
                            meta.length,
                            meta.sha256,
                            meta.expires_at_ms
                        ),
                    });
                    blocks.push(ContentBlock::ResourceLink {
                        uri: meta.path.clone(),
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
            if size <= inline {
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
                    if data.len() > MAX_OUTPUT_BYTES.div_ceil(3) * 4 {
                        Err(ToolError::Busy("media exceeds output size limit".into()))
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
            let outputs = structured.entry("outputs").or_insert_with(|| json!([]));
            if !outputs.is_array() {
                *outputs = json!([]);
            }
            outputs
                .as_array_mut()
                .unwrap()
                .extend(refs.iter().map(|r| json!(r)));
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
            entries.remove(&meta.path);
        }
        None
    }

    fn put_json(&self, name: &str, value: &impl Serialize) -> Result<OutputRef, ToolError> {
        if encoded_size(value) > MAX_OUTPUT_BYTES {
            return Err(ToolError::Busy("JSON exceeds output size limit".into()));
        }
        let data = serde_json::to_vec(value)
            .map_err(|_| ToolError::Internal("could not encode output".into()))?;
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
                    | "outputs"
                    | "diff_truncated"
                    | "job_id"
                    | "session_id"
                    | "agent_id"
                    | "worktree_id"
                    | "change_id"
                    | "exit_code"
                    | "error_code"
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
