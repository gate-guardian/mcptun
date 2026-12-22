use std::fmt::Write;
use std::sync::Arc;

use mcptun_runtime::output::{MAX_OUTPUT_BYTES, OutputRef, OutputStore};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use mcptun_runtime::capbuf::CappedBuffer;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OutputMode {
    #[default]
    Auto,
    Raw,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub(crate) enum SavedOutput {
    Stored(OutputRef),
    Missing {
        name: &'static str,
        complete: bool,
        dropped_bytes: usize,
        reason: &'static str,
    },
}

pub(crate) struct Capture {
    limit: usize,
    preview: CappedBuffer,
    length: usize,
    file: Option<tokio::fs::File>,
    failure: Option<&'static str>,
    diagnostics: Diagnostics,
    finished: bool,
}

impl Capture {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            preview: CappedBuffer::new(limit),
            length: 0,
            file: None,
            failure: None,
            diagnostics: Default::default(),
            finished: false,
        }
    }

    pub fn end_stream(&mut self) {
        self.finished = true;
    }

    pub async fn push(&mut self, data: &[u8]) {
        if self.length < MAX_OUTPUT_BYTES {
            self.diagnostics.scan(data, self.length, self.limit / 4);
        }
        let before = self.length;
        self.length += data.len();
        let prefix =
            (before <= self.limit && self.length > self.limit).then(|| self.preview.render_plain());
        self.preview.push(data);
        if self.length > MAX_OUTPUT_BYTES {
            self.failure = Some("storage_limit");
            self.file = None;
            return;
        }
        if self.failure.is_some() || self.length <= self.limit {
            return;
        }
        if let Some(prefix) = prefix {
            let Ok(Ok(file)) = tokio::task::spawn_blocking(tempfile::tempfile).await else {
                self.failure = Some("storage_error");
                return;
            };
            let mut file = tokio::fs::File::from_std(file);
            if file.write_all(&prefix).await.is_err() {
                self.failure = Some("storage_error");
                return;
            }
            self.file = Some(file);
        }
        if let Some(file) = &mut self.file
            && file.write_all(data).await.is_err()
        {
            self.failure = Some("storage_error");
            self.file = None;
        }
    }

    pub async fn finish(
        self,
        mode: OutputMode,
        name: &'static str,
        store: &Arc<OutputStore>,
    ) -> (String, bool, Option<SavedOutput>) {
        let mut inline = self.preview.render_string();
        if mode == OutputMode::Auto && self.preview.is_truncated() {
            self.diagnostics.append_missing(&mut inline);
        }
        let folded = fold_progress(&inline, mode);
        let truncated = self.preview.is_truncated();
        if self.finished && !truncated && folded.is_none() && !inline.contains(['\0', '\u{fffd}']) {
            return (inline, false, None);
        }
        let length = self.length;
        let store = store.clone();
        let saved = if let Some(mut file) = self.file {
            if file.flush().await.is_err() {
                None
            } else {
                let file = file.into_std().await;
                tokio::task::spawn_blocking(move || {
                    store.finish_log(file, name, length, self.finished)
                })
                .await
                .ok()
            }
        } else if !truncated {
            let raw = self.preview.render_plain();
            tokio::task::spawn_blocking(move || {
                store.store_bytes(name, "text/plain", &raw, self.finished)
            })
            .await
            .ok()
        } else {
            None
        };
        let result = match saved {
            Some(Ok(reference)) => SavedOutput::Stored(reference),
            failure => {
                let reason = match failure {
                    Some(Err(crate::ToolError::Busy(_))) => "storage_limit",
                    _ => self.failure.unwrap_or("storage_error"),
                };
                return (
                    inline,
                    true,
                    Some(SavedOutput::Missing {
                        name,
                        complete: false,
                        dropped_bytes: self.preview.dropped(),
                        reason,
                    }),
                );
            }
        };
        if let Some(text) = folded {
            let mut display = CappedBuffer::new(self.limit);
            display.push(text.as_bytes());
            return (
                display.render_string(),
                !self.finished || truncated || display.is_truncated(),
                Some(result),
            );
        }
        (inline, !self.finished || truncated, Some(result))
    }
}

// Keep a small sample even when a failure scrolls out of both preview windows.
#[derive(Default)]
struct Diagnostics {
    partial: Vec<u8>,
    samples: Vec<String>,
}

impl Diagnostics {
    fn scan(&mut self, bytes: &[u8], mut offset: usize, head: usize) {
        for part in bytes.split_inclusive(|b| *b == b'\n') {
            if self.samples.len() == 3 {
                break;
            }
            offset += part.len();
            let take = part.len().min(512 - self.partial.len());
            self.partial.extend_from_slice(&part[..take]);
            if part.ends_with(b"\n") {
                if offset > head
                    && let Ok(line) = std::str::from_utf8(&self.partial)
                {
                    let line = line.trim();
                    if is_diagnostic(line) && !self.samples.iter().any(|s| s == line) {
                        self.samples.push(line.to_owned());
                    }
                }
                self.partial.clear();
            }
        }
    }

    fn append_missing(&self, text: &mut String) {
        for line in &self.samples {
            if !text.contains(line) {
                write!(text, "\n[diagnostic] {line}").unwrap();
            }
        }
    }
}

fn is_diagnostic(line: &str) -> bool {
    line.split(|c: char| !c.is_ascii_alphabetic()).any(|word| {
        [
            "warn",
            "warning",
            "warnings",
            "error",
            "errors",
            "fatal",
            "fail",
            "failed",
            "failure",
            "failures",
            "panic",
            "exception",
            "denied",
            "missing",
            "timeout",
        ]
        .iter()
        .any(|keyword| word.eq_ignore_ascii_case(keyword))
    })
}

#[derive(PartialEq, Eq)]
enum Progress<'a> {
    Counter,
    Percentage,
    Versioned,
    Action(&'a str),
}

fn progress(line: &str) -> Option<Progress<'_>> {
    // A diagnostic inside a progress run must stay visible, even after a counter.
    let line = line.trim();
    if line.len() > 1024 {
        return None;
    }
    if is_diagnostic(line) {
        return None;
    }
    let mut words = line.split_whitespace();
    let first = words.next()?;
    let marker = line
        .strip_prefix('[')
        .and_then(|rest| rest.split_once(']'))
        .map_or(first, |(value, _)| value.trim());
    if marker
        .strip_suffix('%')
        .is_some_and(|value| value.parse::<u8>().is_ok_and(|n| n <= 100))
    {
        return Some(Progress::Percentage);
    }
    if let Some((current, total)) = marker.split_once('/')
        && let (Ok(current), Ok(total)) = (current.parse::<u64>(), total.parse::<u64>())
        && total > 0
        && current <= total
    {
        return Some(Progress::Counter);
    }

    // Match repeated operations on versioned items or files, independent of the executable.
    words.next()?;
    if !first.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    if words
        .next()
        .and_then(|s| s.strip_prefix('v'))
        .is_some_and(|version| version.starts_with(|c: char| c.is_ascii_digit()))
        && words.next().is_none_or(|word| word.starts_with('('))
    {
        return Some(Progress::Versioned);
    }
    if first.len() > 4
        && first.ends_with("ing")
        && first.starts_with(|c: char| c.is_ascii_uppercase())
    {
        return Some(Progress::Action(first));
    }
    None
}

fn fold_progress(text: &str, mode: OutputMode) -> Option<String> {
    let (threshold, keep) = match mode {
        OutputMode::Raw => return None,
        OutputMode::Auto => (10, 2),
    };
    let mut compact = String::new();
    if text.lines().any(|line| line.len() > 1024) {
        for line in text.split_inclusive('\n') {
            if line.trim_end_matches('\n').len() <= 1024 {
                compact.push_str(line);
                continue;
            }
            let left = line.floor_char_boundary(640);
            let right = line.ceil_char_boundary(line.len() - 256);
            write!(
                compact,
                "{} … [{} bytes omitted] … {}",
                &line[..left],
                right - left,
                &line[right..]
            )
            .unwrap();
        }
    }
    let text = if compact.is_empty() { text } else { &compact };
    let mut lines = text.split_inclusive('\n').peekable();
    let mut output = String::new();
    let mut copied = 0;
    let mut offset = 0;
    while let Some(line) = lines.next() {
        let start = offset;
        offset += line.len();
        let Some(kind) = progress(line) else {
            continue;
        };
        let mut count = 1;
        while let Some(next) = lines.next_if(|s| progress(s).as_ref() == Some(&kind)) {
            offset += next.len();
            count += 1;
        }
        if count < threshold {
            continue;
        }
        let block = &text[start..offset];
        output.push_str(&text[copied..start]);
        output.extend(block.split_inclusive('\n').take(keep));
        writeln!(
            output,
            "... [{} progress lines folded] ...",
            count - 2 * keep
        )
        .unwrap();
        output.extend(block.split_inclusive('\n').skip(count - keep));
        copied = offset;
    }
    if copied == 0 {
        return (!compact.is_empty()).then_some(compact);
    }
    output.push_str(&text[copied..]);
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn byte_exact_spill_and_bounded_diagnostics_are_independent_of_display() {
        let store = Arc::new(OutputStore::default());
        let body = format!(
            "{}中文\nerror: middle\n{}",
            "a".repeat(65535),
            "z".repeat(2100000)
        );
        for mode in [OutputMode::Auto, OutputMode::Raw] {
            let mut capture = Capture::new(49152);
            for bytes in body.as_bytes().chunks(8192) {
                capture.push(bytes).await;
            }
            capture.end_stream();
            let (preview, truncated, reference) = capture.finish(mode, "stderr.log", &store).await;
            assert!(truncated);
            assert_eq!(preview.contains("error: middle"), mode == OutputMode::Auto);
            let Some(SavedOutput::Stored(meta)) = reference else {
                panic!()
            };
            assert!(meta.complete);
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut store.open_text(&meta.path).unwrap(), &mut bytes)
                .unwrap();
            assert_eq!(bytes, body.as_bytes());
        }
        let mut capture = Capture::new(4);
        capture.push(b"abcdef").await;
        capture.end_stream();
        let tiny = Arc::new(OutputStore::with_limits(
            5,
            std::time::Duration::from_secs(60),
        ));
        let (_, _, reference) = capture.finish(OutputMode::Raw, "stderr.log", &tiny).await;
        assert!(matches!(
            reference,
            Some(SavedOutput::Missing {
                complete: false,
                dropped_bytes: 2,
                reason: "storage_limit",
                ..
            })
        ));
    }

    #[test]
    fn folds_counters_percentages_and_operations_without_hiding_diagnostics() {
        let log = (1..=12)
            .map(|n| format!("[{n}/12] build module-{n}\n"))
            .collect::<String>()
            + "[1/1] ERROR: missing file\n"
            + &"  [ 10%] linking\n".repeat(10)
            + &"Downloading a\n".repeat(9)
            + "Downloading d";
        let folded = fold_progress(&log, OutputMode::Auto).unwrap();
        assert_eq!(folded.matches("progress lines folded").count(), 3);
        assert!(folded.contains("[12/12] build module-12\n[1/1] ERROR: missing file\n  [ 10%]"));
        assert!(folded.ends_with("Downloading d"));
        assert!(fold_progress(&log, OutputMode::Raw).is_none());
    }

    #[test]
    fn unrelated_data_and_changes_of_action_break_runs() {
        let data = "item 1\nDownloading a\nDownloading b\nWriting c\nWriting d\n".repeat(5);
        assert!(fold_progress(&data, OutputMode::Auto).is_none());
        let log = "Checking a v1\nCompiling b v2\nFresh c v3\nChecking d v4\n".repeat(3);
        assert!(
            fold_progress(&log, OutputMode::Auto)
                .unwrap()
                .contains("8 progress lines folded")
        );
    }
}
