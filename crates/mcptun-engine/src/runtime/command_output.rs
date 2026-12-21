use std::fmt::Write;
use std::sync::Arc;

use mcptun_runtime::artifact::{ArtifactRef, ArtifactStore};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::capbuf::CappedBuffer;

// Retain a bounded candidate for the original log until we know whether it folds.
const CAPTURE_LIMIT: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OutputMode {
    #[default]
    Auto,
    Raw,
    Summary,
}

impl OutputMode {
    pub(crate) fn capture(self, inline: usize) -> CappedBuffer {
        CappedBuffer::new(if self == Self::Raw {
            inline
        } else {
            CAPTURE_LIMIT
        })
    }

    pub(crate) async fn finish(
        self,
        mut capture: CappedBuffer,
        inline: usize,
        name: &'static str,
        store: &Arc<ArtifactStore>,
    ) -> (String, bool, Option<ArtifactRef>) {
        // Fall back to the original head and tail if a full artifact cannot be delivered.
        if self != Self::Raw && !capture.is_truncated() {
            let raw = capture.render_plain();
            if let Ok(text) = std::str::from_utf8(&raw)
                && let Some(folded) = fold_progress(text, self)
            {
                let store = Arc::clone(store);
                let saved =
                    tokio::task::spawn_blocking(move || store.put(name, "text/plain", &raw)).await;
                if let Ok(Ok(meta)) = saved {
                    let mut display = CappedBuffer::new(inline);
                    display.push(folded.as_bytes());
                    return (display.render_string(), display.is_truncated(), Some(meta));
                }
            }
        }
        capture.shrink_limit(inline);
        (capture.render_string(), capture.is_truncated(), None)
    }
}

fn is_progress(line: &str) -> bool {
    let mut words = line.split_whitespace();
    matches!(words.next(), Some("Checking" | "Compiling" | "Fresh"))
        && words.next().is_some()
        && words.next().is_some_and(|version| {
            version
                .strip_prefix('v')
                .is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()))
        })
        && words.next().is_none_or(|s| s.starts_with('('))
}

fn fold_progress(text: &str, mode: OutputMode) -> Option<String> {
    let (threshold, keep) = match mode {
        OutputMode::Raw => return None,
        OutputMode::Auto => (10, 2),
        OutputMode::Summary => (4, 1),
    };
    let mut lines = text.split_inclusive('\n').peekable();
    let mut output = String::new();
    let mut copied = 0;
    let mut offset = 0;
    while let Some(line) = lines.next() {
        let start = offset;
        offset += line.len();
        if !is_progress(line) {
            continue;
        }
        let mut count = 1;
        while let Some(next) = lines.next_if(|s| is_progress(s)) {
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
            "... [{} build progress lines folded] ...",
            count - 2 * keep
        )
        .unwrap();
        output.extend(block.split_inclusive('\n').skip(count - keep));
        copied = offset;
    }
    if copied == 0 {
        return None;
    }
    output.push_str(&text[copied..]);
    Some(output)
}
