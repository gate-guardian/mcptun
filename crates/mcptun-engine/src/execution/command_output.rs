use std::fmt::Write;
use std::sync::Arc;

use mcptun_runtime::artifact::{ArtifactRef, ArtifactStore};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use mcptun_runtime::capbuf::CappedBuffer;

// Retain a bounded candidate for the original log until we know whether it folds.
const CAPTURE_LIMIT: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OutputMode {
    #[default]
    Auto,
    Raw,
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
    if line.split(|c: char| !c.is_ascii_alphabetic()).any(|word| {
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
    }) {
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
        return None;
    }
    output.push_str(&text[copied..]);
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::{OutputMode, fold_progress};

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
