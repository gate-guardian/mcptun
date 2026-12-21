use std::borrow::Cow;
use std::ops::Range;

use super::Replacement;
use super::report::Diagnostics;
use crate::tools::publication::MAX_FILE_BYTES;

#[derive(PartialEq)]
enum Endings {
    Lf,
    Crlf,
    Mixed,
}

impl Endings {
    fn detect(text: &str) -> Self {
        let mut crlf = false;
        let mut lf = false;
        for (i, _) in text.match_indices('\n') {
            if i > 0 && text.as_bytes()[i - 1] == b'\r' {
                crlf = true;
            } else {
                lf = true;
            }
            if crlf && lf {
                return Self::Mixed;
            }
        }
        if crlf { Self::Crlf } else { Self::Lf }
    }

    fn normalize<'a>(&self, text: &'a str) -> Cow<'a, str> {
        if *self != Self::Mixed && text.contains("\r\n") {
            text.replace("\r\n", "\n").into()
        } else {
            text.into()
        }
    }

    fn restore(&self, text: &str) -> Vec<u8> {
        if *self == Self::Crlf {
            text.replace('\n', "\r\n").into_bytes()
        } else {
            text.as_bytes().to_vec()
        }
    }
}

pub(super) fn write(before: Option<&[u8]>, content: &str) -> Vec<u8> {
    let endings = Endings::detect(
        before
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or(""),
    );
    endings.restore(&endings.normalize(content))
}

fn lines(text: &str, start: usize, end: usize) -> Range<usize> {
    let offset = |n: usize| {
        if n == 0 {
            0
        } else {
            text.match_indices('\n')
                .nth(n - 1)
                .map_or(text.len(), |(i, _)| i + 1)
        }
    };
    offset(start - 1)..offset(end)
}

pub(super) fn apply(
    original: &str,
    items: &[Replacement],
    input: &str,
    errors: &mut Diagnostics,
) -> Option<Vec<u8>> {
    let endings = Endings::detect(original);
    let text = endings.normalize(original);
    let mut spans = Vec::new();
    let mut replacements = Vec::new();
    let base = errors.count();
    let location = |i| format!("{input}.replacements[{i}]");
    for (i, item) in items.iter().enumerate() {
        let needle = endings.normalize(&item.old_string);
        replacements.push(endings.normalize(&item.new_string));
        if needle.is_empty() {
            errors.invalid(
                format!("{}.old_string", location(i)),
                "include non-empty original text",
            );
            continue;
        }
        let range = match item.line_range {
            Some([start, end]) if start > end => {
                errors.invalid(
                    format!("{}.line_range", location(i)),
                    "use [first, last] with first <= last",
                );
                continue;
            }
            Some([start, end]) => lines(&text, start.get(), end.get()),
            None => 0..text.len(),
        };
        let window = &text[range.clone()];
        let matches = window.match_indices(needle.as_ref());
        // match_indices skips matches beginning inside a previous match (e.g. "ana" in "banana").
        // Each extra search covers at most two needle lengths, keeping total work linear.
        if let Some((skip, _)) = needle.char_indices().nth(1)
            && matches.clone().any(|(offset, _)| {
                let end =
                    window.floor_char_boundary((offset + 2 * needle.len() - 1).min(window.len()));
                window[offset + skip..end].contains(needle.as_ref())
            })
        {
            errors.invalid(
                location(i),
                "old_string has overlapping matches; include more context",
            );
            continue;
        }
        let count = matches.clone().count();
        let expected = item.expected_count.get();
        if count != expected {
            let hint = if count == 0 {
                "re-read the original text and line range"
            } else {
                "include more context or check expected_count"
            };
            errors.invalid(
                location(i),
                format!("expected {expected} matches, found {count}; {hint}"),
            );
            continue;
        }
        if spans.len() + count > 65_536 {
            let last = items.len() - 1;
            errors.unchecked(
                if last == i {
                    location(i)
                } else {
                    format!("{input}.replacements[{i}..={last}]")
                },
                "more than 65536 matches in one file; split the edit",
            );
            break;
        }
        for (offset, _) in matches {
            let start = range.start + offset;
            spans.push((start, start + needle.len(), i));
        }
    }
    spans.sort_unstable();
    let mut previous = None;
    let mut size = text.len();
    for &(start, end, i) in &spans {
        if let Some((last, j)) = previous
            && start < last
        {
            errors.invalid(
                location(i),
                format!("overlaps {}; combine the replacements", location(j)),
            );
            if end <= last {
                continue;
            }
        }
        previous = Some((end, i));
        size = size
            .saturating_sub(end - start)
            .saturating_add(replacements[i].len());
    }
    if errors.count() != base {
        return None;
    }
    if size > MAX_FILE_BYTES {
        errors.invalid(
            input,
            format!("reduce edited file to {MAX_FILE_BYTES} bytes"),
        );
        return None;
    }
    let mut updated = String::with_capacity(size);
    let mut cursor = 0;
    for (start, end, i) in spans {
        updated.push_str(&text[cursor..start]);
        updated.push_str(&replacements[i]);
        cursor = end;
    }
    updated.push_str(&text[cursor..]);
    let after = endings.restore(&updated);
    if after.len() > MAX_FILE_BYTES {
        errors.invalid(
            input,
            format!("reduce edited file to {MAX_FILE_BYTES} bytes after newline conversion"),
        );
        return None;
    }
    Some(after)
}
