//! Per-job bounded incremental event ring and UTF-8 chunk decoder.

use std::collections::VecDeque;

use crate::error::ToolError;

pub const JOB_EVENT_LOG_BYTES: usize = 64 * 1024;
pub const JOB_EVENT_LOG_MAX_ENTRIES: usize = 1024;
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 2 * 1024;
pub const DEFAULT_WAIT_MAX_BYTES: usize = 16 * 1024;
pub const MAX_WAIT_MAX_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    Stdout,
    Stderr,
    Combined,
    System,
}

impl StreamKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
            Self::Combined => "combined",
            Self::System => "system",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobEvent {
    pub elapsed_ms: u64,
    pub seq: u64,
    pub stream: StreamKind,
    pub text: String,
    pub bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventGap {
    pub missed_from: u64,
    pub missed_through: u64,
    pub available_from: u64,
    pub available_through: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventSlice {
    pub events: Vec<JobEvent>,
    pub next_cursor: u64,
    pub latest_cursor: u64,
    pub gap: Option<EventGap>,
    pub has_more: bool,
    pub required_bytes: Option<usize>,
}

#[derive(Debug)]
pub struct EventLog {
    started: std::time::Instant,
    events: VecDeque<JobEvent>,
    next_seq: u64,
    evicted_up_to: u64,
    retained_bytes: usize,
    max_bytes: usize,
    max_entries: usize,
}

impl Default for EventLog {
    fn default() -> Self {
        Self::new()
    }
}

impl EventLog {
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(JOB_EVENT_LOG_BYTES, JOB_EVENT_LOG_MAX_ENTRIES)
    }

    #[must_use]
    pub fn with_limits(max_bytes: usize, max_entries: usize) -> Self {
        Self {
            events: VecDeque::new(),
            started: std::time::Instant::now(),
            next_seq: 1,
            evicted_up_to: 0,
            retained_bytes: 0,
            max_bytes: max_bytes.max(1),
            max_entries: max_entries.max(1),
        }
    }

    #[must_use]
    pub fn latest_seq(&self) -> u64 {
        self.next_seq - 1
    }

    #[must_use]
    pub fn has_gap(&self, cursor: u64) -> bool {
        self.evicted_up_to > 0 && cursor < self.evicted_up_to
    }

    #[must_use]
    pub fn has_event_after(&self, cursor: u64) -> bool {
        self.latest_seq() > cursor || self.has_gap(cursor)
    }

    #[must_use]
    pub fn has_output_after(&self, cursor: u64) -> bool {
        self.has_gap(cursor)
            || self
                .events
                .iter()
                .any(|ev| ev.seq > cursor && ev.stream != StreamKind::System)
    }

    pub fn push(&mut self, stream: StreamKind, text: &str) -> bool {
        if text.is_empty() {
            return false;
        }
        let mut rest = text;
        let max_chunk = self.max_bytes.clamp(1, MAX_EVENT_PAYLOAD_BYTES);
        while !rest.is_empty() {
            let chunk = take_utf8_chunk(rest, max_chunk);
            rest = &rest[chunk.len()..];
            let seq = self.next_seq;
            self.next_seq += 1;
            let bytes = chunk.len();
            self.retained_bytes += bytes;
            self.events.push_back(JobEvent {
                elapsed_ms: self.started.elapsed().as_millis() as u64,
                seq,
                stream,
                text: chunk.to_string(),
                bytes,
            });
            while (self.retained_bytes > self.max_bytes || self.events.len() > self.max_entries)
                && self.events.len() > 1
            {
                let Some(old) = self.events.pop_front() else {
                    break;
                };
                self.retained_bytes = self.retained_bytes.saturating_sub(old.bytes);
                self.evicted_up_to = old.seq;
            }
        }
        true
    }

    pub fn read_from(&self, cursor: u64, max_bytes: usize) -> Result<EventSlice, ToolError> {
        let latest_cursor = self.latest_seq();
        if cursor > latest_cursor {
            return Err(ToolError::InvalidInput(format!(
                "cursor {cursor} exceeds latest job event sequence {latest_cursor}"
            )));
        }
        let gap = if self.has_gap(cursor) {
            Some(EventGap {
                missed_from: cursor + 1,
                missed_through: self.evicted_up_to,
                available_from: self
                    .events
                    .front()
                    .map_or(self.evicted_up_to + 1, |e| e.seq),
                available_through: latest_cursor,
            })
        } else {
            None
        };

        let mut events = Vec::new();
        let mut used_bytes = 0usize;
        let mut required_bytes = None;
        for ev in &self.events {
            if ev.seq <= cursor {
                continue;
            }
            if used_bytes + ev.bytes > max_bytes {
                if events.is_empty() {
                    required_bytes = Some(ev.bytes);
                }
                break;
            }
            used_bytes += ev.bytes;
            events.push(ev.clone());
        }
        let next_cursor = events.last().map_or(cursor, |ev| ev.seq);
        let has_more = next_cursor < latest_cursor;
        Ok(EventSlice {
            events,
            next_cursor,
            latest_cursor,
            gap,
            has_more,
            required_bytes,
        })
    }
}

fn take_utf8_chunk(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = s.floor_char_boundary(max_bytes);
    if end == 0 {
        end = s.chars().next().map_or(0, char::len_utf8);
        return &s[..end];
    }
    if let Some(nl) = s[..end].rfind('\n')
        && nl >= end / 2
    {
        return &s[..=nl];
    }
    &s[..end]
}

/// Incremental UTF-8 decoder across arbitrary byte chunk boundaries.
#[derive(Debug, Default)]
pub struct Utf8StreamDecoder {
    pending: Vec<u8>,
}

impl Utf8StreamDecoder {
    pub fn push(&mut self, bytes: &[u8]) -> String {
        if bytes.is_empty() {
            return String::new();
        }
        self.pending.extend_from_slice(bytes);
        let mut out = String::new();
        loop {
            match std::str::from_utf8(&self.pending) {
                Ok(valid) => {
                    out.push_str(valid);
                    self.pending.clear();
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        let valid = std::str::from_utf8(&self.pending[..valid_up_to])
                            .expect("validated UTF-8 prefix");
                        out.push_str(valid);
                    }
                    match err.error_len() {
                        Some(invalid_len) => {
                            out.push('\u{FFFD}');
                            self.pending.drain(..valid_up_to + invalid_len);
                        }
                        None => {
                            if valid_up_to > 0 {
                                self.pending.drain(..valid_up_to);
                            }
                            break;
                        }
                    }
                }
            }
        }
        out
    }

    pub fn finish(&mut self) -> String {
        if self.pending.is_empty() {
            return String::new();
        }
        let s = String::from_utf8_lossy(&self.pending).into_owned();
        self.pending.clear();
        s
    }
}

#[cfg(test)]
mod tests {
    use super::{EventGap, EventLog, StreamKind, Utf8StreamDecoder};
    use crate::error::ToolError;

    #[test]
    fn cursor_pagination_never_skips_undelivered_events_and_empty_push_is_noop() {
        let mut log = EventLog::new();
        assert!(!log.push(StreamKind::Stdout, ""));
        assert_eq!(log.latest_seq(), 0);

        assert!(log.push(StreamKind::Stdout, "aaaa\n"));
        assert!(log.push(StreamKind::Stderr, "bbbb\n"));
        assert!(log.push(StreamKind::Combined, "cccc\n"));
        assert_eq!(log.latest_seq(), 3);

        let p1 = log.read_from(0, 6).unwrap();
        assert_eq!(p1.events.len(), 1);
        assert_eq!(p1.events[0].text, "aaaa\n");
        assert_eq!(p1.next_cursor, 1);
        assert_eq!(p1.latest_cursor, 3);
        assert!(p1.has_more);
        assert!(p1.gap.is_none());

        let p2 = log.read_from(p1.next_cursor, 10).unwrap();
        assert_eq!(p2.events.len(), 2);
        assert_eq!(p2.events[0].text, "bbbb\n");
        assert_eq!(p2.events[1].text, "cccc\n");
        assert_eq!(p2.next_cursor, 3);
        assert!(!p2.has_more);

        assert!(matches!(
            log.read_from(4, 100),
            Err(ToolError::InvalidInput(_))
        ));
    }

    #[test]
    fn ring_eviction_reports_gap_and_readable_range() {
        let mut log = EventLog::with_limits(100, 3);
        for i in 1..=5 {
            log.push(StreamKind::Stdout, &format!("line-{i}\n"));
        }
        assert_eq!(log.latest_seq(), 5);
        let blocked = log.read_from(0, 1).unwrap();
        assert_eq!(blocked.required_bytes, Some("line-3\n".len()));
        assert!(blocked.events.is_empty() && blocked.has_more);
        assert_eq!(blocked.next_cursor, 0);
        let slice = log.read_from(0, 1000).unwrap();
        assert_eq!(blocked.gap, slice.gap);
        assert_eq!(
            slice.gap,
            Some(EventGap {
                missed_from: 1,
                missed_through: 2,
                available_from: 3,
                available_through: 5,
            })
        );
        let seqs: Vec<u64> = slice.events.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![3, 4, 5]);
        assert_eq!(slice.next_cursor, 5);
        assert!(!slice.has_more);

        let caught_up = log.read_from(slice.next_cursor, 1000).unwrap();
        assert!(caught_up.gap.is_none());
        assert!(caught_up.events.is_empty());
    }

    #[test]
    fn utf8_stream_decoder_reassembles_split_multibyte_chars() {
        let mut dec = Utf8StreamDecoder::default();
        let bytes = "hello € world".as_bytes();
        let split = 7; // inside 3-byte '€'
        let part1 = dec.push(&bytes[..split]);
        let part2 = dec.push(&bytes[split..]);
        let tail = dec.finish();
        assert_eq!(format!("{part1}{part2}{tail}"), "hello € world");
    }
}
