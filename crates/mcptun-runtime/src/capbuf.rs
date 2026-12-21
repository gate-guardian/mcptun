//! Head+tail bounded byte buffer for command output capture.
//!
//! Keeps the first 25% of capacity as the head and the last 75% as the tail.
//! Head bias mirrors exec semantics: command output is most useful at the
//! start (usage errors, early failures) and at the end (final error, exit
//! context); the middle is the least valuable.

use std::collections::VecDeque;

#[derive(Debug)]
pub struct CappedBuffer {
    head_cap: usize,
    tail_cap: usize,
    head: Vec<u8>,
    tail: VecDeque<u8>,
    /// Total bytes received, including the discarded middle.
    total: usize,
}

impl CappedBuffer {
    #[must_use]
    pub fn new(cap: usize) -> Self {
        let head_cap = cap / 4;
        Self {
            head_cap,
            tail_cap: cap - head_cap,
            head: Vec::new(),
            tail: VecDeque::new(),
            total: 0,
        }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.total += bytes.len();
        let head_room = self.head_cap.saturating_sub(self.head.len());
        if head_room > 0 {
            let take = head_room.min(bytes.len());
            self.head.extend_from_slice(&bytes[..take]);
            if take == bytes.len() {
                return;
            }
            self.push_tail(&bytes[take..]);
        } else {
            self.push_tail(bytes);
        }
    }

    fn push_tail(&mut self, bytes: &[u8]) {
        let keep = &bytes[bytes.len().saturating_sub(self.tail_cap)..];
        let discard = self.tail.len().saturating_sub(self.tail_cap - keep.len());
        self.tail.drain(..discard);
        self.tail.extend(keep.iter().copied());
    }

    /// Reduce a capture to the inline budget, keeping the original dropped-byte count.
    pub fn shrink_limit(&mut self, cap: usize) {
        if cap >= self.head_cap + self.tail_cap {
            return;
        }
        let mut smaller = Self::new(cap);
        smaller.push(&self.head);
        let (a, b) = self.tail.as_slices();
        smaller.push(a);
        smaller.push(b);
        smaller.total = self.total;
        *self = smaller;
    }

    /// Bytes dropped from the middle of the stream.
    #[must_use]
    pub fn dropped(&self) -> usize {
        self.total.saturating_sub(self.head.len() + self.tail.len())
    }

    #[must_use]
    pub fn is_truncated(&self) -> bool {
        self.dropped() > 0
    }

    /// Render as head + truncation marker + tail. The marker lands on its own
    /// line so models can tell the two halves apart without a byte count.
    #[must_use]
    pub fn render(&self) -> Vec<u8> {
        if !self.is_truncated() {
            return self.render_plain();
        }
        let mut out = Vec::with_capacity(self.head.len() + self.tail.len() + 64);
        out.extend_from_slice(&self.head);
        if !self.head.ends_with(b"\n") && !self.head.is_empty() {
            out.push(b'\n');
        }
        out.extend_from_slice(format!("... [{} bytes truncated] ...\n", self.dropped()).as_bytes());
        out.extend(self.tail.iter().copied());
        out
    }

    /// Render without the truncation marker (plain head+tail concatenation).
    #[must_use]
    pub fn render_plain(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.head.len() + self.tail.len());
        out.extend_from_slice(&self.head);
        out.extend(self.tail.iter().copied());
        out
    }

    /// Decode as lossy UTF-8 with marker.
    #[must_use]
    pub fn render_string(&self) -> String {
        String::from_utf8_lossy(&self.render()).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::CappedBuffer;

    #[test]
    fn under_cap_is_passthrough() {
        for len in [0, 5, 25, 26, 99, 100] {
            let bytes = (0..len).collect::<Vec<u8>>();
            for chunk_size in [1, 23, 100] {
                let mut b = CappedBuffer::new(100);
                for chunk in bytes.chunks(chunk_size) {
                    b.push(chunk);
                }
                assert_eq!(b.render(), bytes);
                assert!(!b.is_truncated());
                assert_eq!(b.dropped(), 0);
            }
        }
    }

    #[test]
    fn overflow_keeps_head_and_tail() {
        let mut b = CappedBuffer::new(100); // head 25, tail 75
        let body: Vec<u8> = (0..200u32).map(|i| (i % 256) as u8).collect();
        b.push(&body);
        let rendered = b.render_plain();
        assert_eq!(&rendered[..25], &body[..25]);
        assert_eq!(&rendered[25..], &body[125..]);
        assert_eq!(b.dropped(), 100);
    }

    #[test]
    fn shrinking_after_overflow_matches_direct_capture() {
        let mut large = CappedBuffer::new(100);
        let mut small = CappedBuffer::new(20);
        for n in 0..200u8 {
            large.push(&[n]);
            small.push(&[n]);
        }
        large.shrink_limit(20);
        assert_eq!(large.render(), small.render());
    }

    #[test]
    fn marker_is_on_own_line() {
        let mut b = CappedBuffer::new(100);
        b.push(&vec![b'x'; 300]);
        let rendered = b.render();
        let s = String::from_utf8(rendered).unwrap();
        assert!(s.contains("\n... [200 bytes truncated] ...\n"));
    }
}
