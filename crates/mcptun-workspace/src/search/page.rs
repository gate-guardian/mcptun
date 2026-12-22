//! A hit belongs to its least represented matching pattern. Rank by that
//! pattern's occurrence number, then restore walk order for the selected page.
use super::*;
use sha2::{Digest, Sha256};
use std::collections::BinaryHeap;

#[derive(Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct Row {
    rank: usize,
    order: usize,
    owner: usize,
    pub text: String,
    counts: Vec<(usize, u64)>,
}

pub(super) struct Page {
    key: String,
    after: Vec<usize>,
    seen: Vec<usize>,
    limit: usize,
    order: usize,
    rows: BinaryHeap<Row>,
    more: bool,
}

impl Page {
    pub fn new(args: &SearchArgs, limit: usize) -> Result<Self, WorkspaceError> {
        let query = (
            &args.patterns,
            args.mode,
            args.case_sensitive,
            args.output,
            &args.paths,
            &args.globs,
            args.context_lines,
        );
        let digest = Sha256::digest(serde_json::to_vec(&query).expect("serializable search"));
        let key = hex::encode(&digest[..8]);
        let n = args.patterns.len();
        let mut after = vec![0; n];
        if let Some(token) = &args.after {
            let invalid = || {
                WorkspaceError::InvalidInput("invalid search cursor for these arguments; pass next unchanged or restart the search".into())
            };
            let (id, counts) = token.split_once(':').ok_or_else(invalid)?;
            if id != key || counts.split(',').count() != n {
                return Err(invalid());
            }
            for (slot, count) in after.iter_mut().zip(counts.split(',')) {
                *slot = count.parse().map_err(|_| invalid())?;
            }
        }
        Ok(Self {
            key,
            after,
            seen: vec![0; n],
            limit,
            order: 0,
            rows: BinaryHeap::new(),
            more: false,
        })
    }

    pub fn candidate(&mut self, counts: impl Iterator<Item = (usize, u64)> + Clone) -> Option<Row> {
        let owner = counts
            .clone()
            .map(|(id, _)| id)
            .min_by_key(|&id| self.seen[id])?;
        self.seen[owner] += 1;
        let rank = self.seen[owner];
        if rank <= self.after[owner] {
            return None;
        }
        self.order += 1;
        if self.rows.len() == self.limit {
            self.more = true;
            if self.rows.peek().is_some_and(|row| row.rank <= rank) {
                return None;
            }
            self.rows.pop();
        }
        Some(Row {
            rank,
            order: self.order,
            owner,
            text: String::new(),
            counts: counts.collect(),
        })
    }

    pub fn push(&mut self, row: Row) {
        self.rows.push(row);
    }

    pub fn full(&self) -> bool {
        self.more
            && self
                .rows
                .peek()
                .is_some_and(|last| self.seen.iter().all(|&n| n >= last.rank))
    }

    pub fn finish(mut self, out: &mut SearchOutput) -> Result<(), WorkspaceError> {
        let mut remaining = MAX_OUTPUT_BYTES - COVERAGE_HEADER_BYTES - 1024 - 21 * self.seen.len();
        let mut selected = Vec::new();
        for row in self.rows.into_sorted_vec() {
            if row.text.len() > remaining {
                if selected.is_empty() {
                    return Err(WorkspaceError::InvalidInput(
                        "search row too large; reduce context_lines".into(),
                    ));
                }
                self.more = true;
                break;
            }
            remaining -= row.text.len();
            self.after[row.owner] += 1;
            for (id, count) in &row.counts {
                out.pattern_counts[*id] += count;
            }
            selected.push(row);
        }
        selected.sort_by_key(|r| r.order);
        out.results = selected.len();
        for row in selected {
            let text = if out.body.is_empty() && row.text.starts_with("\n--\n") {
                &row.text[3..]
            } else {
                &row.text
            };
            out.body.push_str(text);
        }
        out.truncated = self.more;
        if self.more {
            let counts = self
                .after
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(",");
            out.next_after = Some(format!("{}:{counts}", self.key));
        }
        Ok(())
    }
}
