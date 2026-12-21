//! Independent scope-bounded idempotency and receipt store for `request_key`.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mcptun_protocol::ToolErrorCode;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

use crate::error::ToolError;
use crate::report::{JobStatus, StepResult};
use crate::report::{Outcome, Report, TestEvidence};

pub const MAX_TERMINAL_RECEIPTS: usize = 512;
pub const DEFAULT_RECEIPT_TTL: Duration = Duration::from_secs(3600);
pub const RECEIPT_SUMMARY_CAP: usize = 8 * 1024;
const DIRECT_FACTS_CAP: usize = 64 * 1024;
pub const MAX_REQUEST_KEY_LEN: usize = 128;

pub fn validate_request_key(key: &str) -> Result<String, ToolError> {
    if key.is_empty() || key.len() > MAX_REQUEST_KEY_LEN {
        return Err(ToolError::InvalidInput(format!(
            "request_key must be 1..={MAX_REQUEST_KEY_LEN} ASCII printable characters"
        )));
    }
    if !key.chars().all(|c| c.is_ascii_graphic()) {
        return Err(ToolError::InvalidInput(
            "request_key must contain only non-whitespace ASCII graphic characters".into(),
        ));
    }
    Ok(key.to_string())
}

pub fn canonical_digest<T: Serialize>(
    tool: &str,
    action: Option<&str>,
    params: &T,
) -> Result<String, ToolError> {
    let value = serde_json::to_value(params)
        .map_err(|e| ToolError::Internal(format!("failed to serialize request digest: {e}")))?;
    // Normalize object keys deterministically via BTreeMap-backed serde_json::Map.
    let canonical = canonicalize_value(json!({
        "tool": tool,
        "action": action,
        "params": value,
    }));
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|e| ToolError::Internal(format!("failed to encode request digest: {e}")))?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn canonicalize_value(v: Value) -> Value {
    match v {
        Value::Array(items) => Value::Array(items.into_iter().map(canonicalize_value).collect()),
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_value(v)))
                .collect();
            entries.sort_by(|(a, _), (b, _)| a.cmp(b));
            let mut ordered = serde_json::Map::new();
            for (k, v) in entries {
                ordered.insert(k, v);
            }
            Value::Object(ordered)
        }
        other => other,
    }
}

fn bounded_text(text: &str, budget: usize) -> String {
    if text.len() <= budget {
        return text.to_owned();
    }
    const MARKER: &str = "\n... [truncated] ...\n";
    let available = budget - MARKER.len();
    let head = text.floor_char_boundary(available / 4);
    let tail = text.ceil_char_boundary(text.len() - (available - head));
    format!("{}{MARKER}{}", &text[..head], &text[tail..])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptOutcome {
    pub status: JobStatus,
    exit_code: Option<i32>,
    signaled: bool,
    evidence: Option<TestEvidence>,
    pub error_code: Option<ToolErrorCode>,
    pub error: Option<String>,
    pub summary: String,
    pub truncated: bool,
    direct_facts: Option<Arc<[u8]>>,
}

impl ReceiptOutcome {
    fn new(status: JobStatus, error: Option<&str>, summary: &str) -> Self {
        // Share a single byte budget. Keep both the original diagnosis and the
        // transcript tail even when either one could fill the entire receipt.
        let cap = RECEIPT_SUMMARY_CAP;
        let error_len = error.map_or(0, str::len);
        let error_budget = cap - summary.len().min(cap / 2);
        let error = error.map(|text| bounded_text(text, error_budget));
        let remaining = cap - error.as_deref().map_or(0, str::len);
        Self {
            status,
            exit_code: None,
            signaled: false,
            evidence: None,
            error_code: None,
            error,
            summary: bounded_text(summary, remaining),
            truncated: error_len + summary.len() > cap,
            direct_facts: None,
        }
    }

    fn failed(err: &ToolError) -> Self {
        Self {
            error_code: Some(err.error_code()),
            ..Self::new(JobStatus::Failed, Some(&err.raw_message()), "")
        }
    }

    pub fn direct_facts(&self) -> Option<serde_json::Map<String, Value>> {
        self.direct_facts.as_deref().map(|bytes| {
            serde_json::from_slice(bytes).expect("receipt contains serialized report facts")
        })
    }
}

#[derive(Debug, Clone)]
pub struct ReceiptTerminal {
    pub seq: u64,
    pub tool: String,
    pub action: Option<String>,
    pub digest: String,
    pub job_id: Option<String>,
    pub session_id: Option<String>,
    pub worktree_id: Option<String>,
    pub outcome: ReceiptOutcome,
    pub finished_at: Instant,
}

impl ReceiptTerminal {
    pub fn replay_report(self) -> Result<Report, ToolError> {
        if let Some(facts) = self.outcome.direct_facts() {
            let mut report = Report::from(self.outcome.summary);
            report.facts = facts;
            if self.outcome.truncated {
                report.facts.insert("truncated".into(), true.into());
            }
            if self.outcome.status != JobStatus::Ok {
                report.outcome = Outcome::Error {
                    error: report.text.lines().next().unwrap_or_default().to_owned(),
                    error_code: self.outcome.error_code,
                    exit_code: None,
                };
            }
            return Ok(report);
        }
        let job_id = self.job_id.clone();
        let session_id = self.session_id.clone();
        let worktree_id = self.worktree_id.clone();
        let status = self.outcome.status;
        let exit_code = self.outcome.exit_code;
        let evidence = self.outcome.evidence;
        let signaled = self.outcome.signaled;
        let mut report = match self.replay() {
            Ok(text) => Report::from(text),
            Err(err) if job_id.is_some() => {
                Report::execution(err.to_string(), err.into(), None, None)
            }
            Err(err) => return Err(err),
        };
        if let Some(id) = session_id {
            report.facts.insert("session_id".into(), id.into());
        }
        if let Some(id) = worktree_id {
            report.facts.insert("worktree_id".into(), id.into());
        }
        if let Some(id) = job_id {
            report = report.submission(&id, status);
            if let Some(code) = exit_code {
                report.facts.insert("exit_code".into(), code.into());
            }
            if signaled {
                report.facts.insert("status".into(), "signaled".into());
            }
            report.evidence = evidence;
        }
        Ok(report)
    }

    pub fn replay(self) -> Result<String, ToolError> {
        let outcome = self.outcome;
        if let Some(code) = outcome.error_code {
            return Err(ToolError::from_code_and_message(
                code,
                outcome.error.unwrap_or(outcome.summary),
            ));
        }
        if let Some(id) = self.job_id
            && (outcome.summary.is_empty() || outcome.truncated || outcome.status != JobStatus::Ok)
        {
            let mut text = format!("# job {id} ({})", outcome.status.as_str());
            if outcome.truncated {
                text.push_str(" truncated=true");
            }
            if let Some(error) = outcome.error {
                text.push_str(&format!("\nerror: {error}"));
            }
            if !outcome.summary.is_empty() {
                text.push('\n');
                text.push_str(&outcome.summary);
            }
            return Ok(text);
        }
        Ok(outcome.summary)
    }
}

#[derive(Debug)]
enum ReceiptEntry {
    InFlight {
        tool: String,
        action: Option<String>,
        digest: String,
        job_id: Option<String>,
        session_id: Option<String>,
        worktree_id: Option<String>,
        notify: Arc<Notify>,
    },
    Terminal(ReceiptTerminal),
}

impl ReceiptEntry {
    fn digest(&self) -> &str {
        match self {
            Self::InFlight { digest, .. } | Self::Terminal(ReceiptTerminal { digest, .. }) => {
                digest
            }
        }
    }
}

#[derive(Debug, Default)]
struct ReceiptTable {
    entries: HashMap<String, ReceiptEntry>,
    terminal_order: VecDeque<(u64, String)>,
    next_seq: u64,
}

#[derive(Debug)]
pub struct ReceiptStore {
    scope_id: String,
    max_terminal: usize,
    ttl: Duration,
    table: Mutex<ReceiptTable>,
}

impl ReceiptStore {
    #[must_use]
    pub fn new(scope_id: String) -> Self {
        Self::with_limits(scope_id, MAX_TERMINAL_RECEIPTS, DEFAULT_RECEIPT_TTL)
    }

    #[must_use]
    pub fn with_limits(scope_id: String, max_terminal: usize, ttl: Duration) -> Self {
        Self {
            scope_id,
            max_terminal: max_terminal.max(1),
            ttl,
            table: Mutex::new(ReceiptTable::default()),
        }
    }

    #[must_use]
    pub fn scope_id(&self) -> &str {
        &self.scope_id
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ReceiptTable> {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn evict_terminal_locked(&self, table: &mut ReceiptTable, now: Instant) {
        // Only terminal entries can be evicted; active in-flight records remain pinned.
        while let Some((seq, key)) = table.terminal_order.front().cloned() {
            let expired = match table.entries.get(&key) {
                Some(ReceiptEntry::Terminal(term)) if term.seq == seq => {
                    now.saturating_duration_since(term.finished_at) >= self.ttl
                }
                _ => true,
            };
            if expired {
                table.terminal_order.pop_front();
                if matches!(
                    table.entries.get(&key),
                    Some(ReceiptEntry::Terminal(term)) if term.seq == seq
                ) {
                    table.entries.remove(&key);
                }
            } else {
                break;
            }
        }

        while table.terminal_order.len() > self.max_terminal {
            let Some((seq, key)) = table.terminal_order.pop_front() else {
                break;
            };
            if matches!(
                table.entries.get(&key),
                Some(ReceiptEntry::Terminal(term)) if term.seq == seq
            ) {
                table.entries.remove(&key);
            }
        }
    }

    pub fn lookup_for_recover(&self, key: &str) -> RecoverLookup {
        let now = Instant::now();
        let mut table = self.lock();
        self.evict_terminal_locked(&mut table, now);
        match table.entries.get(key) {
            None => RecoverLookup::Unknown,
            Some(ReceiptEntry::InFlight {
                tool,
                action,
                job_id,
                session_id,
                worktree_id,
                ..
            }) => RecoverLookup::InFlight {
                tool: tool.clone(),
                action: action.clone(),
                job_id: job_id.clone(),
                session_id: session_id.clone(),
                worktree_id: worktree_id.clone(),
            },
            Some(ReceiptEntry::Terminal(term)) => RecoverLookup::Terminal(term.clone()),
        }
    }

    fn complete_terminal(
        &self,
        key: &str,
        expected_notify: &Arc<Notify>,
        job_id: Option<String>,
        session_id: Option<String>,
        outcome: ReceiptOutcome,
    ) {
        let now = Instant::now();
        let mut table = self.lock();
        let (tool, action, digest, existing_job, existing_sess, worktree_id) =
            match table.entries.get(key) {
                Some(ReceiptEntry::InFlight {
                    tool,
                    action,
                    digest,
                    job_id,
                    session_id,
                    worktree_id,
                    notify,
                }) if Arc::ptr_eq(notify, expected_notify) => (
                    tool.clone(),
                    action.clone(),
                    digest.clone(),
                    job_id.clone(),
                    session_id.clone(),
                    worktree_id.clone(),
                ),
                _ => return,
            };
        table.next_seq += 1;
        let seq = table.next_seq;
        let term = ReceiptTerminal {
            seq,
            tool,
            action,
            digest,
            job_id: job_id.or(existing_job),
            session_id: session_id.or(existing_sess),
            worktree_id,
            outcome,
            finished_at: now,
        };
        table
            .entries
            .insert(key.to_string(), ReceiptEntry::Terminal(term));
        table.terminal_order.push_back((seq, key.to_string()));
        self.evict_terminal_locked(&mut table, now);
        expected_notify.notify_waiters();
    }
}

#[derive(Debug, Clone)]
pub enum RecoverLookup {
    Unknown,
    InFlight {
        tool: String,
        action: Option<String>,
        job_id: Option<String>,
        session_id: Option<String>,
        worktree_id: Option<String>,
    },
    Terminal(ReceiptTerminal),
}

pub enum BeginOutcome {
    Leader(ReceiptLeaderGuard),
    AttachedJob { job_id: String },
    Terminal(Box<ReceiptTerminal>),
}

pub async fn begin_or_wait(
    store: &Arc<ReceiptStore>,
    key: &str,
    tool: &str,
    action: Option<&str>,
    digest: &str,
) -> Result<BeginOutcome, ToolError> {
    loop {
        let notified = {
            let now = Instant::now();
            let mut table = store.lock();
            store.evict_terminal_locked(&mut table, now);
            match table.entries.get(key) {
                None => {
                    let notify = Arc::new(Notify::new());
                    table.entries.insert(
                        key.to_string(),
                        ReceiptEntry::InFlight {
                            tool: tool.to_string(),
                            action: action.map(ToString::to_string),
                            digest: digest.to_string(),
                            job_id: None,
                            session_id: None,
                            worktree_id: None,
                            notify: Arc::clone(&notify),
                        },
                    );
                    return Ok(BeginOutcome::Leader(ReceiptLeaderGuard {
                        store: Arc::clone(store),
                        key: key.to_string(),
                        notify,
                        armed: true,
                    }));
                }
                Some(existing) if existing.digest() != digest => {
                    return Err(ToolError::Conflict(format!(
                        "request_key '{key}' was already used with different parameters"
                    )));
                }
                Some(ReceiptEntry::Terminal(term)) => {
                    return Ok(BeginOutcome::Terminal(Box::new(term.clone())));
                }
                Some(ReceiptEntry::InFlight {
                    job_id: Some(job_id),
                    ..
                }) => {
                    return Ok(BeginOutcome::AttachedJob {
                        job_id: job_id.clone(),
                    });
                }
                Some(ReceiptEntry::InFlight { notify, .. }) => {
                    let mut n = Box::pin(notify.clone().notified_owned());
                    n.as_mut().enable();
                    n
                }
            }
        };
        notified.await;
    }
}

pub async fn wait_for_terminal(
    store: &Arc<ReceiptStore>,
    key: &str,
    job_id: &str,
    timeout: Duration,
) -> Option<ReceiptTerminal> {
    let deadline = Instant::now() + timeout;
    loop {
        let notified = {
            let now = Instant::now();
            let mut table = store.lock();
            store.evict_terminal_locked(&mut table, now);
            match table.entries.get(key) {
                Some(ReceiptEntry::Terminal(term)) if term.job_id.as_deref() == Some(job_id) => {
                    return Some(term.clone());
                }
                Some(ReceiptEntry::InFlight {
                    job_id: Some(id),
                    notify,
                    ..
                }) if id == job_id => {
                    let remaining = deadline.saturating_duration_since(now);
                    if remaining.is_zero() {
                        return None;
                    }
                    let mut n = Box::pin(notify.clone().notified_owned());
                    n.as_mut().enable();
                    (remaining, n)
                }
                _ => return None,
            }
        };
        let _ = tokio::time::timeout(notified.0, notified.1).await;
    }
}

pub struct ReceiptLeaderGuard {
    store: Arc<ReceiptStore>,
    key: String,
    notify: Arc<Notify>,
    armed: bool,
}

impl ReceiptLeaderGuard {
    pub fn complete_direct(mut self, report: &Report) {
        let status = if matches!(report.outcome, Outcome::Ok { .. }) {
            JobStatus::Ok
        } else {
            JobStatus::Failed
        };
        let mut outcome = ReceiptOutcome::new(status, None, &report.text);
        if let Outcome::Error { error_code, .. } = report.outcome {
            outcome.error_code = error_code;
        }
        // Store compact bytes so the per-receipt limit also bounds retained memory.
        let mut facts = serde_json::to_vec(&report.facts).expect("JSON values serialize");
        if facts.len() > DIRECT_FACTS_CAP {
            let mut summary = crate::artifact::conclusion(&report.facts);
            summary.insert("details_truncated".into(), true.into());
            facts = serde_json::to_vec(&summary).expect("JSON values serialize");
            outcome.truncated = true;
        }
        outcome.direct_facts = Some(facts.into());
        self.armed = false;
        self.store
            .complete_terminal(&self.key, &self.notify, None, None, outcome);
    }

    pub fn attach_job(
        mut self,
        job_id: String,
        session_id: Option<String>,
        worktree_id: Option<String>,
    ) -> ReceiptJobHandle {
        self.armed = false;
        {
            let mut table = self.store.lock();
            if let Some(ReceiptEntry::InFlight {
                job_id: slot,
                session_id: sess_slot,
                worktree_id: worktree_slot,
                notify,
                ..
            }) = table.entries.get_mut(&self.key)
                && Arc::ptr_eq(notify, &self.notify)
            {
                *slot = Some(job_id.clone());
                *sess_slot = session_id.clone();
                *worktree_slot = worktree_id;
            }
        }
        self.notify.notify_waiters();
        ReceiptJobHandle {
            store: Arc::clone(&self.store),
            key: self.key.clone(),
            job_id,
            session_id,
            notify: Arc::clone(&self.notify),
            armed: true,
        }
    }

    pub fn complete_ok(mut self, text: &str, session_id: Option<String>) {
        self.armed = false;
        self.store.complete_terminal(
            &self.key,
            &self.notify,
            None,
            session_id,
            ReceiptOutcome::new(JobStatus::Ok, None, text),
        );
    }

    pub fn complete_err(mut self, err: &ToolError) {
        self.armed = false;
        self.store.complete_terminal(
            &self.key,
            &self.notify,
            None,
            None,
            ReceiptOutcome::failed(err),
        );
    }
}

impl Drop for ReceiptLeaderGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let mut table = self.store.lock();
        if matches!(
            table.entries.get(&self.key),
            Some(ReceiptEntry::InFlight { notify, .. }) if Arc::ptr_eq(notify, &self.notify)
        ) {
            table.entries.remove(&self.key);
        }
        self.notify.notify_waiters();
    }
}

pub struct ReceiptJobHandle {
    store: Arc<ReceiptStore>,
    key: String,
    job_id: String,
    session_id: Option<String>,
    notify: Arc<Notify>,
    armed: bool,
}

impl ReceiptJobHandle {
    pub fn finish_job(
        mut self,
        status: JobStatus,
        error: Option<String>,
        summary_text: &str,
        step: Option<&StepResult>,
    ) {
        self.armed = false;
        let mut outcome = ReceiptOutcome::new(status, error.as_deref(), summary_text);
        if let Some(step) = step {
            outcome.exit_code = step.outcome.exit_code();
            outcome.signaled = matches!(step.outcome, Outcome::Signaled);
            outcome.evidence = step.evidence;
        }
        self.store.complete_terminal(
            &self.key,
            &self.notify,
            Some(self.job_id.clone()),
            self.session_id.clone(),
            outcome,
        );
    }

    pub fn finish_err(mut self, err: &ToolError) {
        self.armed = false;
        self.store.complete_terminal(
            &self.key,
            &self.notify,
            Some(self.job_id.clone()),
            self.session_id.clone(),
            ReceiptOutcome::failed(err),
        );
    }
}

impl Drop for ReceiptJobHandle {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        self.store.complete_terminal(
            &self.key,
            &self.notify,
            Some(self.job_id.clone()),
            self.session_id.clone(),
            ReceiptOutcome::failed(&ToolError::Internal(format!(
                "job runner aborted unexpectedly [job={}]",
                self.job_id
            ))),
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::json;

    use super::{
        BeginOutcome, ReceiptOutcome, ReceiptStore, RecoverLookup, begin_or_wait, canonical_digest,
        validate_request_key,
    };
    use crate::error::ToolError;
    use crate::report::JobStatus;

    #[tokio::test]
    async fn oversized_direct_receipt_preserves_rollback_conclusion_and_error_code() {
        let store = Arc::new(ReceiptStore::new("direct".into()));
        let BeginOutcome::Leader(guard) = begin_or_wait(&store, "write", "change_files", None, "d")
            .await
            .unwrap()
        else {
            panic!("missing leader");
        };
        let mut report = crate::report::Report::execution(
            "inspect file".into(),
            ToolError::Conflict("concurrent write".into()).into(),
            None,
            None,
        );
        report
            .facts
            .insert("result".into(), "rollback_incomplete".into());
        report.facts.insert("failed_index".into(), 3.into());
        report
            .facts
            .insert("files".into(), json!(["x".repeat(super::DIRECT_FACTS_CAP)]));
        guard.complete_direct(&report);
        let RecoverLookup::Terminal(term) = store.lookup_for_recover("write") else {
            panic!("missing receipt")
        };
        let replay = term.replay_report().unwrap();
        assert_eq!(replay.facts["result"], "rollback_incomplete");
        assert_eq!(replay.facts["failed_index"], 3);
        assert_eq!(replay.facts["details_truncated"], true);
        assert!(!replay.facts.contains_key("files"));
        assert!(matches!(
            replay.outcome,
            crate::report::Outcome::Error {
                error_code: Some(mcptun_protocol::ToolErrorCode::Conflict),
                ..
            }
        ));
    }

    #[test]
    fn receipt_text_shares_one_utf8_budget_including_truncation_markers() {
        let cap = super::RECEIPT_SUMMARY_CAP;
        let long = "\u{754c}".repeat(cap);
        for (error, summary) in [
            ("", long.as_str()),
            (long.as_str(), ""),
            (long.as_str(), "a"),
            (long.as_str(), long.as_str()),
        ] {
            let outcome = ReceiptOutcome::new(JobStatus::Failed, Some(error), summary);
            let error_text = outcome.error.unwrap();
            assert!(outcome.truncated);
            assert!(error_text.len() + outcome.summary.len() <= cap);
            assert_eq!(error_text.is_empty(), error.is_empty());
            assert_eq!(outcome.summary.is_empty(), summary.is_empty());
            assert!(!error_text.contains('\u{fffd}') && !outcome.summary.contains('\u{fffd}'));
        }
        let exact = ReceiptOutcome::new(JobStatus::Ok, None, &"a".repeat(cap));
        assert!(!exact.truncated);
        assert_eq!(exact.summary.len(), cap);
    }

    #[tokio::test]
    async fn failure_receipts_bound_diagnostics_but_preserve_code_and_job_id() {
        let store = Arc::new(ReceiptStore::new("scope_error".into()));
        for key in ["direct", "job"] {
            let BeginOutcome::Leader(guard) = begin_or_wait(&store, key, "test", None, "digest")
                .await
                .unwrap()
            else {
                panic!("expected leader")
            };
            let err = ToolError::InvalidInput("x".repeat(24_000));
            if key == "job" {
                guard
                    .attach_job("job_x".into(), None, None)
                    .finish_err(&err.with_job_id("job_x"));
            } else {
                guard.complete_err(&err);
            }
            let RecoverLookup::Terminal(term) = store.lookup_for_recover(key) else {
                panic!("missing receipt");
            };
            assert!(term.outcome.truncated);
            let ToolError::InvalidInput(message) = term.replay().unwrap_err() else {
                panic!("error code changed");
            };
            assert!(message.len() <= super::RECEIPT_SUMMARY_CAP);
            assert!(message.contains("[truncated]"));
            assert_eq!(message.ends_with("[job=job_x]"), key == "job");
        }
    }

    #[test]
    fn validates_keys_and_canonicalizes_digest_key_order() {
        assert!(validate_request_key("").is_err());
        assert!(validate_request_key("bad key").is_err());
        assert!(validate_request_key("bad\nkey").is_err());
        assert!(validate_request_key(&"x".repeat(129)).is_err());
        assert_eq!(validate_request_key("req-1_ok").unwrap(), "req-1_ok");

        let d1 = canonical_digest(
            "change_files",
            None,
            &json!({"writes":[{"content":"b","path":"a"}],"dry_run":false}),
        )
        .unwrap();
        let d2 = canonical_digest(
            "change_files",
            None,
            &json!({"dry_run":false,"writes":[{"path":"a","content":"b"}]}),
        )
        .unwrap();
        assert_eq!(d1, d2);
    }

    #[tokio::test]
    async fn active_receipt_is_pinned_while_terminal_receipts_evict_by_capacity_and_ttl() {
        let store = Arc::new(ReceiptStore::with_limits(
            "scope_test".into(),
            2,
            Duration::from_millis(80),
        ));
        assert_eq!(store.scope_id(), "scope_test");

        let BeginOutcome::Leader(active_guard) =
            begin_or_wait(&store, "active", "run_command", Some("run"), "d_active")
                .await
                .unwrap()
        else {
            panic!("expected leader");
        };

        // Insert 3 terminal entries with capacity 2: active entry stays pinned; t1 evicts.
        for i in 1..=3 {
            let key = format!("t{i}");
            let BeginOutcome::Leader(g) =
                begin_or_wait(&store, &key, "change_files", None, &format!("d{i}"))
                    .await
                    .unwrap()
            else {
                panic!("expected leader");
            };
            g.complete_ok(&format!("ok-{i}"), None);
        }

        assert!(matches!(
            store.lookup_for_recover("active"),
            RecoverLookup::InFlight { .. }
        ));
        assert!(matches!(
            store.lookup_for_recover("t1"),
            RecoverLookup::Unknown
        ));
        assert!(matches!(
            store.lookup_for_recover("t2"),
            RecoverLookup::Terminal(_)
        ));
        assert!(matches!(
            store.lookup_for_recover("t3"),
            RecoverLookup::Terminal(_)
        ));

        // Conflicting digest rejects immediately without creating or disturbing entries.
        assert!(matches!(
            begin_or_wait(&store, "t3", "change_files", None, "different").await,
            Err(ToolError::Conflict(_))
        ));

        // Attach active job then wait past TTL: active survives until finished, then TTL expires all.
        let handle = active_guard.attach_job("job_active".into(), None, None);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(matches!(
            store.lookup_for_recover("t3"),
            RecoverLookup::Unknown
        ));
        assert!(matches!(
            store.lookup_for_recover("active"),
            RecoverLookup::InFlight {
                job_id: Some(ref jid),
                ..
            } if jid == "job_active"
        ));
        handle.finish_job(JobStatus::Ok, None, "done", None);
        assert!(matches!(
            store.lookup_for_recover("active"),
            RecoverLookup::Terminal(ref t)
                if t.outcome.status == JobStatus::Ok
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(matches!(
            store.lookup_for_recover("active"),
            RecoverLookup::Unknown
        ));
    }

    #[tokio::test]
    async fn dropping_pre_admission_leader_wakes_follower_to_reacquire() {
        let store = Arc::new(ReceiptStore::new("scope_drop".into()));
        let BeginOutcome::Leader(leader) = begin_or_wait(&store, "k", "change_files", None, "d1")
            .await
            .unwrap()
        else {
            panic!("expected leader");
        };

        let store_f = Arc::clone(&store);
        let follower =
            tokio::spawn(
                async move { begin_or_wait(&store_f, "k", "change_files", None, "d1").await },
            );
        tokio::task::yield_now().await;
        drop(leader);

        let outcome = follower.await.unwrap().unwrap();
        assert!(matches!(outcome, BeginOutcome::Leader(_)));
    }
}
