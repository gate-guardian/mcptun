use std::sync::Arc;
use std::time::{Duration, Instant};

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
    let ttl = Duration::from_secs(60);
    let store = Arc::new(ReceiptStore::with_limits("scope_test".into(), 2, ttl));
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
    let terminal_done_at = Instant::now();

    assert!(matches!(
        store.lookup_for_recover_at("active", terminal_done_at),
        RecoverLookup::InFlight { .. }
    ));
    assert!(matches!(
        store.lookup_for_recover_at("t1", terminal_done_at),
        RecoverLookup::Unknown
    ));
    assert!(matches!(
        store.lookup_for_recover_at("t2", terminal_done_at),
        RecoverLookup::Terminal(_)
    ));
    assert!(matches!(
        store.lookup_for_recover_at("t3", terminal_done_at),
        RecoverLookup::Terminal(_)
    ));

    // Conflicting digest rejects immediately without creating or disturbing entries.
    assert!(matches!(
        begin_or_wait(&store, "t3", "change_files", None, "different").await,
        Err(ToolError::Conflict(_))
    ));

    // Before TTL: terminal entries stay retained.
    let before_ttl = terminal_done_at + ttl - Duration::from_secs(1);
    assert!(matches!(
        store.lookup_for_recover_at("t3", before_ttl),
        RecoverLookup::Terminal(_)
    ));

    // At/after TTL: terminal entries evict, while in-flight active stays pinned.
    let handle = active_guard.attach_job("job_active".into(), None, None);
    let at_ttl = terminal_done_at + ttl + Duration::from_millis(1);
    assert!(matches!(
        store.lookup_for_recover_at("t3", at_ttl),
        RecoverLookup::Unknown
    ));
    assert!(matches!(
        store.lookup_for_recover_at("active", at_ttl),
        RecoverLookup::InFlight {
            job_id: Some(ref jid),
            ..
        } if jid == "job_active"
    ));

    // TTL for active begins when the job finishes, not when it was admitted.
    handle.finish_job(JobStatus::Ok, None, "done", None);
    let active_done_at = Instant::now();
    assert!(matches!(
        store.lookup_for_recover_at("active", active_done_at + ttl - Duration::from_secs(1)),
        RecoverLookup::Terminal(ref t) if t.outcome.status == JobStatus::Ok
    ));
    assert!(matches!(
        store.lookup_for_recover_at("active", active_done_at + ttl + Duration::from_millis(1)),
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
        tokio::spawn(async move { begin_or_wait(&store_f, "k", "change_files", None, "d1").await });
    tokio::task::yield_now().await;
    drop(leader);

    let outcome = follower.await.unwrap().unwrap();
    assert!(matches!(outcome, BeginOutcome::Leader(_)));
}
