use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverReport {
    pub direct_facts: Option<serde_json::Map<String, serde_json::Value>>,
    pub request_key: String,
    pub status: JobStatus,
    pub tool: Option<String>,
    pub action: Option<String>,
    pub job_id: Option<String>,
    pub session_id: Option<String>,
    pub worktree_id: Option<String>,
    pub latest_cursor: Option<u64>,
    pub error_code: Option<ToolErrorCode>,
    pub error: Option<String>,
    pub summary: Option<String>,
    pub truncated: bool,
    pub history_expired: bool,
}

pub enum Admission {
    Leader(ReceiptLeaderGuard),
    Accepted(JobSnapshot),
    Replayed(Report),
}

/// Reattaching waits on the original receipt, including its error code. It
/// consumes the same wait quota and deadline as a first submission.
pub async fn begin(
    host: &impl JobHost,
    raw_key: &str,
    tool: &str,
    action: &str,
    params: &serde_json::Value,
    wait_ms: Option<u64>,
) -> Result<Admission, ToolError> {
    let key = receipts::validate_request_key(raw_key)?;
    let digest = receipts::canonical_digest(tool, Some(action), params)?;
    match receipts::begin_or_wait(host.receipts(), &key, tool, Some(action), &digest).await? {
        BeginOutcome::Leader(guard) => Ok(Admission::Leader(guard)),
        BeginOutcome::Terminal(term) => replay(host, *term),
        BeginOutcome::AttachedJob { job_id } => {
            let job = lookup(host.registry(), &job_id).ok();
            let wait = wait_ms.unwrap_or(WAIT_DEFAULT_MS).min(WAIT_MAX_MS);
            let permit = (wait > 0)
                .then(|| host.quotas().try_acquire_wait())
                .flatten();
            let timeout = if permit.is_some() {
                Duration::from_millis(wait)
            } else {
                Duration::ZERO
            };
            if let Some(term) =
                receipts::wait_for_terminal(host.receipts(), &key, &job_id, timeout).await
            {
                return replay(host, term);
            }
            let job = job.ok_or_else(|| {
                ToolError::InvalidInput(format!(
                    "history for job '{job_id}' expired; check jobs action=\"recover\""
                ))
            })?;
            snapshot(&job).map(Admission::Accepted)
        }
    }
}

fn replay(host: &impl JobHost, term: receipts::ReceiptTerminal) -> Result<Admission, ToolError> {
    let job = term
        .job_id
        .as_ref()
        .and_then(|id| lookup(host.registry(), id).ok());
    let mut report = term.replay_report()?;
    if let Some(job) = job {
        job.lock().unwrap().delivery.clone().append_to(&mut report);
    } else if report.facts.contains_key("job_id") {
        report.facts.insert("history_expired".into(), true.into());
    }
    Ok(Admission::Replayed(report))
}

pub fn recover(host: &impl JobHost, raw_key: &str) -> Result<RecoverReport, ToolError> {
    host.check_live()?;
    let key = receipts::validate_request_key(raw_key)?;
    let receipt = host.receipts().lookup_for_recover(&key);
    let mut report = RecoverReport {
        request_key: key,
        status: JobStatus::Unknown,
        tool: None,
        action: None,
        job_id: None,
        session_id: None,
        worktree_id: None,
        latest_cursor: None,
        direct_facts: None,
        error_code: None,
        error: None,
        summary: None,
        truncated: false,
        history_expired: false,
    };
    let terminal = matches!(receipt, RecoverLookup::Terminal(_));
    match receipt {
        RecoverLookup::Unknown => return Ok(report),
        RecoverLookup::InFlight {
            tool,
            action,
            job_id,
            session_id,
            worktree_id,
        } => {
            report.tool = Some(tool);
            report.action = action;
            report.job_id = job_id;
            report.session_id = session_id;
            report.worktree_id = worktree_id;
            report.status = JobStatus::Running;
        }
        RecoverLookup::Terminal(term) => {
            report.tool = Some(term.tool);
            report.action = term.action;
            report.job_id = term.job_id;
            report.session_id = term.session_id;
            report.worktree_id = term.worktree_id;
            let outcome = term.outcome;
            report.status = outcome.status;
            report.direct_facts = outcome.direct_facts();
            report.error_code = outcome.error_code;
            report.error = outcome.error;
            report.summary = (!outcome.summary.is_empty()).then_some(outcome.summary);
            report.truncated = outcome.truncated;
        }
    }
    // The receipt outlives retained history. Only live receipts follow job status.
    if let Some(id) = &report.job_id {
        if let Ok(job) = lookup(host.registry(), id) {
            let job = job
                .lock()
                .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
            report.latest_cursor = Some(job.events.latest_seq());
            if !terminal {
                report.status = job.status;
            }
        } else {
            report.history_expired = terminal;
        }
    }
    Ok(report)
}
