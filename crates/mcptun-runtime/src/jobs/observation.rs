use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WaitMode {
    #[default]
    Any,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WakeOn {
    #[default]
    Done,
    Change,
    Output,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JobTarget {
    /// Job ID from submission or jobs list.
    #[schemars(length(min = 1))]
    pub job_id: String,
    /// Resume after the last delivered next_cursor. Defaults to 0.
    #[serde(default)]
    pub cursor: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeReason {
    Done,
    StatusChanged,
    Output,
    Gap,
    Timeout,
}

impl WakeReason {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::StatusChanged => "status_changed",
            Self::Output => "output",
            Self::Gap => "gap",
            Self::Timeout => "timeout",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedJob {
    pub job_id: String,
    pub status: JobStatus,
    pub elapsed_ms: Option<u64>,
    pub session_id: Option<String>,
    pub worktree_id: Option<String>,
    pub truncated: bool,
    pub delivery: JobDelivery,
    pub next_cursor: u64,
    pub latest_cursor: u64,
    pub has_more: bool,
    pub required_bytes: Option<usize>,
    pub gap: Option<EventGap>,
    pub events: Vec<JobEvent>,
    pub outcome: Option<Outcome>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub wake: Option<(WakeReason, WaitMode)>,
    pub jobs: Vec<ObservedJob>,
}

pub struct WaitCondition {
    pub mode: WaitMode,
    pub wake_on: WakeOn,
    pub wait_ms: u64,
}

struct TargetState {
    job: Arc<Mutex<Job>>,
    cursor: u64,
    initial_status: JobStatus,
}

pub async fn observe(
    jobs: &JobRegistry,
    targets: Vec<JobTarget>,
    max_bytes: Option<usize>,
    wait: Option<WaitCondition>,
) -> Result<Observation, ToolError> {
    if !(1..=32).contains(&targets.len()) {
        return Err(ToolError::InvalidInput(
            "targets must contain 1 to 32 distinct jobs".into(),
        ));
    }
    let mut budget = max_bytes.unwrap_or(DEFAULT_WAIT_MAX_BYTES);
    if !(1..=MAX_WAIT_MAX_BYTES).contains(&budget) {
        return Err(ToolError::InvalidInput(format!(
            "max_bytes must be 1..={MAX_WAIT_MAX_BYTES}"
        )));
    }
    let mut seen = HashSet::with_capacity(targets.len());
    let mut items = Vec::with_capacity(targets.len());
    for (index, t) in targets.iter().enumerate() {
        if !seen.insert(t.job_id.as_str()) {
            return Err(ToolError::InvalidInput(format!(
                "targets[{index}] repeats job_id '{}'; include each job only once",
                t.job_id
            )));
        }
        let job = lookup(jobs, &t.job_id)?;
        let initial_status = {
            let j = job
                .lock()
                .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
            let latest = j.events.latest_seq();
            if t.cursor > latest {
                return Err(ToolError::InvalidInput(format!(
                    "targets[{index}].cursor {} exceeds latest event sequence {latest} for job '{}'",
                    t.cursor, t.job_id
                )));
            }
            j.status
        };
        items.push(TargetState {
            job,
            cursor: t.cursor,
            initial_status,
        });
    }

    let wake = match wait {
        Some(condition) => Some((wait_for_targets(&items, &condition).await?, condition.mode)),
        None => None,
    };
    let mut observed = Vec::with_capacity(items.len());
    for item in items {
        let job = item
            .job
            .lock()
            .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
        observed.push(observe_job(&job, item.cursor, &mut budget)?);
    }
    Ok(Observation {
        wake,
        jobs: observed,
    })
}

pub(super) async fn wait_until_done(job: &Arc<Mutex<Job>>, wait_ms: u64) -> Result<(), ToolError> {
    let target = TargetState {
        job: job.clone(),
        cursor: 0,
        initial_status: JobStatus::Cancelling,
    };
    let condition = WaitCondition {
        mode: WaitMode::Any,
        wake_on: WakeOn::Done,
        wait_ms,
    };
    wait_for_targets(&[target], &condition).await?;
    Ok(())
}

async fn wait_for_targets(
    items: &[TargetState],
    condition: &WaitCondition,
) -> Result<WakeReason, ToolError> {
    let WaitCondition {
        mode,
        wake_on,
        wait_ms,
    } = *condition;
    if !(1..=WAIT_MAX_MS).contains(&wait_ms) {
        return Err(ToolError::InvalidInput(format!(
            "wait_ms must be 0..={WAIT_MAX_MS}"
        )));
    }
    let deadline = Instant::now() + Duration::from_millis(wait_ms);
    let reason = loop {
        // Subscribe under each job lock before rechecking predicates so no completion or event races past.
        let mut waiters = Vec::with_capacity(items.len());
        let mut satisfied = 0usize;
        let mut saw_gap = false;
        let mut saw_done = false;
        let mut saw_status = false;
        let mut saw_output = false;

        for item in items {
            let j = item
                .job
                .lock()
                .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
            let mut n = Box::pin(j.notify.clone().notified_owned());
            n.as_mut().enable();
            waiters.push(n);

            let has_gap = j.events.has_gap(item.cursor);
            let done = j.status.is_done();
            let status_changed = j.status != item.initial_status;
            let has_output = j.events.has_output_after(item.cursor);
            let has_event = j.events.has_event_after(item.cursor);

            let trig = match wake_on {
                WakeOn::Done => done,
                WakeOn::Change => done || status_changed || has_event,
                WakeOn::Output => done || has_output,
            };
            if trig {
                satisfied += 1;
                if has_gap {
                    saw_gap = true;
                }
                if done {
                    saw_done = true;
                }
                if status_changed {
                    saw_status = true;
                }
                if has_output {
                    saw_output = true;
                }
            }
        }

        let wake = match mode {
            WaitMode::Any => satisfied > 0,
            WaitMode::All => satisfied == items.len(),
        };
        if wake {
            break if wake_on == WakeOn::Done {
                WakeReason::Done
            } else if saw_gap {
                WakeReason::Gap
            } else if saw_done {
                WakeReason::Done
            } else if saw_status {
                WakeReason::StatusChanged
            } else if saw_output {
                WakeReason::Output
            } else {
                WakeReason::StatusChanged
            };
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break WakeReason::Timeout;
        }
        let any_notified = poll_fn(|cx| {
            for waiter in &mut waiters {
                if waiter.as_mut().poll(cx).is_ready() {
                    return std::task::Poll::Ready(());
                }
            }
            std::task::Poll::Pending
        });
        if tokio::time::timeout(remaining, any_notified).await.is_err() {
            break WakeReason::Timeout;
        }
    };

    Ok(reason)
}

fn observe_job(j: &Job, cursor: u64, budget: &mut usize) -> Result<ObservedJob, ToolError> {
    let slice = j.events.read_from(cursor, *budget)?;
    *budget -= slice.events.iter().map(|e| e.bytes).sum::<usize>();
    Ok(ObservedJob {
        job_id: j.id.clone(),
        status: j.status,
        elapsed_ms: j.finished_ms.map(|end| end.saturating_sub(j.created_ms)),
        session_id: j.session_id.clone(),
        worktree_id: j.worktree_id.clone(),
        truncated: j.source_truncated || j.output.is_truncated(),
        delivery: j.delivery.clone(),
        next_cursor: slice.next_cursor,
        latest_cursor: slice.latest_cursor,
        has_more: slice.has_more,
        required_bytes: slice.required_bytes,
        gap: slice.gap,
        events: slice.events,
        outcome: j.outcome.clone(),
        error: j.error.clone(),
    })
}
