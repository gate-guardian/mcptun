use super::*;

fn make_emitter(job: &Arc<Mutex<Job>>) -> EventEmitter {
    let job = Arc::clone(job);
    EventEmitter::new(move |stream, text| {
        push_event(&job, stream, text);
    })
}

pub fn new_job_id() -> String {
    format!("job_{}", uuid::Uuid::new_v4().simple())
}

pub enum JobSubmission {
    Accepted(Box<JobSnapshot>),
    Completed { job_id: String, output: Report },
    Failed { job_id: String, error: ToolError },
}

pub struct JobSpec {
    pub cwd: Option<String>,
    pub name: String,
    pub job_id: Option<String>,
    pub session_id: Option<String>,
    pub worktree_id: Option<String>,
    pub header: String,
    pub timeout: Duration,
    pub wait_ms: Option<u64>,
    pub on_queued_abort: Option<Box<dyn FnOnce() + Send>>,
    pub receipt: Option<ReceiptLeaderGuard>,
}

pub async fn submit<F, Fut>(
    host: Arc<impl JobHost>,
    spec: JobSpec,
    task: F,
) -> Result<JobSubmission, ToolError>
where
    F: FnOnce(ExecutionContext) -> Fut + Send + 'static,
    Fut: Future<Output = Result<Report, ToolError>> + Send + 'static,
{
    let wait_ms = spec.wait_ms;
    let header = spec.header;
    let (done_tx, done_rx) = oneshot::channel();
    host.check_live()?;
    let id = spec.job_id.unwrap_or_else(new_job_id);
    let deadline = Instant::now() + spec.timeout;
    let mut events = EventLog::new();
    events.push(StreamKind::System, "status=queued\n");
    let job = Arc::new(Mutex::new(Job {
        cwd: spec
            .cwd
            .map(|path| path.chars().filter(|c| !c.is_control()).take(160).collect()),
        name: spec
            .name
            .chars()
            .filter(|c| !c.is_control())
            .take(80)
            .collect(),
        id: id.clone(),
        admit_seq: 0,
        session_id: spec.session_id.clone(),
        worktree_id: spec.worktree_id.clone(),
        status: JobStatus::Queued,
        cancel: CancelFlag::new(),
        notify: Arc::new(Notify::new()),
        output: transcript(""),
        events,
        outcome: None,
        error: None,
        created_ms: now_ms(),
        finished_ms: None,
        source_truncated: false,
        delivery: Default::default(),
        queued_cleanup: QueuedCleanup(spec.on_queued_abort),
    }));
    let runner_guard = host.registry().admit(id.clone(), Arc::clone(&job))?;
    let receipt_handle: Option<ReceiptJobHandle> = spec
        .receipt
        .map(|guard| guard.attach_job(id.clone(), spec.session_id, spec.worktree_id));
    runner_guard.persist(&job);

    let job_bg = Arc::clone(&job);
    let owner = Arc::clone(&host);
    tokio::spawn(async move {
        let host = owner;
        let cancel = job_bg.lock().unwrap().cancel.clone();

        // Queue time counts against the job deadline, not the foreground wait budget.
        let permit = tokio::select! {
            biased;
            _ = cancel.notified() => None,
            _ = tokio::time::sleep_until(deadline.into()) => None,
            res = host.registry().slots.acquire() => res.ok(),
        };

        let queued_abort = {
            let mut j = job_bg.lock().unwrap();
            if permit.is_none() || j.cancel.is_cancelled() || Instant::now() >= deadline {
                if !j.status.is_done() {
                    let (status, message) = if j.cancel.is_cancelled() {
                        (JobStatus::Cancelled, "job cancelled while queued")
                    } else {
                        (JobStatus::Timeout, "job exceeded its deadline while queued")
                    };
                    j.status = status;
                    j.error = Some(message.into());
                    j.finished_ms = Some(now_ms());
                    j.events.push(
                        StreamKind::System,
                        &format!("status={} ({message})\n", status.as_str()),
                    );
                }
                let cleanup = j.queued_cleanup.0.take();
                let term = (j.status, j.error.clone());
                Some((cleanup, term))
            } else {
                j.queued_cleanup.0 = None;
                j.status = JobStatus::Running;
                j.events.push(StreamKind::System, "status=running\n");
                None
            }
        };
        if let Some((cleanup, (q_status, q_error))) = queued_abort {
            if let Some(cleanup) = cleanup {
                cleanup();
            }
            drop(task);
            runner_guard.persist(&job_bg);
            drop(runner_guard);
            let root_replaced = host.invalidated();
            if root_replaced {
                host.drain_invalidated().await;
            }
            if let Some(handle) = receipt_handle {
                if root_replaced {
                    let err = ToolError::Conflict(
                        "workspace root was replaced; re-register workspace".into(),
                    )
                    .with_job_id(&id);
                    handle.finish_err(&err);
                } else {
                    handle.finish_job(q_status, q_error, "", None);
                }
            }
            if root_replaced {
                let _ = done_tx.send(Err(ToolError::Conflict(
                    "workspace root was replaced; re-register workspace".into(),
                )));
            }
            notify(&job_bg);
            return;
        }
        {
            let mut job = job_bg.lock().unwrap();
            job.output = transcript(&header);
            job.events.push(StreamKind::System, &format!("{header}\n"));
        }
        notify(&job_bg);
        let emitter = make_emitter(&job_bg);
        let ctx = ExecutionContext::for_job(id.clone(), cancel, deadline)
            .with_output_emitter(emitter.clone());
        let result = match host.check_live() {
            Ok(()) => task(ctx).await,
            Err(err) => Err(err),
        };
        let result = if host.invalidated() {
            Err(ToolError::Conflict(
                "workspace root was replaced; re-register workspace".into(),
            ))
        } else {
            result
        };
        // Publish output, typed outcome and final status in the same critical section.
        let response = {
            let mut job = job_bg.lock().unwrap();
            let response = match result {
                Ok(mut report) => {
                    if !emitter.has_streamed_output() {
                        let body = report
                            .text
                            .strip_prefix(&header)
                            .and_then(|text| text.strip_prefix('\n'))
                            .unwrap_or(&report.text);
                        job.events.push(StreamKind::Combined, body);
                    }
                    job.output = transcript(&report.text);
                    job.source_truncated =
                        report.facts.get("truncated").and_then(|v| v.as_bool()) == Some(true);
                    job.status = report.outcome.job_status();
                    job.error = match &report.outcome {
                        Outcome::Cancelled => Some("job cancelled".into()),
                        Outcome::Timeout if Instant::now() >= deadline => {
                            Some("job exceeded its deadline".into())
                        }
                        Outcome::Unknown { error } => Some(error.clone()),
                        _ => None,
                    };
                    job.outcome = Some(report.outcome.clone());
                    // Detached callers only need the retained delivery.
                    job.delivery = if done_tx.is_closed() {
                        JobDelivery {
                            facts: std::mem::take(&mut report.facts),
                            blocks: std::mem::take(&mut report.attachments),
                        }
                    } else {
                        JobDelivery {
                            facts: report.facts.clone(),
                            blocks: report.attachments.clone(),
                        }
                    };
                    Ok(report)
                }
                Err(err) => {
                    let message = err.to_string();
                    job.output = transcript(&message);
                    job.status = JobStatus::Failed;
                    job.error = Some(message);
                    job.outcome = Some(Outcome::from(ToolError::from_error_ref(&err)));
                    Err(err)
                }
            };
            job.finished_ms = Some(now_ms());
            let detail = job
                .error
                .as_deref()
                .filter(|e| *e != "job cancelled")
                .map(|e| format!(" ({e})"))
                .unwrap_or_default();
            let status = job.status.as_str();
            job.events
                .push(StreamKind::System, &format!("status={status}{detail}\n"));
            response
        };
        drop(permit);
        runner_guard.persist(&job_bg);
        drop(runner_guard);
        if host.invalidated() {
            host.drain_invalidated().await;
        }
        if let Some(handle) = receipt_handle {
            match &response {
                Err(err) => handle.finish_err(&ToolError::from_error_ref(err).with_job_id(&id)),
                Ok(_) => {
                    let job = job_bg.lock().unwrap();
                    handle.finish_job(
                        job.status,
                        job.error.clone(),
                        &job.output.render_string(),
                        job.outcome.as_ref(),
                    );
                }
            }
        }
        let _ = done_tx.send(response);
        notify(&job_bg);
    });

    let id = job.lock().unwrap().id.clone();
    if wait_ms == Some(0) {
        return Ok(JobSubmission::Accepted(Box::new(snapshot(&job)?)));
    }
    let Some(_wait_permit) = host.quotas().try_acquire_wait() else {
        return Ok(JobSubmission::Accepted(Box::new(snapshot(&job)?)));
    };
    let wait_dur = Duration::from_millis(wait_ms.unwrap_or(WAIT_DEFAULT_MS).min(WAIT_MAX_MS));
    match tokio::time::timeout(wait_dur, done_rx).await {
        Ok(Ok(Ok(output))) => Ok(JobSubmission::Completed { job_id: id, output }),
        Ok(Ok(Err(error))) => Ok(JobSubmission::Failed { job_id: id, error }),
        Ok(Err(_)) | Err(_) => Ok(JobSubmission::Accepted(Box::new(snapshot(&job)?))),
    }
}
