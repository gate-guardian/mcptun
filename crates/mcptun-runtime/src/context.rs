//! Per-execution cancellation and deadline context.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::admission::AdmissionPermit;
use crate::cancel::CancelFlag;
use crate::events::StreamKind;

type EmitFn = Arc<dyn Fn(StreamKind, &str) + Send + Sync>;

#[derive(Clone)]
pub struct EventEmitter {
    emit: EmitFn,
    streamed: Arc<AtomicBool>,
}

impl fmt::Debug for EventEmitter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventEmitter")
            .field("streamed", &self.streamed.load(Ordering::Relaxed))
            .finish()
    }
}

impl EventEmitter {
    pub fn new(emit: impl Fn(StreamKind, &str) + Send + Sync + 'static) -> Self {
        Self {
            emit: Arc::new(emit),
            streamed: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Transient progress does not replace the final report.
    pub fn emit(&self, stream: StreamKind, text: &str) {
        if !text.is_empty() {
            (self.emit)(stream, text);
        }
    }

    /// Deliver part of the report body so completion need not repeat it.
    pub fn emit_output(&self, stream: StreamKind, text: &str) {
        if text.is_empty() {
            return;
        }
        self.streamed.store(true, Ordering::Relaxed);
        (self.emit)(stream, text);
    }

    pub fn has_streamed_output(&self) -> bool {
        self.streamed.load(Ordering::Relaxed)
    }
}

#[derive(Debug)]
pub struct ExecutionContext {
    pub job_id: Option<String>,
    pub cancel: CancelFlag,
    pub deadline: Option<Instant>,
    pub output: Option<EventEmitter>,
    // A top-level writer can outlive its caller. Its quota follows the operation.
    pub admission: Option<AdmissionPermit>,
}

impl ExecutionContext {
    #[must_use]
    pub fn top_level(root_cancel: CancelFlag) -> Self {
        Self {
            job_id: None,
            cancel: root_cancel,
            deadline: None,
            output: None,
            admission: None,
        }
    }

    #[must_use]
    pub fn for_job_step(job_id: String, cancel: CancelFlag, deadline: Instant) -> Self {
        Self {
            job_id: Some(job_id),
            cancel,
            deadline: Some(deadline),
            output: None,
            admission: None,
        }
    }

    #[must_use]
    pub fn with_output_emitter(mut self, emitter: EventEmitter) -> Self {
        self.output = Some(emitter);
        self
    }

    #[must_use]
    pub fn in_job(&self) -> bool {
        self.job_id.is_some()
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }

    #[must_use]
    pub fn with_timeout(&self, requested: Duration) -> Self {
        let step_deadline = Instant::now() + requested;
        let deadline = Some(
            self.deadline
                .map_or(step_deadline, |d| d.min(step_deadline)),
        );
        Self {
            job_id: self.job_id.clone(),
            cancel: self.cancel.clone(),
            deadline,
            output: self.output.clone(),
            admission: None,
        }
    }

    pub async fn sleep_until_deadline(&self) {
        match self.deadline {
            Some(d) => tokio::time::sleep_until(d.into()).await,
            None => std::future::pending::<()>().await,
        }
    }
}
