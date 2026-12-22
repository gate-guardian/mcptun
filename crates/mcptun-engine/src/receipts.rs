//! Workspace-specific writer ownership for idempotent direct mutations.

use std::sync::Arc;

use crate::ToolError;
use mcptun_runtime::context::ExecutionContext;
use mcptun_runtime::receipts::BeginOutcome;
use mcptun_runtime::report::Report;

/// Direct writes have no job runner. Once accepted, the worker owns the
/// admission permit and receipt until the mutation finishes, even on disconnect.
pub(crate) async fn run_direct(
    engine: &crate::Mount,
    ctx: ExecutionContext,
    receipt: Option<BeginOutcome>,
    operation: impl Future<Output = Result<Report, ToolError>> + Send + 'static,
) -> Result<Report, ToolError> {
    let guard = match receipt {
        None => None,
        Some(BeginOutcome::Leader(guard)) => Some(guard),
        Some(BeginOutcome::Terminal(term)) => return term.replay_report(),
        Some(BeginOutcome::AttachedJob { .. }) => {
            return Err(ToolError::Internal(
                "unexpected job for direct write".into(),
            ));
        }
    };
    let writer = Arc::clone(&engine.lifecycle.writers).read_owned().await;
    engine.check_root_live()?;
    tokio::spawn(async move {
        let _writer = writer;
        let _permit = ctx.admission;
        let result = operation.await;
        if let Some(guard) = guard {
            match &result {
                Ok(out) => guard.complete_direct(out),
                Err(err) => guard.complete_err(err),
            }
        }
        result
    })
    .await
    .map_err(|err| ToolError::Internal(format!("direct write failed: {err}")))?
}
