//! The public catalog never contains names supplied by an upstream server.

use std::sync::Arc;
use std::time::Duration;

use mcptun_protocol::{ToolOutcome, encoded_size};
use mcptun_runtime::context::ExecutionContext;
use mcptun_runtime::report::Report;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::registry::{
    JobVerification, ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry,
};
use crate::runtime::jobs::{self, JobSubmission, SingleAdmission, SingleJobSpec, StepKind};
use crate::{AdmissionClass, ToolError, WorkspaceEngine};

#[derive(Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Args {
    /// List the local authorization scope without launching servers.
    List,
    /// Browse allowed tools. Pass next_offset from the previous page.
    Search {
        server: Option<String>,
        session_id: Option<String>,
        #[serde(default)]
        query: String,
        #[serde(default)]
        offset: usize,
        limit: Option<usize>,
    },
    Describe {
        server: String,
        tool: String,
        session_id: Option<String>,
    },
    Open {
        server: String,
    },
    Close {
        session_id: String,
    },
    Call {
        server: String,
        tool: String,
        #[serde(default)]
        arguments: Map<String, Value>,
        session_id: Option<String>,
        request_key: Option<String>,
        wait_ms: Option<u64>,
        timeout_ms: Option<u64>,
    },
}

pub(crate) fn register(registry: &mut ToolRegistry) {
    let entry = registry.register_async_ctx(
        ToolMeta {
            name: "mcp",
            capability: ToolCapability::Mount,
            allow_in_job: true,
            description: ToolDescription::Static(
                "Use authorized local MCP servers. list shows lifecycle, search discovers tools, describe returns inputSchema. For session servers use open then call with session_id. Close idle sessions. Top-level call creates a job; use jobs.get/wait/cancel."
            ),
            annotations: ToolAnnotations::Static(|| json!({
                "readOnlyHint":false, "destructiveHint":true, "idempotentHint":false, "openWorldHint":true
            })),
        },
        execute, Report::clone,
        |args| (JobVerification::BeforeDispatch, match args {
            Args::List => AdmissionClass::Query,
            Args::Close { .. } => AdmissionClass::Control,
            _ => AdmissionClass::Execute,
        })
    );
    entry.action_classes = &[
        ("list", AdmissionClass::Query),
        ("close", AdmissionClass::Control),
    ];
    entry.finish_on_cancel = true;
    entry.job_identity = |mut raw| {
        if let Args::Call {
            timeout_ms,
            arguments,
            ..
        } = crate::registry::parse_args(raw.clone())?
        {
            let fields = raw.as_object_mut().expect("parsed MCP call");
            fields.remove("wait_ms");
            fields.insert("arguments".into(), Value::Object(arguments));
            fields.insert("timeout_ms".into(), json!(timeout(timeout_ms).as_millis()));
        }
        Ok(raw)
    };
}

fn timeout(ms: Option<u64>) -> Duration {
    Duration::from_millis(
        ms.unwrap_or(jobs::JOB_DEFAULT_TIMEOUT_MS)
            .clamp(100, jobs::JOB_MAX_TIMEOUT_MS),
    )
}

fn object(value: Value) -> Report {
    let mut report = Report::from(value.to_string());
    if let Value::Object(fields) = value {
        report.facts = fields;
    }
    report
}

fn authorize(engine: &WorkspaceEngine, server: &str, tool: &str) -> Result<(), ToolError> {
    if !engine
        .extensions()
        .mcp
        .get(server)
        .is_some_and(|grant| grant.allows(tool))
    {
        return Err(ToolError::PermissionDenied(
            "MCP tool not granted on this mount; use mcp.search".into(),
        ));
    }
    Ok(())
}

async fn execute(
    engine: Arc<WorkspaceEngine>,
    args: Args,
    ctx: ExecutionContext,
) -> Result<Report, ToolError> {
    let Args::Call {
        server,
        tool,
        arguments,
        session_id,
        request_key,
        wait_ms,
        timeout_ms,
    } = args
    else {
        return match args {
            Args::List => Ok(object(engine.upstream.list())),
            Args::Search {
                server,
                session_id,
                query,
                offset,
                limit,
            } => {
                search(
                    &engine,
                    server,
                    session_id,
                    query,
                    offset,
                    limit.unwrap_or(30),
                )
                .await
            }
            Args::Describe {
                server,
                tool,
                session_id,
            } => {
                authorize(&engine, &server, &tool)?;
                let selection = engine
                    .upstream
                    .select(&server, session_id.as_deref(), None)?;
                let entry = selection
                    .catalog(&engine)
                    .await?
                    .into_iter()
                    .find(|t| t.name == tool)
                    .ok_or_else(|| {
                        ToolError::InvalidInput("MCP tool unavailable; use mcp.search".into())
                    })?;
                Ok(object(json!({"server":server,"tool":entry})))
            }
            Args::Open { server } => {
                let id = engine.upstream.open(&engine, &server).await?;
                Ok(object(json!({"server":server,"session_id":id})))
            }
            Args::Close { session_id } => {
                engine.upstream.close(&session_id).await?;
                Ok(object(json!({"session_id":session_id,"closed":true})))
            }
            Args::Call { .. } => unreachable!(),
        };
    };
    authorize(&engine, &server, &tool)?;
    let duration = timeout(timeout_ms);
    let arguments = Value::Object(arguments);
    if let Some(job) = ctx.job_id.as_deref() {
        if request_key.is_some() {
            return Err(ToolError::InvalidInput(
                "request_key is only supported on top-level calls".into(),
            ));
        }
        let selection = engine
            .upstream
            .select(&server, session_id.as_deref(), Some(job))?;
        let report = selection
            .invoke(&engine, &ctx.with_timeout(duration), tool, arguments)
            .await?;
        return Ok(retain(&engine, report, true).await);
    }
    let receipt = if let Some(key) = request_key {
        let params = json!({"server":server,"tool":tool,"arguments":arguments,"session_id":session_id,"timeout_ms":duration.as_millis()});
        match jobs::begin_single(&engine, &key, "mcp", "call", &params, wait_ms).await? {
            SingleAdmission::Leader(guard) => Some(guard),
            SingleAdmission::Accepted(snap) => {
                return Ok(super::jobs::snapshot_report(&snap, true));
            }
            SingleAdmission::Replayed(report) => return Ok(report),
        }
    } else {
        None
    };
    let id = jobs::new_job_id();
    let selection = engine
        .upstream
        .select(&server, session_id.as_deref(), Some(&id))?;
    let spec = SingleJobSpec {
        job_id: Some(id),
        session_id: session_id.clone(),
        worktree_id: None,
        kind: StepKind::Tool,
        header: format!("== mcp {server} {tool} =="),
        timeout: duration,
        wait_ms,
        receipt,
        on_queued_abort: selection
            .lease
            .as_ref()
            .map(|l| Box::new(l.release_handle()) as _),
    };
    let result = jobs::submit_single_job(engine.clone(), spec, move |ctx| async move {
        let report = selection.invoke(&engine, &ctx, tool, arguments).await?;
        let report = retain(&engine, report, false).await;
        Ok((report.clone(), report))
    })
    .await?;
    let mut report = match result {
        JobSubmission::Accepted(snap) => super::jobs::snapshot_report(&snap, true),
        JobSubmission::Completed { job_id, mut output } => {
            output.facts.insert("job_id".into(), json!(job_id));
            output.text = format!("# mcp job={job_id}\n{}", output.text);
            output
        }
        JobSubmission::Failed { job_id, error } => Report::failed_job(&job_id, error),
    };
    if let Some(id) = session_id {
        report.facts.insert("session_id".into(), json!(id));
    }
    Ok(report)
}

// Normalize before the foreground/background split, so polling never loses a screenshot.
async fn retain(engine: &WorkspaceEngine, mut report: Report, transcript: bool) -> Report {
    const LIMIT: usize = 64 * 1024;
    let outcome = report.outcome.clone();
    let fitted = if transcript {
        engine
            .artifacts
            .for_transcript(report.into_wire(), LIMIT)
            .await
    } else {
        engine.artifacts.fit(report.into_wire(), LIMIT).await
    };
    let ToolOutcome::Report {
        content,
        mut structured,
        ..
    } = fitted
    else {
        unreachable!()
    };
    structured.remove("status");
    report = outcome.into();
    report.facts = structured;
    for block in content {
        if let mcptun_protocol::ContentBlock::Text { text } = block {
            if !report.text.is_empty() {
                report.text.push('\n');
            }
            report.text.push_str(&text);
        } else {
            report.attachments.push(block);
        }
    }
    report
}

async fn search(
    engine: &WorkspaceEngine,
    server: Option<String>,
    session: Option<String>,
    query: String,
    offset: usize,
    limit: usize,
) -> Result<Report, ToolError> {
    if server.is_none() && session.is_some() {
        return Err(ToolError::InvalidInput("session_id requires server".into()));
    }
    if let Some(name) = &server
        && !engine.extensions().mcp.contains_key(name)
    {
        return Err(ToolError::PermissionDenied(
            "unknown MCP server; use mcp.list".into(),
        ));
    }
    let query = query.to_lowercase();
    let mut entries = Vec::new();
    let mut unavailable = Vec::new();
    let mut seen = 0usize;
    let mut bytes = 0;
    for (name, grant) in &engine.extensions().mcp {
        if server.as_ref().is_some_and(|s| s != name) {
            continue;
        }
        let selection = engine.upstream.select(name, session.as_deref(), None)?;
        let mut tools = match selection.catalog(engine).await {
            Ok(tools) => tools,
            Err(e) if server.is_some() => return Err(e),
            Err(_) => {
                unavailable.push(name);
                continue;
            }
        };
        tools.sort_by(|a, b| a.name.cmp(&b.name));
        for def in tools {
            if !grant.allows(&def.name)
                || (!def.name.to_lowercase().contains(&query)
                    && !def.description.to_lowercase().contains(&query))
            {
                continue;
            }
            seen += 1;
            if seen <= offset {
                continue;
            }
            let entry = json!({"server":name,"tool":def.name,"description":def.description.chars().take(256).collect::<String>()});
            bytes += encoded_size(&entry);
            if entries.len() >= limit.clamp(1, 100) || bytes > 32 * 1024 && !entries.is_empty() {
                return Ok(object(
                    json!({"tools":entries,"next_offset":offset+entries.len(),"unavailable":unavailable}),
                ));
            }
            entries.push(entry);
        }
    }
    Ok(object(json!({"tools":entries,"unavailable":unavailable})))
}
