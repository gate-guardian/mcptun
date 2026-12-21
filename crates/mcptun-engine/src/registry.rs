use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use mcptun_protocol::{AdmissionRules, Capabilities, ToolDefinition};
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::WorkspaceEngine;
use crate::error::ToolError;
use crate::runtime::admission::AdmissionClass;
use crate::runtime::context::ExecutionContext;
use crate::runtime::report::Report;

/// Capability tier a tool requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolCapability {
    Read,
    Exec,
    /// Any mutation tier: edit or delete. Per-change kind is enforced inside the tool.
    Mutate,
    /// Scope-owned content is available to every authorized mount.
    Mount,
}

impl ToolCapability {
    #[must_use]
    pub(crate) fn allowed(self, caps: &Capabilities) -> bool {
        match self {
            Self::Read => caps.read,
            Self::Exec => caps.exec,
            Self::Mutate => caps.edit || caps.delete,
            Self::Mount => true,
        }
    }

    #[must_use]
    pub(crate) fn denied_message(self) -> &'static str {
        match self {
            Self::Read => "read capability disabled",
            Self::Exec => "exec capability disabled (start agent with --allow-exec)",
            Self::Mutate => "workspace is mounted read-only (no edit/delete capability)",
            Self::Mount => "mount unavailable",
        }
    }
}

pub(crate) type ToolFuture =
    Pin<Box<dyn Future<Output = Result<Report, ToolError>> + Send + 'static>>;
type ToolHandler =
    Box<dyn Fn(Arc<WorkspaceEngine>, Value) -> Result<ParsedTool, ToolError> + Send + Sync>;

pub(crate) struct ParsedTool {
    pub verification: JobVerification,
    pub class: AdmissionClass,
    pub start: Box<dyn FnOnce(ExecutionContext) -> ToolFuture + Send>,
}

pub(crate) enum JobVerification {
    BeforeDispatch,
    /// The sandbox or session verifies after acquiring its execution slot or lock.
    AtExecution,
}

pub(crate) struct PreparedTool {
    pub future: ToolFuture,
    pub finish_on_cancel: bool,
}

#[derive(Clone, Copy)]
pub(crate) enum ToolDescription {
    Static(&'static str),
    Dynamic(fn(&Capabilities) -> String),
}

impl ToolDescription {
    fn resolve(self, caps: &Capabilities) -> String {
        match self {
            Self::Static(s) => s.to_string(),
            Self::Dynamic(f) => f(caps),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ToolAnnotations {
    Static(fn() -> Value),
    Dynamic(fn(&Capabilities) -> Value),
}

impl ToolAnnotations {
    fn resolve(self, caps: &Capabilities) -> Value {
        match self {
            Self::Static(f) => f(),
            Self::Dynamic(f) => f(caps),
        }
    }
}

pub(crate) struct ToolMeta {
    pub name: &'static str,
    pub capability: ToolCapability,
    pub allow_in_job: bool,
    pub description: ToolDescription,
    pub annotations: ToolAnnotations,
}

pub(crate) struct ToolEntry {
    capability: ToolCapability,
    allow_in_job: bool,
    definition: ToolDefinition,
    handler: ToolHandler,
    pub finish_on_cancel: bool,
    pub action_classes: &'static [(&'static str, AdmissionClass)],
    pub job_identity: fn(Value) -> Result<Value, ToolError>,
}

impl ToolEntry {
    pub(crate) fn input_schema_mut(&mut self) -> &mut Value {
        &mut self.definition.input_schema
    }

    fn check_job_step_allowed(&self) -> Result<(), ToolError> {
        if !self.allow_in_job {
            return Err(ToolError::InvalidInput(format!(
                "{} cannot be nested; invoke the target tool directly",
                self.definition.name
            )));
        }
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct ToolRegistry {
    capabilities: Capabilities,
    entries: Vec<ToolEntry>,
    by_name: HashMap<&'static str, usize>,
}

impl std::fmt::Debug for ToolRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolRegistry")
            .field("capabilities", &self.capabilities)
            .field("tool_count", &self.entries.len())
            .finish()
    }
}

impl ToolRegistry {
    #[must_use]
    pub(crate) fn new(capabilities: Capabilities) -> Self {
        Self {
            capabilities,
            entries: Vec::new(),
            by_name: HashMap::new(),
        }
    }

    pub(crate) fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    pub(crate) fn register_sync<Args, Output, ExecFn, RenderFn, Rendered>(
        &mut self,
        meta: ToolMeta,
        execute: ExecFn,
        render: RenderFn,
    ) where
        Args: DeserializeOwned + JsonSchema + Send + 'static,
        Output: Send + 'static,
        ExecFn: Fn(&WorkspaceEngine, Args) -> Result<Output, ToolError> + Send + Sync + 'static,
        RenderFn: Fn(&Output) -> Rendered + Send + Sync + 'static,
        Rendered: Into<Report>,
    {
        let execute = Arc::new(execute);
        let render = Arc::new(render);
        let handler =
            move |engine: Arc<WorkspaceEngine>, parsed, ctx: ExecutionContext| -> ToolFuture {
                let execute = Arc::clone(&execute);
                let render = Arc::clone(&render);
                Box::pin(async move {
                    tokio::task::spawn_blocking(move || {
                        let _permit = ctx.admission;
                        execute(&engine, parsed).map(|out| render(&out).into())
                    })
                    .await
                    .map_err(|err| ToolError::Internal(format!("tool worker failed: {err}")))?
                })
            };
        self.insert_entry(
            meta,
            handler,
            |_| (JobVerification::BeforeDispatch, AdmissionClass::Execute),
            true,
        );
    }

    pub(crate) fn register_async<Args, Output, ExecFn, ExecFut, RenderFn, Rendered>(
        &mut self,
        meta: ToolMeta,
        execute: ExecFn,
        render: RenderFn,
        policy: fn(&Args) -> (JobVerification, AdmissionClass),
    ) -> &mut ToolEntry
    where
        Args: DeserializeOwned + JsonSchema + Send + 'static,
        Output: Send + 'static,
        ExecFn: Fn(Arc<WorkspaceEngine>, Args) -> ExecFut + Send + Sync + 'static,
        ExecFut: Future<Output = Result<Output, ToolError>> + Send + 'static,
        RenderFn: Fn(&Output) -> Rendered + Send + Sync + 'static,
        Rendered: Into<Report>,
    {
        let execute = Arc::new(execute);
        let render = Arc::new(render);
        let handler = move |engine, parsed, ctx: ExecutionContext| -> ToolFuture {
            let execute = Arc::clone(&execute);
            let render = Arc::clone(&render);
            Box::pin(async move {
                let _permit = ctx.admission;
                let output = execute(engine, parsed).await?;
                Ok(render(&output).into())
            })
        };
        self.insert_entry(meta, handler, policy, false)
    }

    pub(crate) fn register_async_ctx<Args, Output, ExecFn, ExecFut, RenderFn, Rendered>(
        &mut self,
        meta: ToolMeta,
        execute: ExecFn,
        render: RenderFn,
        policy: fn(&Args) -> (JobVerification, AdmissionClass),
    ) -> &mut ToolEntry
    where
        Args: DeserializeOwned + JsonSchema + Send + 'static,
        Output: Send + 'static,
        ExecFn: Fn(Arc<WorkspaceEngine>, Args, ExecutionContext) -> ExecFut + Send + Sync + 'static,
        ExecFut: Future<Output = Result<Output, ToolError>> + Send + 'static,
        RenderFn: Fn(&Output) -> Rendered + Send + Sync + 'static,
        Rendered: Into<Report>,
    {
        let execute = Arc::new(execute);
        let render = Arc::new(render);
        let handler = move |engine, parsed, ctx: ExecutionContext| -> ToolFuture {
            let execute = Arc::clone(&execute);
            let render = Arc::clone(&render);
            Box::pin(async move {
                let output = execute(engine, parsed, ctx).await?;
                Ok(render(&output).into())
            })
        };
        self.insert_entry(meta, handler, policy, false)
    }

    fn insert_entry<Args: DeserializeOwned + JsonSchema + Send + 'static>(
        &mut self,
        meta: ToolMeta,
        handler: impl Fn(Arc<WorkspaceEngine>, Args, ExecutionContext) -> ToolFuture
        + Send
        + Sync
        + 'static,
        policy: fn(&Args) -> (JobVerification, AdmissionClass),
        finish_on_cancel: bool,
    ) -> &mut ToolEntry {
        assert!(
            !self.by_name.contains_key(meta.name),
            "duplicate tool registration for '{}'",
            meta.name
        );
        let definition = ToolDefinition {
            name: meta.name.to_string(),
            description: meta.description.resolve(&self.capabilities),
            input_schema: input_schema_for::<Args>(),
            annotations: meta.annotations.resolve(&self.capabilities),
            extra: Default::default(),
        };
        let idx = self.entries.len();
        let handler = Arc::new(handler);
        self.entries.push(ToolEntry {
            capability: meta.capability,
            allow_in_job: meta.allow_in_job,
            definition,
            handler: Box::new(move |engine, raw_args| {
                let args = parse_args(raw_args)?;
                let (verification, class) = policy(&args);
                let handler = Arc::clone(&handler);
                Ok(ParsedTool {
                    verification,
                    class,
                    start: Box::new(move |ctx| handler(engine, args, ctx)),
                })
            }),
            finish_on_cancel,
            action_classes: &[],
            job_identity: Ok,
        });
        self.by_name.insert(meta.name, idx);
        &mut self.entries[idx]
    }

    #[must_use]
    pub(crate) fn definitions(&self) -> Vec<ToolDefinition> {
        self.entries
            .iter()
            .filter(|entry| entry.capability.allowed(&self.capabilities))
            .map(|entry| entry.definition.clone())
            .collect()
    }

    #[must_use]
    pub(crate) fn admission_rules(&self) -> AdmissionRules {
        AdmissionRules(
            self.entries
                .iter()
                .filter(|e| {
                    e.capability.allowed(&self.capabilities) && !e.action_classes.is_empty()
                })
                .map(|e| {
                    (
                        e.definition.name.clone(),
                        e.action_classes
                            .iter()
                            .map(|&(name, class)| (name.to_owned(), class))
                            .collect(),
                    )
                })
                .collect(),
        )
    }

    pub(crate) fn check_job_step_allowed(&self, tool: &str) -> Result<(), ToolError> {
        if let Some(&idx) = self.by_name.get(tool) {
            self.entries[idx].check_job_step_allowed()?;
        }
        Ok(())
    }

    pub(crate) fn job_identity(&self, tool: &str, args: &Value) -> Result<Value, ToolError> {
        let Some(&idx) = self.by_name.get(tool) else {
            return Ok(args.clone());
        };
        (self.entries[idx].job_identity)(args.clone())
    }

    pub(crate) fn parse(
        &self,
        engine: &Arc<WorkspaceEngine>,
        tool: &str,
        args: Value,
        in_job: bool,
    ) -> Result<(ParsedTool, bool), ToolError> {
        let Some(&idx) = self.by_name.get(tool) else {
            return Err(ToolError::InvalidInput(format!("unknown tool '{tool}'")));
        };
        let entry = &self.entries[idx];
        if in_job {
            entry.check_job_step_allowed()?;
        }
        if !entry.capability.allowed(&engine.capabilities()) {
            return Err(ToolError::PermissionDenied(
                entry.capability.denied_message().to_string(),
            ));
        }
        Ok((
            (entry.handler)(Arc::clone(engine), args)?,
            entry.finish_on_cancel,
        ))
    }

    pub(crate) async fn prepare(
        &self,
        engine: &Arc<WorkspaceEngine>,
        tool: &str,
        args: Value,
        ctx: ExecutionContext,
    ) -> Result<PreparedTool, ToolError> {
        engine.check_root_live()?;
        let (parsed, finish_on_cancel) = self.parse(engine, tool, args, ctx.in_job())?;
        if ctx.in_job() && matches!(parsed.verification, JobVerification::BeforeDispatch) {
            engine.verify_execution(None).await?;
        }
        Ok(PreparedTool {
            future: (parsed.start)(ctx),
            finish_on_cancel,
        })
    }
}

pub(crate) fn parse_args<Args: DeserializeOwned>(raw_args: Value) -> Result<Args, ToolError> {
    let args = if raw_args.is_null() {
        serde_json::json!({})
    } else {
        raw_args
    };
    serde_path_to_error::deserialize(args).map_err(|e| ToolError::InvalidInput(e.to_string()))
}

/// Inline nested types for clients while preserving the deserialization contract.
pub(crate) fn input_schema_for<T: JsonSchema>() -> Value {
    let mut settings = schemars::generate::SchemaSettings::draft07();
    settings.inline_subschemas = true;
    settings.meta_schema = None;
    schemars::generate::SchemaGenerator::new(settings)
        .into_root_schema_for::<T>()
        .to_value()
}

#[test]
fn schema_preserves_nullable_fields_defaults_and_formats() {
    #[derive(JsonSchema, serde::Deserialize)]
    struct Args {
        title: String,
        format: Option<String>,
        #[serde(default)]
        default: u32,
    }
    let schema = input_schema_for::<Args>();
    let args = parse_args::<Args>(serde_json::json!({"title": "sample", "format": null})).unwrap();
    assert_eq!(args.title, "sample");
    assert_eq!(args.format, None);
    assert_eq!(schema["properties"]["title"]["type"], "string");
    assert_eq!(
        schema["properties"]["format"]["type"],
        serde_json::json!(["string", "null"])
    );
    assert_eq!(schema["properties"]["default"]["default"], args.default);
    assert_eq!(schema["properties"]["default"]["format"], "uint32");
}
