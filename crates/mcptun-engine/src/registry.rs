use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use mcptun_protocol::{Capabilities, ToolDefinition, ToolOutcome};
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::WorkspaceEngine;
use crate::error::ToolError;

/// Capability tier a tool requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolCapability {
    Read,
    Exec,
    /// Any mutation tier: edit or delete. Per-change kind is enforced inside the tool.
    Mutate,
}

impl ToolCapability {
    #[must_use]
    pub(crate) fn allowed(self, caps: &Capabilities) -> bool {
        match self {
            Self::Read => caps.read,
            Self::Exec => caps.exec,
            Self::Mutate => caps.edit || caps.delete,
        }
    }

    #[must_use]
    pub(crate) fn denied_message(self) -> &'static str {
        match self {
            Self::Read => "read capability disabled",
            Self::Exec => "exec capability disabled (start agent with --allow-exec)",
            Self::Mutate => "workspace is mounted read-only (no edit/delete capability)",
        }
    }
}

pub(crate) type ToolFuture = Pin<Box<dyn Future<Output = ToolOutcome> + Send + 'static>>;
pub(crate) type ToolHandler = Arc<dyn Fn(Arc<WorkspaceEngine>, Value) -> ToolFuture + Send + Sync>;
type JobRejectionHandler =
    fn(&WorkspaceEngine, Value) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;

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
    pub capability: ToolCapability,
    pub allow_in_job: bool,
    pub definition: ToolDefinition,
    pub handler: ToolHandler,
    blocking: bool,
    pub on_job_rejection: Option<JobRejectionHandler>,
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

    pub(crate) fn register_sync<Args, Output, ExecFn, RenderFn>(
        &mut self,
        meta: ToolMeta,
        execute: ExecFn,
        render: RenderFn,
    ) where
        Args: DeserializeOwned + JsonSchema + Send + 'static,
        Output: Send + 'static,
        ExecFn: Fn(&WorkspaceEngine, Args) -> Result<Output, ToolError> + Send + Sync + 'static,
        RenderFn: Fn(&Output) -> String + Send + Sync + 'static,
    {
        let execute = Arc::new(execute);
        let render = Arc::new(render);
        let handler: ToolHandler = Arc::new(move |engine, raw_args| {
            let execute = Arc::clone(&execute);
            let render = Arc::clone(&render);
            let parsed = match parse_args::<Args>(raw_args) {
                Ok(a) => a,
                Err(err) => return Box::pin(async move { err.into_outcome() }),
            };
            Box::pin(async move {
                match tokio::task::spawn_blocking(move || {
                    execute(&engine, parsed).map(|out| render(&out))
                })
                .await
                {
                    Ok(Ok(text)) => ToolOutcome::Ok { text },
                    Ok(Err(err)) => err.into_outcome(),
                    Err(err) => {
                        ToolError::Internal(format!("tool worker failed: {err}")).into_outcome()
                    }
                }
            })
        });
        self.insert_entry::<Args>(meta, handler, true);
    }

    pub(crate) fn register_async<Args, Output, ExecFn, ExecFut, RenderFn>(
        &mut self,
        meta: ToolMeta,
        execute: ExecFn,
        render: RenderFn,
    ) -> &mut ToolEntry
    where
        Args: DeserializeOwned + JsonSchema + Send + 'static,
        Output: Send + 'static,
        ExecFn: Fn(Arc<WorkspaceEngine>, Args) -> ExecFut + Send + Sync + 'static,
        ExecFut: Future<Output = Result<Output, ToolError>> + Send + 'static,
        RenderFn: Fn(&Output) -> String + Send + Sync + 'static,
    {
        let execute = Arc::new(execute);
        let render = Arc::new(render);
        let handler: ToolHandler = Arc::new(move |engine, raw_args| {
            let execute = Arc::clone(&execute);
            let render = Arc::clone(&render);
            let parsed = match parse_args::<Args>(raw_args) {
                Ok(a) => a,
                Err(err) => return Box::pin(async move { err.into_outcome() }),
            };
            Box::pin(async move {
                match execute(engine, parsed).await {
                    Ok(out) => ToolOutcome::Ok { text: render(&out) },
                    Err(err) => err.into_outcome(),
                }
            })
        });
        self.insert_entry::<Args>(meta, handler, false)
    }

    fn insert_entry<Args: JsonSchema>(
        &mut self,
        meta: ToolMeta,
        handler: ToolHandler,
        blocking: bool,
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
        self.entries.push(ToolEntry {
            capability: meta.capability,
            allow_in_job: meta.allow_in_job,
            definition,
            handler,
            blocking,
            on_job_rejection: None,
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

    pub(crate) fn check_job_step_allowed(&self, tool: &str) -> Result<(), ToolError> {
        if let Some(&idx) = self.by_name.get(tool)
            && !self.entries[idx].allow_in_job
        {
            return Err(ToolError::InvalidInput(format!(
                "{tool} cannot be nested; invoke the target tool directly"
            )));
        }
        Ok(())
    }

    pub(crate) fn is_blocking(&self, tool: &str) -> bool {
        self.by_name
            .get(tool)
            .is_some_and(|&idx| self.entries[idx].blocking)
    }

    pub(crate) async fn verify_job_step(
        &self,
        engine: &WorkspaceEngine,
        tool: &str,
        arguments: &Value,
    ) -> Result<(), ToolError> {
        let Err(err) = engine.verify_execution(None).await else {
            return Ok(());
        };
        // The rejected step never enters its handler, which may own live resources.
        if let Some(&idx) = self.by_name.get(tool)
            && let Some(cleanup) = self.entries[idx].on_job_rejection
        {
            cleanup(engine, arguments.clone()).await;
        }
        Err(err)
    }

    pub(crate) async fn dispatch(
        &self,
        engine: &Arc<WorkspaceEngine>,
        tool: &str,
        args: Value,
        in_job: bool,
    ) -> ToolOutcome {
        let Some(&idx) = self.by_name.get(tool) else {
            return ToolError::InvalidInput(format!("unknown tool '{tool}'")).into_outcome();
        };
        let entry = &self.entries[idx];
        if in_job && !entry.allow_in_job {
            return ToolError::InvalidInput(format!(
                "{tool} cannot be nested; invoke the target tool directly"
            ))
            .into_outcome();
        }
        if !entry.capability.allowed(&engine.capabilities()) {
            return ToolError::PermissionDenied(entry.capability.denied_message().to_string())
                .into_outcome();
        }
        (entry.handler)(Arc::clone(engine), args).await
    }
}

fn parse_args<Args: DeserializeOwned>(raw_args: Value) -> Result<Args, ToolError> {
    let args = if raw_args.is_null() {
        serde_json::json!({})
    } else {
        raw_args
    };
    serde_json::from_value(args).map_err(|e| ToolError::InvalidInput(e.to_string()))
}

/// Generates the JSON Schema for a tool args type, normalized to the compact
/// shape historically hand-written for MCP clients: nested subschemas inlined,
/// no `$schema`/`title`/`format`/`default` keys, and `Option<T>` collapsed to
/// the inner type (absence already encodes optionality).
pub(crate) fn input_schema_for<T: JsonSchema>() -> Value {
    let mut settings = schemars::generate::SchemaSettings::draft07();
    settings.inline_subschemas = true;
    settings.meta_schema = None;
    let mut schema = schemars::generate::SchemaGenerator::new(settings).into_root_schema_for::<T>();
    normalize_schema(&mut schema);
    schema.to_value()
}

fn normalize_schema(schema: &mut schemars::Schema) {
    // Only visit schema nodes. Property names may themselves be schema keywords.
    schemars::transform::transform_subschemas(&mut normalize_schema, schema);
    let Some(map) = schema.as_object_mut() else {
        return;
    };
    map.remove("title");
    map.remove("format");
    map.remove("default");
    if let Some(Value::Array(types)) = map.get_mut("type") {
        types.retain(|t| t.as_str() != Some("null"));
        if types.len() == 1 {
            let single = types.remove(0);
            map.insert("type".to_string(), single);
        }
    }
}

#[test]
fn schema_normalization_preserves_parameter_names() {
    #[derive(JsonSchema)]
    #[allow(dead_code)]
    struct Args {
        title: String,
        format: Option<String>,
        default: u32,
    }
    let schema = input_schema_for::<Args>();
    assert!(schema.get("title").is_none());
    assert_eq!(schema["properties"]["title"]["type"], "string");
    assert_eq!(schema["properties"]["format"]["type"], "string");
    assert_eq!(schema["properties"]["default"]["type"], "integer");
}
