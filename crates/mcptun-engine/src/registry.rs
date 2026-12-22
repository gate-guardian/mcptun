use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use mcptun_protocol::{AdmissionRules, Capabilities, ToolDefinition};
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::Mount;
use crate::error::ToolError;
use mcptun_runtime::admission::AdmissionClass;
use mcptun_runtime::context::ExecutionContext;
use mcptun_runtime::report::Report;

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
    Box<dyn Fn(Arc<Mount>, Value, AdmissionClass) -> Result<ParsedTool, ToolError> + Send + Sync>;

pub(crate) struct ParsedTool {
    pub class: AdmissionClass,
    pub start: Box<dyn FnOnce(ExecutionContext) -> ToolFuture + Send>,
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
    pub description: ToolDescription,
    pub annotations: ToolAnnotations,
}

pub(crate) struct ToolEntry {
    capability: ToolCapability,
    definition: ToolDefinition,
    handler: ToolHandler,
    denied_actions: Vec<&'static str>,
    denied_fields: Vec<&'static str>,
}

impl ToolEntry {
    pub(crate) fn restrict_fields(&mut self, fields: &[(&'static str, bool)]) {
        let props = self.definition.input_schema["properties"]
            .as_object_mut()
            .unwrap();
        for &(name, allowed) in fields {
            if !allowed {
                assert!(props.remove(name).is_some());
                self.denied_fields.push(name);
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct ToolRegistry {
    capabilities: Capabilities,
    entries: Vec<ToolEntry>,
    rules: AdmissionRules,
    pub external: bool,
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
            rules: AdmissionRules::default(),
            external: false,
            by_name: HashMap::new(),
        }
    }

    pub(crate) fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    pub(crate) fn register_sync<Args>(
        &mut self,
        meta: ToolMeta,
        execute: fn(&Mount, Args) -> Result<Report, ToolError>,
    ) where
        Args: DeserializeOwned + JsonSchema + Send + 'static,
    {
        let handler = move |engine: Arc<Mount>, parsed, ctx: ExecutionContext| -> ToolFuture {
            Box::pin(async move {
                tokio::task::spawn_blocking(move || {
                    let _permit = ctx.admission;
                    execute(&engine, parsed)
                })
                .await
                .map_err(|err| ToolError::Internal(format!("tool worker failed: {err}")))?
            })
        };
        self.insert_entry(meta, handler, &[]);
    }

    pub(crate) fn register_async<Args, Fut>(
        &mut self,
        meta: ToolMeta,
        execute: fn(Arc<Mount>, Args) -> Fut,
        operations: &[(&'static str, bool, AdmissionClass)],
    ) -> &mut ToolEntry
    where
        Args: DeserializeOwned + JsonSchema + Send + 'static,
        Fut: Future<Output = Result<Report, ToolError>> + Send + 'static,
    {
        self.register_async_ctx(
            meta,
            move |engine, args, ctx| async move {
                let _permit = ctx.admission;
                execute(engine, args).await
            },
            operations,
        )
    }

    pub(crate) fn register_async_ctx<Args, Fut>(
        &mut self,
        meta: ToolMeta,
        execute: impl Fn(Arc<Mount>, Args, ExecutionContext) -> Fut + Send + Sync + 'static,
        operations: &[(&'static str, bool, AdmissionClass)],
    ) -> &mut ToolEntry
    where
        Args: DeserializeOwned + JsonSchema + Send + 'static,
        Fut: Future<Output = Result<Report, ToolError>> + Send + 'static,
    {
        self.insert_entry(
            meta,
            move |engine, args, ctx| Box::pin(execute(engine, args, ctx)),
            operations,
        )
    }

    fn insert_entry<Args: DeserializeOwned + JsonSchema + Send + 'static>(
        &mut self,
        meta: ToolMeta,
        handler: impl Fn(Arc<Mount>, Args, ExecutionContext) -> ToolFuture + Send + Sync + 'static,
        operations: &[(&'static str, bool, AdmissionClass)],
    ) -> &mut ToolEntry {
        assert!(
            !self.by_name.contains_key(meta.name),
            "duplicate tool registration for '{}'",
            meta.name
        );
        let mut definition = ToolDefinition {
            name: meta.name.to_string(),
            description: meta.description.resolve(&self.capabilities),
            input_schema: input_schema_for::<Args>(),
            annotations: meta.annotations.resolve(&self.capabilities),
            extra: Default::default(),
        };
        let mut denied_actions = Vec::new();
        let mut classes = std::collections::BTreeMap::new();
        for &(action, allowed, class) in operations {
            if !allowed {
                denied_actions.push(action);
            } else if class != AdmissionClass::Execute {
                classes.insert(action.to_owned(), class);
            }
        }
        if !classes.is_empty() && meta.capability.allowed(&self.capabilities) {
            self.rules.0.insert(meta.name.into(), classes);
        }
        if let Some(branches) = definition
            .input_schema
            .get_mut("oneOf")
            .and_then(Value::as_array_mut)
        {
            assert_eq!(
                operations.len(),
                branches.len(),
                "incomplete operation policy for {}",
                meta.name
            );
            branches.retain(|branch| {
                let action = branch["properties"]["action"]["const"]
                    .as_str()
                    .expect("tagged action");
                assert!(
                    operations.iter().any(|op| op.0 == action),
                    "missing policy for {}.{action}",
                    meta.name
                );
                !denied_actions.contains(&action)
            });
        }
        let idx = self.entries.len();
        let handler = Arc::new(handler);
        self.entries.push(ToolEntry {
            capability: meta.capability,
            definition,
            handler: Box::new(move |engine, raw_args, class| {
                let args = parse_args(raw_args)?;
                let handler = Arc::clone(&handler);
                Ok(ParsedTool {
                    class,
                    start: Box::new(move |ctx| handler(engine, args, ctx)),
                })
            }),
            denied_actions,
            denied_fields: vec![],
        });
        self.by_name.insert(meta.name, idx);
        &mut self.entries[idx]
    }

    #[must_use]
    pub(crate) fn definitions(&self) -> Vec<ToolDefinition> {
        self.entries
            .iter()
            .filter(|entry| entry.capability.allowed(&self.capabilities))
            .filter(|entry| {
                entry.definition.input_schema["oneOf"]
                    .as_array()
                    .is_none_or(|a| !a.is_empty())
            })
            .map(|entry| entry.definition.clone())
            .collect()
    }

    #[must_use]
    pub(crate) fn admission_rules(&self) -> AdmissionRules {
        self.rules.clone()
    }

    pub(crate) fn parse(
        &self,
        engine: &Arc<Mount>,
        tool: &str,
        args: Value,
    ) -> Result<ParsedTool, ToolError> {
        let Some(&idx) = self.by_name.get(tool) else {
            return Err(ToolError::InvalidInput(format!("unknown tool '{tool}'")));
        };
        let entry = &self.entries[idx];
        if !entry.capability.allowed(&engine.capabilities()) {
            return Err(ToolError::PermissionDenied(
                entry.capability.denied_message().to_string(),
            ));
        }
        if let Some(action) = args.get("action").and_then(Value::as_str)
            && entry.denied_actions.contains(&action)
        {
            return Err(ToolError::PermissionDenied(format!(
                "{tool}.{action} is not authorized on this mount"
            )));
        }
        if let Some(name) = entry
            .denied_fields
            .iter()
            .find(|name| args.get(**name).is_some())
        {
            return Err(ToolError::PermissionDenied(format!(
                "{tool}.{name} is not authorized on this mount"
            )));
        }
        let class = self.rules.classify(tool, &args);
        (entry.handler)(Arc::clone(engine), args, class)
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
