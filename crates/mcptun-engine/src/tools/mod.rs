pub(crate) mod change_files;
mod discovery;
pub(crate) mod find_files;
pub(crate) mod jobs;
pub(crate) mod list_dirs;
pub(crate) mod mcp;
mod publication;
pub(crate) mod read_files;
pub(crate) mod run_command;
pub(crate) mod search;
pub(crate) mod subagent;
pub(crate) mod worktrees;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::ToolRegistry;

/// Public optimistic concurrency token. Publication still verifies the full digest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(transparent)]
pub(crate) struct FileVersion(#[schemars(regex(pattern = "^[0-9a-fA-F]{16}$"))] String);

impl FileVersion {
    const BYTES: usize = 8;

    fn from_digest(sha256: &[u8]) -> Self {
        Self(hex::encode(&sha256[..Self::BYTES]))
    }

    fn from_hex(sha256: &str) -> Self {
        Self(sha256[..Self::BYTES * 2].to_owned())
    }

    // Validate during preflight so change_files can report multiple bad inputs together.
    fn validate(&self) -> Result<(), &'static str> {
        if self.0.len() != Self::BYTES * 2 || !self.0.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("use the 16 hexadecimal characters from read_files version");
        }
        Ok(())
    }

    fn matches(&self, current: &Self) -> bool {
        self.0.eq_ignore_ascii_case(&current.0)
    }
}

impl std::fmt::Display for FileVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

pub(crate) fn register_builtin_tools(registry: &mut ToolRegistry) {
    list_dirs::register(registry);
    read_files::register(registry);
    search::register(registry);
    find_files::register(registry);
    change_files::register(registry);
    run_command::register(registry);
    jobs::register(registry);
    worktrees::register(registry);
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use mcptun_protocol::{Capabilities, ToolDefinition, ToolErrorCode, ToolOutcome};
    use schemars::JsonSchema;
    use serde::Deserialize;
    use serde_json::json;

    use crate::WorkspaceEngine;
    use crate::registry::{
        JobVerification, ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry,
    };

    use super::register_builtin_tools;

    use crate::test_support::TempDir;

    fn definitions(caps: &Capabilities) -> Vec<ToolDefinition> {
        let mut reg = ToolRegistry::new(*caps);
        register_builtin_tools(&mut reg);
        reg.definitions()
    }

    fn names(caps: &Capabilities) -> Vec<String> {
        definitions(caps).into_iter().map(|t| t.name).collect()
    }

    fn change_files_def(caps: &Capabilities) -> Option<ToolDefinition> {
        definitions(caps)
            .into_iter()
            .find(|t| t.name == "change_files")
    }

    #[test]
    fn capability_filtering_matches_tool_tiers() {
        assert_eq!(
            names(&Capabilities::read_only()),
            ["list_dirs", "read_files", "search", "find_files", "jobs",]
        );
        assert_eq!(
            names(&Capabilities {
                exec: true,
                ..Capabilities::read_edit_delete()
            }),
            [
                "list_dirs",
                "read_files",
                "search",
                "find_files",
                "change_files",
                "run_command",
                "jobs",
                "worktrees",
            ]
        );

        // change_files is gated on Mutate; jobs is exposed on edit/delete/exec mounts (recover).
        assert!(change_files_def(&Capabilities::read_write()).is_some());
        assert!(change_files_def(&Capabilities::read_edit_delete()).is_some());
        assert!(change_files_def(&Capabilities::read_only()).is_none());
        assert!(
            change_files_def(&Capabilities {
                read: true,
                edit: false,
                delete: true,
                exec: false,
                net: false,
            })
            .is_some(),
            "delete-only workspace must still see change_files"
        );

        // worktrees shares the Mutate tier; jobs is exposed on edit mounts for recover.
        let rw = names(&Capabilities::read_write());
        assert!(rw.contains(&"worktrees".to_string()));
        assert!(rw.contains(&"jobs".to_string()));
        assert!(!rw.contains(&"run_command".to_string()));

        let exec = names(&Capabilities::read_exec());
        for t in ["run_command", "jobs"] {
            assert!(exec.contains(&t.to_string()), "missing {t}");
        }
        assert!(!exec.contains(&"change_files".to_string()));
    }

    #[test]
    fn action_enums_generate_discriminated_schemas() {
        let defs = definitions(&Capabilities {
            read: true,
            edit: true,
            delete: true,
            exec: true,
            net: false,
        });
        for (name, expected) in [
            (
                "run_command",
                vec!["run", "start_session", "session_command", "close_session"],
            ),
            (
                "jobs",
                vec![
                    "start",
                    "wait",
                    "get",
                    "list",
                    "cancel",
                    "parallel",
                    "recover",
                    "read_artifact",
                ],
            ),
            (
                "worktrees",
                vec!["list", "create", "diff", "apply", "remove"],
            ),
        ] {
            let def = defs.iter().find(|t| t.name == name).unwrap();
            let variants = def.input_schema["oneOf"]
                .as_array()
                .unwrap_or_else(|| panic!("{name} must be a oneOf of actions"));
            let actions: Vec<&str> = variants
                .iter()
                .filter_map(|v| v["properties"]["action"]["const"].as_str())
                .collect();
            for a in &expected {
                assert!(actions.contains(a), "{name} missing action '{a}'");
            }
            assert_eq!(variants.len(), expected.len(), "{name} action count");
        }
    }

    #[test]
    fn job_observers_publish_one_target_shape_and_wait_only_options() {
        let defs = definitions(&Capabilities::read_exec());
        let schema = &defs.iter().find(|t| t.name == "jobs").unwrap().input_schema;
        let action = |name: &str| {
            schema["oneOf"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["properties"]["action"]["const"] == name)
                .unwrap()
        };
        let get = action("get");
        let wait = action("wait");
        for schema in [get, wait] {
            let fields = &schema["properties"];
            assert!(
                schema["required"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("targets"))
            );
            assert_eq!(fields["targets"]["minItems"], 1);
            assert_eq!(fields["targets"]["maxItems"], 32);
            assert_eq!(schema["additionalProperties"], false);
            for removed in ["job_id", "job_ids", "cursor", "timeout_ms"] {
                assert!(fields.get(removed).is_none(), "{fields}");
            }
        }
        for key in ["targets", "max_bytes"] {
            assert_eq!(get["properties"][key], wait["properties"][key]);
        }
        for key in ["wait_ms", "mode", "wake_on"] {
            assert!(get["properties"].get(key).is_none());
            assert!(wait["properties"].get(key).is_some());
        }
    }

    #[tokio::test]
    async fn removed_tools_are_unknown_to_direct_and_job_calls() {
        let ws = TempDir::new("removed-tools");
        let engine = Arc::new(WorkspaceEngine::for_tool_jobs(&ws.0));
        for (name, args) in [
            ("project_context", json!({})),
            ("git", json!({"action":"status"})),
            ("checks", json!({"action":"discover"})),
        ] {
            let direct = engine.call(name, args.clone()).await;
            let unknown = format!("unknown tool '{name}'");
            assert!(
                matches!(
                    &direct, ToolOutcome::Rejected { status: ToolErrorCode::InvalidInput, message }
                    if message.contains(&unknown)
                ),
                "{direct:?}"
            );
            let nested = engine
                .call(
                    "jobs",
                    json!({
                        "action":"parallel", "calls":[{"tool":name,"arguments":args}]
                    }),
                )
                .await;
            let ToolOutcome::Report {
                is_error: true,
                structured,
                ..
            } = &nested
            else {
                panic!("{nested:?}");
            };
            assert_eq!(structured["status"], "failed");
            assert_eq!(structured["steps"][0]["error_code"], "invalid_input");
            assert!(nested.first_text().unwrap().contains(&unknown));
        }
    }

    #[test]
    fn command_exit_policies_and_timeouts_match_the_published_schema() {
        let defs = definitions(&Capabilities::read_exec());
        let action = |name: &str, action: &str| {
            defs.iter()
                .find(|def| def.name == name)
                .unwrap()
                .input_schema["oneOf"]
                .as_array()
                .unwrap()
                .iter()
                .find(|variant| variant["properties"]["action"]["const"] == action)
                .unwrap()
        };
        let run = &action("run_command", "run")["properties"];
        let steps = &action("jobs", "start")["properties"]["steps"]["items"]["oneOf"];
        let native = &steps
            .as_array()
            .unwrap()
            .iter()
            .find(|step| step["properties"]["kind"]["const"] == "exec")
            .unwrap()["properties"];
        for fields in [run, native] {
            let schema = &fields["allowed_exit_codes"];
            assert_eq!(schema["default"], json!([0]), "{schema}");
            assert_eq!(schema["type"], "array", "{schema}");
            assert_eq!(schema["minItems"], 1, "{schema}");
            let timeout = &fields["timeout_ms"];
            assert_eq!(timeout["minimum"].as_u64(), Some(100), "{timeout}");
            assert_eq!(timeout["maximum"].as_u64(), Some(600_000), "{timeout}");
        }
    }

    #[test]
    fn discovery_schema_publishes_optional_bounded_arrays_on_read_mounts() {
        let defs = definitions(&Capabilities::read_only());
        assert!(!defs.iter().any(|t| t.name == "list_dir"));
        let no_read = names(&Capabilities {
            read: false,
            ..Capabilities::read_only()
        });
        for (tool, field, singular, limit) in [
            ("list_dirs", "paths", "path", 20),
            ("find_files", "globs", "glob", 32),
        ] {
            assert!(!no_read.iter().any(|name| name == tool));
            let schema = &defs.iter().find(|t| t.name == tool).unwrap().input_schema;
            assert_eq!(schema["additionalProperties"], false);
            assert!(schema.get("required").is_none(), "{schema}");
            let fields = &schema["properties"];
            assert!(fields.get(singular).is_none());
            let array = &fields[field];
            assert_eq!(array["type"], "array", "{array}");
            assert_eq!(array["minItems"], 1);
            assert_eq!(array["maxItems"], limit);
            assert_eq!(array["items"]["type"], "string");
            assert_eq!(array["items"]["minLength"], 1);
            if tool == "list_dirs" {
                assert_eq!(array["default"], json!(["."]));
                assert_eq!(fields["after"]["type"], "object");
                assert_eq!(fields["after"]["additionalProperties"]["type"], "string");
            } else {
                assert!(array.get("default").is_none(), "{array}");
                assert_eq!(fields["path"]["default"], ".");
                assert_eq!(fields["after"]["minLength"], 1);
            }
        }
    }

    #[test]
    fn search_schema_requires_a_bounded_array_of_nonempty_patterns() {
        let defs = definitions(&Capabilities::read_only());
        let def = defs.iter().find(|t| t.name == "search").unwrap();
        let schema = &def.input_schema;
        assert_eq!(schema["required"], json!(["patterns"]));
        assert_eq!(schema["additionalProperties"], false);
        assert!(schema["properties"].get("pattern").is_none());
        let patterns = &schema["properties"]["patterns"];
        assert_eq!(patterns["type"], "array");
        assert_eq!(patterns["minItems"], 1);
        assert_eq!(patterns["maxItems"], 32);
        assert_eq!(patterns["items"]["type"], "string");
        assert_eq!(patterns["items"]["minLength"], 1);
        let mode = &schema["properties"]["mode"];
        assert_eq!(mode["enum"], json!(["literal", "regex"]), "{mode}");
        assert_eq!(mode["default"], "literal");
        let action = &schema["properties"]["action"];
        assert_eq!(
            action["enum"],
            json!(["text", "files", "count"]),
            "{action}"
        );
        assert_eq!(action["default"], "text");
    }

    #[test]
    fn read_files_schema_groups_inclusive_ranges_per_path() {
        let defs = definitions(&Capabilities::read_only());
        let def = defs.iter().find(|t| t.name == "read_files").unwrap();
        let item = &def.input_schema["properties"]["files"]["items"];
        assert_eq!(item["required"], json!(["path"]));
        assert_eq!(item["additionalProperties"], false);
        let fields = &item["properties"];
        assert!(fields.get("start_line").is_none());
        assert!(fields.get("end_line").is_none());
        let ranges = &fields["ranges"];
        assert_eq!(ranges["type"], "array", "{ranges}");
        assert!(ranges.get("default").is_none(), "{ranges}");
        assert_eq!(ranges["minItems"], 1);
        assert_eq!(ranges["maxItems"], 32);
        assert_eq!(ranges["items"]["minItems"], 2);
        assert_eq!(ranges["items"]["maxItems"], 2);
        assert_eq!(ranges["items"]["items"]["minimum"], 1, "{ranges}");
    }

    #[test]
    fn read_and_change_files_publish_the_same_short_version() {
        let defs = definitions(&Capabilities::read_edit_delete());
        let fields =
            |name: &str| &defs.iter().find(|t| t.name == name).unwrap().input_schema["properties"];
        let read = fields("read_files");
        assert!(read.get("include_sha256").is_none());
        let item = &read["files"]["items"]["properties"];
        assert!(item.get("known_sha256").is_none());
        assert!(item.get("expected_sha256").is_none());
        let pattern =
            &fields("change_files")["deletes"]["items"]["properties"]["version"]["pattern"];
        for name in ["version", "known_version"] {
            assert_eq!(&item[name]["pattern"], pattern, "{item}");
        }
    }

    #[test]
    fn change_files_schema_only_exposes_authorized_groups() {
        let def = change_files_def(&Capabilities::read_edit_delete()).unwrap();
        let fields = &def.input_schema["properties"];
        assert_eq!(fields.as_object().unwrap().len(), 7, "{fields}");
        assert!(fields.get("diff_mode").is_some());
        assert!(fields.get("request_key").is_some());
        assert!(fields.get("changes").is_none());
        assert_eq!(def.input_schema["additionalProperties"], false);
        for (group, required) in [
            ("writes", ["path", "content"]),
            ("edits", ["path", "replacements"]),
            ("moves", ["from", "to"]),
            ("deletes", ["path", "version"]),
        ] {
            assert_eq!(fields[group]["items"]["required"], json!(required));
            assert_eq!(fields[group]["items"]["additionalProperties"], false);
        }
        let replacement = &fields["edits"]["items"]["properties"]["replacements"]["items"];
        assert_eq!(replacement["required"], json!(["old_string", "new_string"]));
        assert_eq!(replacement["properties"]["expected_count"]["default"], 1);
        assert_eq!(
            replacement["properties"]["expected_count"]["type"],
            "integer"
        );
        assert_eq!(
            fields["deletes"]["items"]["properties"]["version"]["pattern"],
            "^[0-9a-fA-F]{16}$"
        );
        for caps in [
            Capabilities::read_write(),
            Capabilities {
                delete: true,
                ..Capabilities::read_only()
            },
        ] {
            let def = change_files_def(&caps).unwrap();
            let props = &def.input_schema["properties"];
            assert_eq!(props.get("deletes").is_some(), caps.delete);
            for name in ["writes", "edits", "moves"] {
                assert_eq!(props.get(name).is_some(), caps.edit);
            }
        }
    }

    #[tokio::test]
    async fn custom_async_tool_works_directly_and_in_serial_and_parallel_jobs() {
        #[derive(Deserialize, JsonSchema)]
        #[serde(deny_unknown_fields)]
        struct EchoAsyncArgs {
            value: String,
            #[serde(default)]
            fail: bool,
        }

        let ws = TempDir::new("custom-async");
        let mut engine = WorkspaceEngine::for_tool_jobs(&ws.0);
        engine.registry.register_async(
            ToolMeta {
                name: "custom_async_echo",
                capability: ToolCapability::Read,
                allow_in_job: true,
                description: ToolDescription::Static("Test async tool"),
                annotations: ToolAnnotations::Static(|| json!({ "readOnlyHint": true })),
            },
            |_eng, args: EchoAsyncArgs| async move {
                if args.fail {
                    Err(crate::error::ToolError::InvalidInput(
                        "forced async error".into(),
                    ))
                } else {
                    Ok(format!("echo:{}", args.value))
                }
            },
            |out| format!("# custom\n{out}"),
            |_| {
                (
                    JobVerification::BeforeDispatch,
                    crate::AdmissionClass::Execute,
                )
            },
        );
        let engine = Arc::new(engine);

        // Direct invocation via Engine::call
        let direct = engine
            .call("custom_async_echo", json!({ "value": "hi" }))
            .await;
        assert_eq!(direct.first_text(), Some("# custom\necho:hi"));

        // Serial job invokes custom async tool without touching jobs.rs
        let started = engine
            .call(
                "jobs",
                json!({
                    "action": "start",
                    "steps": [{
                        "kind": "tool",
                        "tool": "custom_async_echo",
                        "arguments": { "value": "serial-ok" }
                    }]
                }),
            )
            .await;
        assert!(matches!(started, ToolOutcome::Report { .. }));
        let listed = super::jobs::execute(
            Arc::clone(&engine),
            super::jobs::JobsArgs::List { group: None },
        )
        .await
        .unwrap();
        let jid = match listed {
            super::jobs::JobsOutput::List { jobs } => jobs[0].job_id.clone(),
            other => panic!("expected List, got {other:?}"),
        };
        let waited = engine
            .call("jobs", json!({"action":"wait","targets":[{"job_id":jid}]}))
            .await;
        match waited {
            ToolOutcome::Report {
                is_error: false, ..
            } => {
                let text = waited.first_text().unwrap();
                assert!(text.contains("step 0 tool: ok"), "text={text}");
                assert!(text.contains("# custom\necho:serial-ok"), "text={text}");
                assert!(
                    !text.contains("{\"echo"),
                    "expected compact text, not JSON: {text}"
                );
            }
            other => panic!("expected Ok, got {other:?}"),
        }

        // Parallel job invokes custom async tool and propagates child error cleanly
        let par = engine
            .call(
                "jobs",
                json!({
                    "action": "parallel",
                    "calls": [
                        { "tool": "custom_async_echo", "arguments": { "value": "par-ok" } },
                        { "tool": "custom_async_echo", "arguments": { "value": "par-err", "fail": true } }
                    ]
                }),
            )
            .await;
        match par {
            ToolOutcome::Report { is_error: true, .. } => {
                let text = par.first_text().unwrap();
                assert!(
                    text.starts_with("# job ") && text.contains("(failed)"),
                    "text={text}"
                );
                assert!(text.contains("step 0 tool: ok"), "text={text}");
                assert!(
                    text.contains(
                        "step 1 tool: error (invalid input: forced async error) code=InvalidInput"
                    ),
                    "text={text}"
                );
                assert!(text.contains("# custom\necho:par-ok"), "text={text}");
            }
            other => panic!("expected Ok, got {other:?}"),
        }

        // Recursive jobs rejected in both start and parallel, plus direct in_job dispatch
        for bad in [
            json!({
                "action": "start",
                "steps": [{ "kind": "tool", "tool": "jobs", "arguments": { "action": "list" } }]
            }),
            json!({
                "action": "parallel",
                "calls": [{ "tool": "jobs", "arguments": { "action": "list" } }]
            }),
        ] {
            let rej = engine.call("jobs", bad).await;
            assert!(matches!(
                rej,
                ToolOutcome::Rejected {
                    status: ToolErrorCode::InvalidInput,
                    ..
                }
            ));
        }
        let recursive = engine
            .registry
            .prepare(
                &engine,
                "jobs",
                json!({ "action": "list" }),
                crate::runtime::context::ExecutionContext::for_job_step(
                    "job_nested".into(),
                    engine.root_cancel.clone(),
                    std::time::Instant::now() + std::time::Duration::from_secs(5),
                ),
            )
            .await;
        assert!(matches!(
            recursive,
            Err(crate::ToolError::InvalidInput(message)) if message.contains("nested")
        ));
    }

    #[test]
    fn mixed_tool_descriptions_and_annotations_reflect_effective_capabilities() {
        let exec_defs = definitions(&Capabilities::read_exec());

        let del_only_defs = definitions(&Capabilities {
            read: true,
            edit: false,
            delete: true,
            exec: false,
            net: false,
        });
        let wt_del = del_only_defs
            .iter()
            .find(|t| t.name == "worktrees")
            .unwrap();
        assert!(wt_del.description.contains("\"create\" disabled"));
        assert_eq!(wt_del.annotations["readOnlyHint"], json!(true));
        let ef_del = del_only_defs
            .iter()
            .find(|t| t.name == "change_files")
            .unwrap();
        assert!(ef_del.description.starts_with("Delete files"));
        assert!(!ef_del.description.contains("overwrite"));

        let rw_defs = definitions(&Capabilities::read_write());
        let wt_rw = rw_defs.iter().find(|t| t.name == "worktrees").unwrap();
        assert!(wt_rw.description.contains("\"create\" adds"));
        assert_eq!(wt_rw.annotations["readOnlyHint"], json!(false));
        let ef_rw = rw_defs.iter().find(|t| t.name == "change_files").unwrap();
        assert!(!ef_rw.description.contains("delete"));
        let jobs_rw = rw_defs.iter().find(|t| t.name == "jobs").unwrap();
        assert!(jobs_rw.description.contains("\"recover\""));
        assert_eq!(jobs_rw.annotations["readOnlyHint"], json!(true));

        let jobs_exec = exec_defs.iter().find(|t| t.name == "jobs").unwrap();
        assert!(jobs_exec.description.contains("targets"));
        assert!(jobs_exec.description.contains("\"cancel\""));
        assert!(!jobs_rw.description.contains("targets"));
        assert_eq!(jobs_exec.annotations["readOnlyHint"], json!(false));
    }
}
