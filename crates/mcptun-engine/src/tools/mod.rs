pub(crate) mod checks;
pub(crate) mod edit_files;
pub(crate) mod find_files;
pub(crate) mod git;
pub(crate) mod jobs;
pub(crate) mod list_dir;
pub(crate) mod project_context;
pub(crate) mod read_files;
pub(crate) mod run_command;
pub(crate) mod search;
pub(crate) mod worktrees;

use crate::registry::ToolRegistry;

pub(crate) fn register_builtin_tools(registry: &mut ToolRegistry) {
    list_dir::register(registry);
    read_files::register(registry);
    search::register(registry);
    find_files::register(registry);
    edit_files::register(registry);
    run_command::register(registry);
    jobs::register(registry);
    checks::register(registry);
    project_context::register(registry);
    git::register(registry);
    worktrees::register(registry);
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;

    use mcptun_protocol::{Capabilities, ToolDefinition, ToolErrorCode, ToolOutcome};
    use schemars::JsonSchema;
    use serde::Deserialize;
    use serde_json::{Value, json};
    use uuid::Uuid;

    use crate::WorkspaceEngine;
    use crate::registry::{
        ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry,
    };

    use super::register_builtin_tools;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-reg-{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn definitions(caps: &Capabilities) -> Vec<ToolDefinition> {
        let mut reg = ToolRegistry::new(*caps);
        register_builtin_tools(&mut reg);
        reg.definitions()
    }

    fn names(caps: &Capabilities) -> Vec<String> {
        definitions(caps).into_iter().map(|t| t.name).collect()
    }

    fn edit_files_def(caps: &Capabilities) -> Option<ToolDefinition> {
        definitions(caps)
            .into_iter()
            .find(|t| t.name == "edit_files")
    }

    #[test]
    fn capability_filtering_matches_tool_tiers() {
        let read_only = names(&Capabilities::read_only());
        for t in [
            "list_dir",
            "read_files",
            "search",
            "find_files",
            "project_context",
            "git",
            "checks",
        ] {
            assert!(read_only.contains(&t.to_string()), "missing {t}");
        }
        for t in ["edit_files", "worktrees", "run_command", "jobs"] {
            assert!(!read_only.contains(&t.to_string()), "{t} must be hidden");
        }

        // edit_files is gated on Mutate: visible when either edit or delete is set.
        assert!(edit_files_def(&Capabilities::read_write()).is_some());
        assert!(edit_files_def(&Capabilities::read_edit_delete()).is_some());
        assert!(edit_files_def(&Capabilities::read_only()).is_none());
        assert!(
            edit_files_def(&Capabilities {
                read: true,
                edit: false,
                delete: true,
                exec: false,
                net: false,
            })
            .is_some(),
            "delete-only workspace must still see edit_files"
        );

        // worktrees shares the Mutate tier (create needs edit, enforced inside).
        let rw = names(&Capabilities::read_write());
        assert!(rw.contains(&"worktrees".to_string()));

        let exec = names(&Capabilities::read_exec());
        for t in ["run_command", "jobs"] {
            assert!(exec.contains(&t.to_string()), "missing {t}");
        }
        assert!(!exec.contains(&"edit_files".to_string()));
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
                vec!["start", "wait", "get", "list", "cancel", "parallel"],
            ),
            ("git", vec!["status", "diff", "log"]),
            ("worktrees", vec!["list", "create"]),
            ("checks", vec!["discover", "preview", "run"]),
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
    fn edit_files_schema_discriminates_kinds_and_requires_locks() {
        let def = edit_files_def(&Capabilities::read_edit_delete()).unwrap();
        let variants = def.input_schema["properties"]["changes"]["items"]["oneOf"]
            .as_array()
            .expect("changes.items must be a oneOf of change kinds");
        assert_eq!(variants.len(), 4);

        let by_kind: std::collections::HashMap<String, &Value> = variants
            .iter()
            .map(|v| {
                (
                    v["properties"]["kind"]["const"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                    v,
                )
            })
            .collect();
        for k in ["write", "patch", "move", "delete"] {
            assert!(by_kind.contains_key(k), "missing change kind '{k}'");
        }

        let req = |kind: &str| -> Vec<String> {
            by_kind[kind]["required"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r.as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(req("patch"), ["kind", "path", "expected_sha256", "edits"]);
        assert_eq!(req("delete"), ["kind", "path", "expected_sha256"]);
        assert_eq!(req("write"), ["kind", "path", "content"]);
        assert_eq!(req("move"), ["kind", "from", "to"]);

        let hunk = &by_kind["patch"]["properties"]["edits"]["items"];
        assert_eq!(
            hunk["required"].as_array().unwrap(),
            &json!(["old_string", "new_string"])
                .as_array()
                .unwrap()
                .clone()
        );

        fn flatten_anyof(v: &Value) -> Vec<Value> {
            v.as_array()
                .map(|arr| {
                    arr.iter()
                        .flat_map(|s| {
                            if s["type"] == "null" {
                                Vec::new()
                            } else if let Some(inner) = s.get("anyOf") {
                                flatten_anyof(inner)
                            } else {
                                vec![s.clone()]
                            }
                        })
                        .collect()
                })
                .unwrap_or_default()
        }
        let repl = &hunk["properties"]["expected_replacements"]["anyOf"];
        let flat = flatten_anyof(repl);
        assert!(flat.iter().any(|s| s["type"] == "integer"), "{flat:?}");
        assert!(flat.iter().any(|s| s["enum"] == json!(["all"])), "{flat:?}");

        assert_eq!(def.input_schema["additionalProperties"], false);
        for v in variants {
            assert_eq!(v["additionalProperties"], false);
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
        );
        let engine = Arc::new(engine);

        // Direct invocation via Engine::call
        let direct = engine
            .call("custom_async_echo", json!({ "value": "hi" }))
            .await;
        assert_eq!(
            direct,
            ToolOutcome::Ok {
                text: "# custom\necho:hi".into()
            }
        );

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
        assert!(matches!(started, ToolOutcome::Ok { .. }));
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
            .call("jobs", json!({ "action": "wait", "job_id": jid }))
            .await;
        match waited {
            ToolOutcome::Ok { text } => {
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
            ToolOutcome::Ok { text } => {
                assert!(text.contains("# parallel (status: failed)"), "text={text}");
                assert!(text.contains("step 0: ok"), "text={text}");
                assert!(
                    text.contains("step 1: error (invalid input: forced async error)"),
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
                ToolOutcome::Err {
                    status: ToolErrorCode::InvalidInput,
                    ..
                }
            ));
        }
        let recursive = engine
            .invoke_tool_step("jobs", json!({ "action": "list" }))
            .await;
        assert!(matches!(
            recursive,
            ToolOutcome::Err {
                status: ToolErrorCode::InvalidInput,
                ref message,
            } if message.contains("nested")
        ));
    }

    #[test]
    fn mixed_tool_descriptions_and_annotations_reflect_effective_capabilities() {
        let ro_defs = definitions(&Capabilities::read_only());
        let checks_ro = ro_defs.iter().find(|t| t.name == "checks").unwrap();
        assert!(checks_ro.description.contains("\"run\" disabled"));
        assert_eq!(checks_ro.annotations["readOnlyHint"], json!(true));
        assert_eq!(checks_ro.annotations["idempotentHint"], json!(true));

        let exec_defs = definitions(&Capabilities::read_exec());
        let checks_exec = exec_defs.iter().find(|t| t.name == "checks").unwrap();
        assert!(checks_exec.description.contains("and \"run\""));
        assert_eq!(checks_exec.annotations["readOnlyHint"], json!(false));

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
            .find(|t| t.name == "edit_files")
            .unwrap();
        assert!(ef_del.description.contains("delete only"));

        let rw_defs = definitions(&Capabilities::read_write());
        let wt_rw = rw_defs.iter().find(|t| t.name == "worktrees").unwrap();
        assert!(wt_rw.description.contains("\"create\" adds"));
        assert_eq!(wt_rw.annotations["readOnlyHint"], json!(false));
        let ef_rw = rw_defs.iter().find(|t| t.name == "edit_files").unwrap();
        assert!(ef_rw.description.contains("delete disabled"));
    }
}
