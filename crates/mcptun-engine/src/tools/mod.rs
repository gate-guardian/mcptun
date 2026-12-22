pub(crate) mod change_files;
mod discovery;
pub(crate) mod find_files;
pub(crate) mod jobs;
pub(crate) mod mcp;
pub(crate) mod read_files;
pub(crate) mod run_command;
pub(crate) mod search;
mod shell;
pub(crate) mod subagent;
mod workspace;
pub(crate) mod worktrees;

use crate::registry::ToolRegistry;

fn authorize_sources<'a>(
    engine: &crate::Mount,
    mut paths: impl Iterator<Item = &'a str>,
) -> Result<(), crate::ToolError> {
    engine.check_root_live()?;
    if !engine.capabilities().read
        && !paths.all(|path| path.starts_with(mcptun_workspace::OUTPUT_PREFIX))
    {
        return Err(crate::ToolError::PermissionDenied(
            "workspace paths require read; use only output URIs on this mount".into(),
        ));
    }
    Ok(())
}

pub(crate) fn register_builtin_tools(registry: &mut ToolRegistry) {
    read_files::register(registry);
    search::register(registry);
    find_files::register(registry);
    change_files::register(registry);
    run_command::register(registry);
    shell::register(registry);
    jobs::register(registry);
    worktrees::register(registry);
    workspace::register(registry);
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use mcptun_protocol::{Capabilities, ToolDefinition, ToolErrorCode, ToolOutcome};
    use serde_json::json;

    use crate::Mount;
    use crate::registry::ToolRegistry;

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
            ["read_files", "search", "find_files", "workspace"]
        );
        assert_eq!(
            names(&Capabilities {
                exec: true,
                ..Capabilities::read_edit_delete()
            }),
            [
                "read_files",
                "search",
                "find_files",
                "change_files",
                "run_command",
                "shell",
                "jobs",
                "worktrees",
                "workspace",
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
                mode: Default::default(),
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
            mode: Default::default(),
        });
        for (name, expected) in [
            ("shell", vec!["list", "start", "exec", "close"]),
            ("jobs", vec!["observe", "list", "cancel", "recover"]),
            (
                "worktrees",
                vec!["list", "checkout", "diff", "apply", "remove"],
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
        let observe = action("observe");
        assert!(
            observe["required"]
                .as_array()
                .unwrap()
                .contains(&json!("targets"))
        );
        assert_eq!(observe["properties"]["targets"]["maxItems"], 32);
        assert_eq!(observe["properties"]["max_bytes"]["maximum"], 65536);
        assert_eq!(
            defs.iter()
                .find(|t| t.name == "read_files")
                .unwrap()
                .input_schema["properties"]["max_bytes"]["maximum"],
            204800
        );
    }

    #[tokio::test]
    async fn removed_tools_are_unknown() {
        let ws = TempDir::new("removed-tools");
        let engine = Arc::new(Mount::for_tool_jobs(&ws.0));
        for (name, args) in [
            ("read_artifact", json!({})),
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
        assert_eq!(
            action("shell", "exec")["properties"]["timeout_ms"]["maximum"],
            300000
        );
        let fields = &defs
            .iter()
            .find(|t| t.name == "run_command")
            .unwrap()
            .input_schema["properties"];
        let schema = &fields["allowed_exit_codes"];
        assert_eq!(schema["default"], json!([0]), "{schema}");
        assert_eq!(schema["type"], "array", "{schema}");
        assert_eq!(schema["minItems"], 1, "{schema}");
        let timeout = &fields["timeout_ms"];
        assert_eq!(timeout["minimum"].as_u64(), Some(100), "{timeout}");
        assert_eq!(timeout["maximum"].as_u64(), Some(600_000), "{timeout}");
    }

    #[test]
    fn discovery_schema_publishes_optional_bounded_arrays_on_read_mounts() {
        let defs = definitions(&Capabilities::read_only());
        assert!(!defs.iter().any(|t| t.name == "list_dirs"));
        let no_read = names(&Capabilities {
            read: false,
            ..Capabilities::read_only()
        });
        assert!(!no_read.iter().any(|name| name == "find_files"));
        let schema = &defs
            .iter()
            .find(|t| t.name == "find_files")
            .unwrap()
            .input_schema;
        assert_eq!(schema["additionalProperties"], false);
        assert!(schema.get("required").is_none(), "{schema}");
        let fields = &schema["properties"];
        assert_eq!(fields.as_object().unwrap().len(), 6);
        assert_eq!(fields["paths"]["default"], json!(["."]));
        assert_eq!(fields["after"]["type"], "object");
        assert_eq!(fields["after"]["additionalProperties"]["type"], "string");
        for (field, limit) in [("paths", 20), ("globs", 32)] {
            let array = &fields[field];
            assert_eq!(array["type"], "array", "{array}");
            assert_eq!(array["minItems"], 1);
            assert_eq!(array["maxItems"], limit);
            assert_eq!(array["items"]["type"], "string");
            assert_eq!(array["items"]["minLength"], 1);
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
        let action = &schema["properties"]["output"];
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

    #[test]
    fn mixed_tool_descriptions_and_annotations_reflect_effective_capabilities() {
        let exec_defs = definitions(&Capabilities::read_exec());

        let del_only_defs = definitions(&Capabilities {
            read: true,
            edit: false,
            delete: true,
            exec: false,
            net: false,
            mode: Default::default(),
        });
        let wt_del = del_only_defs
            .iter()
            .find(|t| t.name == "worktrees")
            .unwrap();
        assert!(
            !wt_del.input_schema["oneOf"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["properties"]["action"]["const"] == "checkout")
        );
        assert_eq!(wt_del.annotations["readOnlyHint"], json!(false));
        let ef_del = del_only_defs
            .iter()
            .find(|t| t.name == "change_files")
            .unwrap();
        assert!(ef_del.description.starts_with("Delete files"));
        assert!(!ef_del.description.contains("overwrite"));

        let rw_defs = definitions(&Capabilities::read_write());
        let wt_rw = rw_defs.iter().find(|t| t.name == "worktrees").unwrap();
        assert!(wt_rw.description.contains("checkout(path)"));
        assert_eq!(wt_rw.annotations["readOnlyHint"], json!(false));
        let ef_rw = rw_defs.iter().find(|t| t.name == "change_files").unwrap();
        assert!(!ef_rw.description.contains("delete"));
        let jobs_rw = rw_defs.iter().find(|t| t.name == "jobs").unwrap();
        assert!(jobs_rw.description.contains("Recover"));
        assert_eq!(jobs_rw.annotations["readOnlyHint"], json!(true));

        let jobs_exec = exec_defs.iter().find(|t| t.name == "jobs").unwrap();
        assert!(jobs_exec.description.contains("targets"));
        assert!(jobs_exec.description.contains("cancel"));
        assert!(!jobs_rw.description.contains("targets"));
        assert_eq!(jobs_exec.annotations["readOnlyHint"], json!(false));
    }
}
