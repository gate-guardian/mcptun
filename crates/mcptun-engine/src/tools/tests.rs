use mcptun_protocol::{Capabilities, ToolDefinition};
use serde_json::json;

use crate::registry::ToolRegistry;

use super::register_builtin_tools;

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

    let no_read = names(&Capabilities {
        read: false,
        ..Capabilities::read_only()
    });
    assert!(!no_read.iter().any(|name| name == "find_files"));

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
fn change_files_schema_only_exposes_authorized_groups_and_shared_version_pattern() {
    let defs = definitions(&Capabilities::read_edit_delete());
    let change_props = &defs
        .iter()
        .find(|t| t.name == "change_files")
        .unwrap()
        .input_schema["properties"];
    let read_item = &defs
        .iter()
        .find(|t| t.name == "read_files")
        .unwrap()
        .input_schema["properties"]["files"]["items"]["properties"];
    let pattern = &change_props["deletes"]["items"]["properties"]["version"]["pattern"];
    assert_eq!(pattern, "^[0-9a-fA-F]{16}$");
    for field in ["version", "known_version"] {
        assert_eq!(&read_item[field]["pattern"], pattern, "{read_item}");
    }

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
