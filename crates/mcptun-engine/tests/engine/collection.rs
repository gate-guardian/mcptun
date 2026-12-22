use super::support::{TempDir, call_err, call_ok};
use mcptun_engine::{Collection, Mount};
use mcptun_protocol::{Capabilities, ToolErrorCode, ToolOutcome};
use serde_json::json;
use std::{fs, os::unix::fs::symlink, sync::Arc};

fn fixture() -> (TempDir, Collection) {
    let dir = TempDir::new("collection");
    for name in ["a", "b", ".hidden"] {
        fs::create_dir(dir.0.join(name)).unwrap();
        fs::write(dir.0.join(name).join("note"), format!("marker-{name}\n")).unwrap();
    }
    symlink("a", dir.0.join("alias")).unwrap();
    symlink("../b/note", dir.0.join("a/link")).unwrap();
    fs::write(dir.0.join("note"), "marker-root").unwrap();
    let approved = Collection::discover(&dir.0).unwrap();
    fs::create_dir(dir.0.join("later")).unwrap();
    fs::write(dir.0.join("later/note"), "marker-later").unwrap();
    (dir, approved)
}
#[tokio::test]
async fn recursive_pages_rotate_projects_and_preserve_relative_filters() {
    let (dir, approved) = fixture();
    for project in ["a", "b"] {
        let root = dir.0.join(project);
        fs::create_dir(root.join("build")).unwrap();
        fs::write(root.join(".gitignore"), "build/\n").unwrap();
        for file in ["a.rs", "b.rs", "skip.rs"] {
            fs::write(root.join("build").join(file), "").unwrap();
        }
    }
    let engine =
        Arc::new(Mount::open_collection(&dir.0, Capabilities::read_only(), approved).unwrap());
    let mut args = json!({"paths":["a","b"],"globs":["/build/*.rs","!skip.rs"],"include_ignored":true,"limit":1});
    for expected in [
        "a/build/a.rs",
        "b/build/a.rs",
        "a/build/b.rs",
        "b/build/b.rs",
    ] {
        let text = call_ok(&engine, "find_files", args).await;
        let rows = text.lines().filter(|line| line.starts_with("file\t"));
        assert_eq!(
            rows.collect::<Vec<_>>(),
            [format!("file\t0\t{expected}\t[0]")]
        );
        args = text
            .split_once("\nnext: ")
            .map(|(_, s)| serde_json::from_str(s).unwrap())
            .unwrap_or_default();
    }
    assert!(args.is_null());
}

#[tokio::test]
async fn scoped_discovery_batch_and_replacement() {
    let (dir, approved) = fixture();
    let engine = Arc::new(
        Mount::open_collection(&dir.0, Capabilities::read_write(), approved.clone()).unwrap(),
    );
    assert_eq!(engine.project_names().unwrap(), ["a", "b"]);
    let list = call_ok(&engine, "workspace", json!({})).await;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&list).unwrap()["projects"],
        json!(["a", "b"])
    );
    for (tool, args) in [
        ("search", json!({"patterns":["marker"]})),
        ("find_files", json!({"globs":["**/note"]})),
        (
            "read_files",
            json!({"files":[{"path":"a/note"},{"path":"b/note"}]}),
        ),
    ] {
        let text = call_ok(&engine, tool, args).await;
        assert!(text.contains("a/note") && text.contains("b/note"), "{text}");
        assert!(
            !text.contains("later") && !text.contains("hidden") && !text.contains("marker-root")
        );
    }
    for path in ["a/link", "later/note", "alias/note", "note", "a/../b/note"] {
        call_err(
            &engine,
            "read_files",
            json!({"files":[{"path":path}]}),
            ToolErrorCode::PermissionDenied,
        )
        .await;
    }
    call_err(
        &engine,
        "change_files",
        json!({"writes":[{"path":"a/new","content":"new"},{"path":"b/new","content":"new"}]}),
        ToolErrorCode::InvalidInput,
    )
    .await;
    assert!(!dir.0.join("a/new").exists());
    let write =
        json!({"writes":[{"path":"b/new","content":"new"}],"request_key":"retry-project-write"});
    let text = call_ok(&engine, "change_files", write.clone()).await;
    assert!(text.contains("b/new"), "{text}");
    assert!(
        call_ok(&engine, "change_files", write)
            .await
            .contains("b/new")
    );
    fs::rename(dir.0.join("a"), dir.0.join("old")).unwrap();
    fs::create_dir(dir.0.join("a")).unwrap();
    call_err(
        &engine,
        "read_files",
        json!({"files":[{"path":"a/note"}]}),
        ToolErrorCode::Conflict,
    )
    .await;
    let shrunk = Mount::open_collection(&dir.0, Capabilities::read_only(), approved).unwrap();
    assert_eq!(shrunk.project_names().unwrap(), ["b"]);
    assert_ne!(engine.root_fingerprint(), shrunk.root_fingerprint());
    fs::create_dir(dir.0.join(".worktrees")).unwrap();
    assert!(Collection::discover(&dir.0).is_err());
    assert!(Mount::open(&dir.0, Capabilities::read_only()).is_err());
}

#[tokio::test]
async fn commands_and_persistent_shells_bind_one_project() {
    let (dir, approved) = fixture();
    let Some(base) = dir.read_exec_engine() else {
        return;
    };
    let engine = Arc::new(Mount::open_collection(&dir.0, base.capabilities(), approved).unwrap());
    call_err(
        &engine,
        "run_command",
        json!({"program":"pwd"}),
        ToolErrorCode::InvalidInput,
    )
    .await;
    let run = async |project: &str| {
        let result = engine
            .call("shell", json!({"action":"start","cwd":project}))
            .await;
        let ToolOutcome::Report { structured, .. } = result else {
            panic!("{result:?}")
        };
        let id = &structured["session_id"];
        let text=call_ok(&engine,"shell",json!({"action":"exec","session_id":id,"command":"cat note; cat ../note 2>/dev/null || true"})).await;
        assert!(
            text.contains(&format!("marker-{project}")) && !text.contains("marker-root"),
            "{text}"
        );
        call_ok(&engine, "shell", json!({"action":"close","session_id":id})).await;
    };
    tokio::join!(run("a"), run("b"));
    fs::write(dir.0.join("a/flake.nix"), "{}").unwrap();
    let inspect = async || {
        let text = call_ok(&engine, "workspace", json!({"path":"a"})).await;
        serde_json::from_str::<serde_json::Value>(&text).unwrap()["environment"]["kind"].clone()
    };
    assert_eq!(inspect().await, "nix");
    fs::write(dir.0.join("a/.envrc"), "export PROJECT_VALUE=first").unwrap();
    assert_eq!(inspect().await, "direnv");
    let ToolOutcome::Report { structured, .. } = engine
        .call("shell", json!({"action":"start","cwd":"a"}))
        .await
    else {
        panic!("direnv shell did not start")
    };
    let session = &structured["session_id"];
    fs::write(dir.0.join("a/.envrc"), "export PROJECT_VALUE=second").unwrap();
    let fresh = call_ok(
        &engine,
        "run_command",
        json!({"cwd":"a","program":"printenv","args":["PROJECT_VALUE"]}),
    )
    .await;
    assert!(fresh.contains("second"), "{fresh}");
    let original = call_ok(
        &engine,
        "shell",
        json!({"action":"exec","session_id":session,"command":"echo $PROJECT_VALUE"}),
    )
    .await;
    assert!(original.contains("first"), "{original}");
    call_ok(
        &engine,
        "shell",
        json!({"action":"close","session_id":session}),
    )
    .await;
    fs::write(dir.0.join("a/.envrc"), "echo broken-hook >&2\nexit 23").unwrap();
    call_err(
        &engine,
        "shell",
        json!({"action":"start","cwd":"a"}),
        ToolErrorCode::InvalidInput,
    )
    .await;
    let list = call_ok(&engine, "shell", json!({"action":"list"})).await;
    assert!(!list.contains("sess_"), "{list}");
}
