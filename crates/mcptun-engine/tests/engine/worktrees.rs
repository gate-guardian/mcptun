use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use mcptun_engine::harness::{Conversation, Harness, HarnessCapabilities, HarnessFuture};
use mcptun_engine::{Mount, ToolError};
use mcptun_protocol::{
    Capabilities, ExtensionGrants, PresetGrant, ToolErrorCode, ToolOutcome, WorkspaceMode,
};
use mcptun_runtime::admission::ScopedPermit;
use mcptun_runtime::context::ExecutionContext;
use mcptun_runtime::report::Report;
use serde_json::{Value, json};

use super::support::{TempDir, call_err, call_ok};

#[derive(Default)]
struct Recorder(Mutex<Vec<PathBuf>>);
struct Session(PathBuf, ScopedPermit);

impl Harness for Recorder {
    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            adapter: "test",
            resume: false,
            steer: false,
            cancel: true,
            incremental: false,
        }
    }

    fn open(&self, root: &Path, permit: ScopedPermit) -> Result<Box<dyn Conversation>, ToolError> {
        self.0.lock().unwrap().push(root.to_owned());
        Ok(Box::new(Session(root.to_owned(), permit)))
    }
}

impl Conversation for Session {
    fn turn(&self, _: ExecutionContext, prompt: String) -> HarnessFuture<'_, Report> {
        Box::pin(async move {
            if prompt == "edit" {
                fs::write(self.0.join("tracked"), "delegated\n").unwrap();
            }
            Report::from(prompt)
        })
    }
    fn is_alive(&self) -> bool {
        true
    }
    fn close(&self) -> HarnessFuture<'_, ()> {
        let _ = &self.1;
        Box::pin(async {})
    }
}

struct Repo {
    root: TempDir,
    state: TempDir,
    recorder: Arc<Recorder>,
}

impl Repo {
    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(["-c", "user.name=Test", "-c", "user.email=test@example.org"])
            .args(args)
            .current_dir(&self.root.0)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    }
    fn new() -> Self {
        let repo = Self {
            root: TempDir::new("managed"),
            state: TempDir::new("managed-state"),
            recorder: Arc::default(),
        };
        repo.git(&["init", "-b", "main"]);
        for (name, text) in [
            ("tracked", "head\n"),
            ("gone", "base"),
            ("delete", "remove me"),
            (".gitignore", "ignored\n"),
        ] {
            fs::write(repo.root.0.join(name), text).unwrap();
        }
        repo.git(&["add", "."]);
        repo.git(&["commit", "-m", "initial"]);
        fs::write(repo.root.0.join("tracked"), "staged\n").unwrap();
        repo.git(&["add", "tracked"]);
        fs::write(repo.root.0.join("tracked"), "visible\n").unwrap();
        fs::remove_file(repo.root.0.join("gone")).unwrap();
        for path in ["chosen", "other", "ignored", ".env"] {
            fs::write(repo.root.0.join(path), path).unwrap();
        }
        repo
    }
    fn engine(&self, id: &str, caps: Capabilities) -> Arc<Mount> {
        let grant = PresetGrant {
            fingerprint: "a".repeat(64),
            workspaces: [WorkspaceMode::Worktree].into(),
        };
        let mut grants = ExtensionGrants::default();
        grants.agents.insert("coder".into(), grant);
        Arc::new(
            Mount::open(&self.root.0, caps)
                .unwrap()
                .with_state_dir(&self.state.0, id)
                .unwrap()
                .with_extensions(
                    grants,
                    [(
                        "coder".to_owned(),
                        self.recorder.clone() as Arc<dyn Harness>,
                    )]
                    .into(),
                    Default::default(),
                )
                .unwrap(),
        )
    }
    fn tree(&self) -> PathBuf {
        self.recorder.0.lock().unwrap().last().unwrap().clone()
    }
}

async fn facts(engine: &Arc<Mount>, tool: &str, args: Value) -> Value {
    match engine.call(tool, args).await {
        ToolOutcome::Report {
            structured,
            is_error: false,
            ..
        } => Value::Object(structured),
        other => panic!("{other:?}"),
    }
}

fn start() -> Value {
    json!({"action":"start","provider":"coder","task":"inspect","request_key":"work"})
}
fn review(id: &Value) -> Value {
    json!({"action":"diff","worktree_id":id})
}
fn apply(review: &Value, paths: &[&str]) -> Value {
    json!({"action":"apply","change_id":review["change_id"],"paths":paths})
}

#[tokio::test]
async fn checkout_requires_edit_and_lists_the_managed_id() {
    let repo = Repo::new();
    let checkout = json!({"action":"checkout","path":"."});
    let ro = repo.engine("ro", Capabilities::read_only());
    call_err(
        &ro,
        "worktrees",
        checkout.clone(),
        ToolErrorCode::PermissionDenied,
    )
    .await;
    let engine = repo.engine("rw", Capabilities::read_write());
    let initial = call_ok(&engine, "worktrees", json!({"action":"list","path":"."})).await;
    assert_eq!(initial.lines().count(), 2);
    assert!(initial.ends_with("[main]\n"), "{initial}");
    let created = facts(&engine, "worktrees", checkout).await;
    let listed = call_ok(&engine, "worktrees", json!({"action":"list"})).await;
    assert!(listed.contains(created["worktree_id"].as_str().unwrap()));
}

#[tokio::test]
async fn checkout_has_a_separate_home_removed_with_the_copy() {
    let repo = Repo::new();
    fs::write(repo.root.0.join(".envrc"), "use flake").unwrap();
    repo.git(&["add", ".envrc"]);
    repo.git(&["commit", "-m", "version dev environment"]);
    let engine = repo.engine("home", Capabilities::read_edit_exec());
    if !engine.capabilities().exec {
        return;
    }
    let created = facts(
        &engine,
        "worktrees",
        json!({"action":"checkout","path":"."}),
    )
    .await;
    let path = created["path"].as_str().unwrap();
    let run = async |cwd: &str, script: &str| {
        let result = call_ok(
            &engine,
            "run_command",
            json!({
                "cwd":cwd,"program":"sh","args":["-ec",script]
            }),
        )
        .await;
        assert!(result.contains("exit=0"), "{result}");
    };
    let config = call_ok(
        &engine,
        "read_files",
        json!({"files":[{"path":format!("{path}/.envrc")}]}),
    )
    .await;
    assert!(config.contains("use flake"));
    run(
        path,
        "test \"$PWD\" = /workspace && test -f .envrc && test ! -s .envrc",
    )
    .await;
    run(".", r#"touch "$HOME/parent""#).await;
    run(
        path,
        r#"test ! -e "$HOME/parent"
        touch "$HOME/copy""#,
    )
    .await;
    run(path, r#"test -f "$HOME/copy""#).await;
    let owner = fs::read_dir(repo.state.0.join("worktrees"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let state = owner.join(created["worktree_id"].as_str().unwrap());
    assert!(state.join("home/copy").is_file());
    facts(
        &engine,
        "worktrees",
        json!({"action":"remove","worktree_id":created["worktree_id"]}),
    )
    .await;
    assert!(!state.exists());
    run(".", r#"test -f "$HOME/parent""#).await;
}

#[tokio::test]
async fn current_requires_opt_in_for_files_left_on_disk_after_index_removal() {
    let repo = Repo::new();
    repo.git(&["rm", "--cached", "delete"]);
    fs::write(repo.root.0.join("delete"), "untracked").unwrap();
    let engine = repo.engine("a", Capabilities::read_write());
    let mut input = start();
    input["base"] = json!("current");
    facts(&engine, "subagent", input.clone()).await;
    assert!(!repo.tree().join("delete").exists());
    input["request_key"] = json!("selected");
    input["include_untracked"] = json!(["delete"]);
    facts(&engine, "subagent", input).await;
    assert_eq!(fs::read(repo.tree().join("delete")).unwrap(), b"untracked");
}

#[tokio::test]
async fn current_freezes_visible_files_and_delivers_selected_versions_without_touching_the_index() {
    let repo = Repo::new();
    let main = &repo.root.0;
    let index = fs::read(main.join(".git/index")).unwrap();
    let engine = repo.engine("a", Capabilities::read_edit_delete());
    let mut input = start();
    input["base"] = json!("current");
    input["include_untracked"] = json!(["chosen"]);
    let (first, retry) = tokio::join!(
        facts(&engine, "subagent", input.clone()),
        facts(&engine, "subagent", input)
    );
    let id = &first["worktree_id"];
    assert!(id.is_string());
    let recovered = facts(
        &engine,
        "jobs",
        json!({"action":"recover","request_key":"work"}),
    )
    .await;
    for field in ["worktree_id", "agent_id", "job_id"] {
        assert_eq!(first[field], retry[field]);
        assert_eq!(first[field], recovered[field]);
    }
    assert_eq!(repo.recorder.0.lock().unwrap().len(), 1);
    let tree = repo.tree();
    assert!(!tree.starts_with(main));
    assert_eq!(
        fs::read_to_string(tree.join("tracked")).unwrap(),
        "visible\n"
    );
    assert_eq!(fs::read_to_string(tree.join("chosen")).unwrap(), "chosen");
    for path in ["ignored", "other", ".env", "gone"] {
        assert!(!tree.join(path).exists());
    }
    assert_eq!(
        facts(&engine, "worktrees", review(id)).await["files"],
        json!([])
    );
    let next = facts(
        &engine,
        "subagent",
        json!({"action":"message","message":"edit","agent_id":first["agent_id"]}),
    )
    .await;
    assert_eq!(next["worktree_id"], *id);
    assert_ne!(next["job_id"], first["job_id"]);
    fs::write(tree.join("added"), "new").unwrap();
    fs::remove_file(tree.join("delete")).unwrap();
    let remove = json!({"action":"remove","worktree_id":id});
    call_err(&engine, "worktrees", remove.clone(), ToolErrorCode::Busy).await;
    facts(
        &engine,
        "subagent",
        json!({"action":"close","agent_id":first["agent_id"]}),
    )
    .await;
    let frozen = facts(&engine, "worktrees", review(id)).await;
    assert_eq!(frozen["files"].as_array().unwrap().len(), 3);
    let files = frozen["files"].as_array().unwrap();
    assert!(
        files
            .iter()
            .any(|f| f["path"] == "added" && f["kind"] == "added")
    );
    let tracked = files.iter().find(|f| f["path"] == "tracked").unwrap();
    assert!(tracked.get("preview").is_none());
    let preview = call_ok(&engine, "worktrees", review(id)).await;
    assert!(preview.contains("\ndiff --git "));
    assert!(preview.contains("-visible") && preview.contains("+delegated"));
    assert!(!preview.contains("-head"));
    let other = repo.engine("b", Capabilities::read_edit_delete());
    for args in [review(id), apply(&frozen, &["added"]), remove.clone()] {
        call_err(&other, "worktrees", args, ToolErrorCode::Conflict).await;
    }
    assert!(
        !call_ok(&other, "worktrees", json!({"action":"list"}))
            .await
            .contains(id.as_str().unwrap())
    );
    call_err(
        &engine,
        "worktrees",
        apply(&frozen, &["gone"]),
        ToolErrorCode::InvalidInput,
    )
    .await;
    let both = apply(&frozen, &["added", "tracked"]);
    fs::write(tree.join("tracked"), "revised").unwrap();
    call_err(&engine, "worktrees", both.clone(), ToolErrorCode::Conflict).await;
    assert!(!main.join("added").exists());
    fs::write(tree.join("tracked"), "delegated\n").unwrap();
    fs::write(main.join("tracked"), "concurrent").unwrap();
    call_err(&engine, "worktrees", both.clone(), ToolErrorCode::Conflict).await;
    assert!(!main.join("added").exists());
    assert_eq!(
        fs::read_to_string(main.join("tracked")).unwrap(),
        "concurrent"
    );
    fs::write(main.join("tracked"), "visible\n").unwrap();
    facts(&engine, "worktrees", both.clone()).await;
    assert_eq!(
        facts(&engine, "worktrees", both).await["unchanged"],
        json!(["added", "tracked"])
    );
    assert_eq!(
        fs::read_to_string(main.join("tracked")).unwrap(),
        "delegated\n"
    );
    assert!(main.join("delete").exists());
    call_err(
        &engine,
        "worktrees",
        remove.clone(),
        ToolErrorCode::Conflict,
    )
    .await;
    facts(&engine, "worktrees", apply(&frozen, &["delete"])).await;
    assert!(!main.join("delete").exists());
    facts(&engine, "worktrees", remove).await;
    assert!(!tree.exists());
    assert_eq!(fs::read(main.join(".git/index")).unwrap(), index);
}

#[tokio::test]
async fn head_does_not_inherit_edits_and_deletions_require_delete() {
    let repo = Repo::new();
    let engine = repo.engine("a", Capabilities::read_write());
    let first = facts(&engine, "subagent", start()).await;
    assert_eq!(first["base"], "head");
    let tree = repo.tree();
    assert_eq!(fs::read_to_string(tree.join("tracked")).unwrap(), "head\n");
    assert!(tree.join("gone").exists());
    fs::write(tree.join("tracked"), "new").unwrap();
    fs::remove_file(tree.join("delete")).unwrap();
    fs::write(tree.join("added"), "new").unwrap();
    let frozen = facts(&engine, "worktrees", review(&first["worktree_id"])).await;
    call_err(
        &engine,
        "worktrees",
        apply(&frozen, &["tracked"]),
        ToolErrorCode::Conflict,
    )
    .await;
    call_err(
        &engine,
        "worktrees",
        apply(&frozen, &["added", "delete"]),
        ToolErrorCode::PermissionDenied,
    )
    .await;
    assert!(!repo.root.0.join("added").exists());
    assert!(repo.root.0.join("delete").exists());
    assert_eq!(
        fs::read_to_string(repo.root.0.join("tracked")).unwrap(),
        "visible\n"
    );
}

#[tokio::test]
async fn restart_preserves_current_baseline_but_invalidates_reviews_and_checks_saved_identity() {
    let repo = Repo::new();
    let engine = repo.engine("a", Capabilities::read_edit_delete());
    let mut input = start();
    input["base"] = json!("current");
    input["task"] = json!("edit");
    let id = facts(&engine, "subagent", input).await["worktree_id"].clone();
    let tree = repo.tree();
    let old = facts(&engine, "worktrees", review(&id)).await;
    engine.stop();
    engine.drain().await;
    drop(engine);
    let engine = repo.engine("a", Capabilities::read_edit_delete());
    assert_eq!(
        facts(&engine, "worktrees", json!({"action":"list"})).await["worktree_ids"],
        json!([id])
    );
    call_err(
        &engine,
        "worktrees",
        apply(&old, &["tracked"]),
        ToolErrorCode::Conflict,
    )
    .await;
    let fresh = facts(&engine, "worktrees", review(&id)).await;
    assert_ne!(old["change_id"], fresh["change_id"]);
    assert_eq!(old["files"], fresh["files"]);
    assert!(
        call_ok(&engine, "worktrees", review(&id))
            .await
            .contains("-visible")
    );
    let parent = tree.parent().unwrap();
    let remove = json!({"action":"remove","worktree_id":id,"discard":true});
    fs::rename(&tree, parent.join("original")).unwrap();
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("mine"), "preserve").unwrap();
    call_err(
        &engine,
        "worktrees",
        remove.clone(),
        ToolErrorCode::Conflict,
    )
    .await;
    assert_eq!(fs::read(tree.join("mine")).unwrap(), b"preserve");
    fs::rename(&tree, parent.join("unrelated")).unwrap();
    fs::rename(parent.join("original"), &tree).unwrap();
    fs::write(parent.join("manifest"), "incomplete").unwrap();
    for args in [remove, review(&id), apply(&fresh, &["tracked"])] {
        call_err(&engine, "worktrees", args, ToolErrorCode::Conflict).await;
    }
    assert_eq!(fs::read(tree.join("tracked")).unwrap(), b"delegated\n");
    assert_eq!(fs::read(repo.root.0.join("tracked")).unwrap(), b"visible\n");
}

#[tokio::test]
async fn truncated_preview_has_a_complete_output_and_links_cannot_cross_roots() {
    let repo = Repo::new();
    let engine = repo.engine("a", Capabilities::read_edit_delete());
    let id = facts(&engine, "subagent", start()).await["worktree_id"].clone();
    let tree = repo.tree();
    let body = format!("{}\nlast line\n", "line\n".repeat(25_000));
    fs::write(tree.join("large"), &body).unwrap();
    let frozen = facts(&engine, "worktrees", review(&id)).await;
    assert_eq!(frozen["files"][0]["truncated"], true);
    assert_eq!(frozen["truncated"], true);
    let meta = &frozen["outputs"][0];
    let chunk = engine
        .call(
            "read_files",
            json!({"files":[{"path":meta["path"],"offset":0,"max_bytes":262144}]}),
        )
        .await;
    let ToolOutcome::Report { content, .. } = &chunk else {
        panic!("{chunk:?}")
    };
    let mcptun_protocol::ContentBlock::Text { text } = &content[1] else {
        panic!("expected bytes")
    };
    let diff = text.as_bytes();
    assert_eq!(diff.len(), meta["length"].as_u64().unwrap() as usize);
    assert!(diff.ends_with(b"+last line\n"));
    fs::remove_file(tree.join("large")).unwrap();
    symlink(repo.root.0.join(".env"), tree.join("large")).unwrap();
    for args in [review(&id), apply(&frozen, &["large"])] {
        call_err(&engine, "worktrees", args, ToolErrorCode::PermissionDenied).await;
    }
    assert!(!repo.root.0.join("large").exists());
}

#[tokio::test]
async fn unsafe_or_ignored_inputs_never_launch_the_harness() {
    let repo = Repo::new();
    let engine = repo.engine("a", Capabilities::read_write());
    for path in ["ignored", "tracked", ".env", "../secret", "other*"] {
        let result = engine.call("subagent",json!({"action":"start","provider":"coder","task":"work","base":"current","include_untracked":[path]})).await;
        assert!(
            matches!(
                result,
                ToolOutcome::Rejected { .. } | ToolOutcome::Report { is_error: true, .. }
            ),
            "{result:?}"
        );
    }
    repo.git(&["add", ".env"]);
    repo.git(&["commit", "-m", "sensitive"]);
    let result = engine.call("subagent", start()).await;
    assert!(
        matches!(result, ToolOutcome::Report { is_error: true, .. }),
        "{result:?}"
    );
    assert!(repo.recorder.0.lock().unwrap().is_empty());
    assert_eq!(
        repo.git(&["worktree", "list", "--porcelain"])
            .matches("worktree ")
            .count(),
        1
    );
}

#[tokio::test]
async fn collection_checkout_routes_review_and_releases_idle_leases() {
    let repo = Repo::new();
    let dir = TempDir::new("parent");
    fs::rename(&repo.root.0, dir.0.join("project")).unwrap();
    let approved = mcptun_engine::Collection::discover(&dir.0).unwrap();
    let engine = Arc::new(
        Mount::open_collection(&dir.0, Capabilities::read_write(), approved)
            .unwrap()
            .with_state_dir(&repo.state.0, "collection")
            .unwrap(),
    );
    let created = facts(
        &engine,
        "worktrees",
        json!({"action":"checkout","path":"project"}),
    )
    .await;
    let id = &created["worktree_id"];
    let path = format!(".worktrees/{}/new", id.as_str().unwrap());
    call_ok(
        &engine,
        "change_files",
        json!({"writes":[{"path":path,"content":"delivered"}]}),
    )
    .await;
    assert!(!dir.0.join("project/new").exists());
    let frozen = facts(&engine, "worktrees", review(id)).await;
    facts(&engine, "worktrees", apply(&frozen, &["new"])).await;
    assert_eq!(
        fs::read_to_string(dir.0.join("project/new")).unwrap(),
        "delivered"
    );
    facts(
        &engine,
        "worktrees",
        json!({"action":"remove","worktree_id":id}),
    )
    .await;
    call_err(
        &engine,
        "read_files",
        json!({"files":[{"path":path}]}),
        ToolErrorCode::Conflict,
    )
    .await;
}
