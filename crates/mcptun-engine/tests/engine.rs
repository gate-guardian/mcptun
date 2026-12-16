use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mcptun_engine::exec::{ExecArgs, exec_command};
use mcptun_engine::{SandboxBackend, ToolError, WorkspaceEngine, WorkspaceRoot, run_doctor};
use mcptun_protocol::{Capabilities, ToolErrorCode, ToolOutcome};
use serde_json::json;
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("mcptun-test-{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn call_ok(engine: &Arc<WorkspaceEngine>, tool: &str, args: serde_json::Value) -> String {
    match engine.call(tool, args).await {
        ToolOutcome::Ok { text } => text,
        ToolOutcome::Err { status, message } => {
            panic!("{tool} failed ({status:?}): {message}");
        }
    }
}

async fn call_err(
    engine: &Arc<WorkspaceEngine>,
    tool: &str,
    args: serde_json::Value,
    expected: ToolErrorCode,
) -> String {
    match engine.call(tool, args).await {
        ToolOutcome::Err { status, message } => {
            assert_eq!(status, expected, "{tool} unexpected code: {message}");
            message
        }
        ToolOutcome::Ok { text } => panic!("{tool} unexpectedly succeeded: {text}"),
    }
}

async fn read_sha(engine: &Arc<WorkspaceEngine>, path: &str) -> String {
    let text = call_ok(engine, "read_files", json!({ "files": [{ "path": path }] })).await;
    extract_labeled_token(&text, "sha256: ")
}

fn extract_labeled_token(text: &str, marker: &str) -> String {
    let rest = text
        .split(marker)
        .nth(1)
        .unwrap_or_else(|| panic!("missing '{marker}' in text:\n{text}"));
    rest.split([',', ')', ' ', '\n', '\r'])
        .next()
        .unwrap()
        .to_string()
}

fn extract_header_id(text: &str, prefix: &str) -> String {
    let rest = text
        .strip_prefix(prefix)
        .unwrap_or_else(|| panic!("expected prefix '{prefix}' in:\n{text}"));
    rest.split([' ', '\n']).next().unwrap().to_string()
}

#[tokio::test]
async fn boundary_blocks_traversal_absolute_and_external_symlinks() {
    let ws = TempDir::new("ws");
    let outside = TempDir::new("outside");
    fs::write(outside.0.join("secret.txt"), "top-secret").unwrap();
    fs::write(ws.0.join("hello.txt"), "line1\nline2\n").unwrap();
    symlink(outside.0.join("secret.txt"), ws.0.join("escape_link.txt")).unwrap();
    symlink(ws.0.join("hello.txt"), ws.0.join("internal_link.txt")).unwrap();

    let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap());

    call_err(
        &engine,
        "read_files",
        json!({ "files": [{ "path": "../outside/secret.txt" }] }),
        ToolErrorCode::PermissionDenied,
    )
    .await;

    call_err(
        &engine,
        "read_files",
        json!({ "files": [{ "path": "/etc/passwd" }] }),
        ToolErrorCode::PermissionDenied,
    )
    .await;

    call_err(
        &engine,
        "read_files",
        json!({ "files": [{ "path": "escape_link.txt" }] }),
        ToolErrorCode::PermissionDenied,
    )
    .await;

    let int = call_ok(
        &engine,
        "read_files",
        json!({ "files": [{ "path": "internal_link.txt" }] }),
    )
    .await;
    assert!(int.contains("1: line1"), "text={int}");
}

#[tokio::test]
async fn list_read_and_search_respect_limits_and_gitignore() {
    let ws = TempDir::new("search");
    fs::write(ws.0.join(".gitignore"), "ignored.log\n").unwrap();
    fs::write(ws.0.join("ignored.log"), "needle_token\n").unwrap();
    fs::write(ws.0.join("binary.bin"), b"\x00\x01needle_token\x02").unwrap();
    fs::create_dir_all(ws.0.join("src")).unwrap();
    fs::write(
        ws.0.join("src/main.rs"),
        "fn main() {\n    println!(\"needle_token\");\n}\n",
    )
    .unwrap();

    let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap());

    let list = call_ok(&engine, "list_dir", json!({})).await;
    assert!(list.contains("dir\t-\tsrc/"), "list={list}");
    assert!(list.contains("file\t"), "list={list}");
    assert!(list.contains("\t.gitignore"), "list={list}");

    let read = call_ok(
        &engine,
        "read_files",
        json!({ "files": [{ "path": "src/main.rs", "start_line": 2, "end_line": 2 }] }),
    )
    .await;
    assert!(
        read.contains("2:     println!(\"needle_token\");"),
        "read={read}"
    );

    let search = call_ok(&engine, "search", json!({ "pattern": "needle_token" })).await;
    assert!(search.contains("src/main.rs:2:"), "search={search}");
    assert!(!search.contains("ignored.log"), "search={search}");
    assert!(!search.contains("binary.bin"), "search={search}");
}

#[tokio::test]
async fn edit_files_enforces_capability_hash_conflict_and_atomic_diff() {
    let ws = TempDir::new("edit");
    fs::write(ws.0.join("cfg.toml"), "mode = \"dev\"\nport = 8080\n").unwrap();

    let ro = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap());
    call_err(
        &ro,
        "edit_files",
        json!({
            "changes": [
                { "kind": "patch", "path": "cfg.toml", "expected_sha256": "deadbeef",
                  "edits": [{ "old_string": "dev", "new_string": "prod" }] }
            ]
        }),
        ToolErrorCode::PermissionDenied,
    )
    .await;

    let rw = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_write()).unwrap());
    let sha = read_sha(&rw, "cfg.toml").await;

    let conflict_msg = call_err(
        &rw,
        "edit_files",
        json!({
            "changes": [
                { "kind": "patch", "path": "cfg.toml",
                  "expected_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
                  "edits": [{ "old_string": "8080", "new_string": "9090" }] }
            ]
        }),
        ToolErrorCode::Conflict,
    )
    .await;
    assert!(conflict_msg.contains("re-read the file before editing"));

    let ok = call_ok(
        &rw,
        "edit_files",
        json!({
            "changes": [
                { "kind": "patch", "path": "cfg.toml", "expected_sha256": sha,
                  "edits": [{ "old_string": "port = 8080", "new_string": "port = 9090" }] }
            ]
        }),
    )
    .await;
    assert!(ok.contains("## patched cfg.toml"), "ok={ok}");
    assert!(
        ok.contains("-port = 8080") && ok.contains("+port = 9090"),
        "ok={ok}"
    );
    assert_eq!(
        fs::read_to_string(ws.0.join("cfg.toml")).unwrap(),
        "mode = \"dev\"\nport = 9090\n"
    );
}

#[tokio::test]
async fn find_files_respects_gitignore_depth_glob_limits_and_symlinks() {
    let ws = TempDir::new("find");
    let outside = TempDir::new("find-outside");
    fs::write(outside.0.join("secret.rs"), "fn secret() {}").unwrap();

    fs::write(ws.0.join(".gitignore"), "target/\n*.log\n").unwrap();
    fs::create_dir_all(ws.0.join(".git")).unwrap();
    fs::write(ws.0.join(".git/config"), "[core]\n").unwrap();
    fs::create_dir_all(ws.0.join("target/debug")).unwrap();
    fs::write(ws.0.join("target/debug/out.rs"), "ignored").unwrap();
    fs::write(ws.0.join("debug.log"), "ignored").unwrap();
    fs::create_dir_all(ws.0.join("crates/a/src")).unwrap();
    fs::write(ws.0.join("crates/a/Cargo.toml"), "[package]\nname=\"a\"\n").unwrap();
    fs::write(ws.0.join("crates/a/src/lib.rs"), "pub fn a() {}\n").unwrap();
    fs::write(ws.0.join("Cargo.toml"), "[workspace]\n").unwrap();
    symlink(outside.0.join("secret.rs"), ws.0.join("leak.rs")).unwrap();

    let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap());

    let all = call_ok(&engine, "find_files", json!({})).await;
    assert!(all.contains("Cargo.toml"));
    assert!(all.contains("crates/a/Cargo.toml"));
    assert!(all.contains("crates/a/src/lib.rs"));
    assert!(!all.contains("target/debug"));
    assert!(!all.contains(".git/"));
    assert!(!all.contains("debug.log"));
    assert!(!all.contains("leak.rs"));

    let depth1 = call_ok(&engine, "find_files", json!({ "max_depth": 1 })).await;
    assert!(depth1.contains("dir\t-\tcrates/"), "depth1={depth1}");
    assert!(!depth1.contains("crates/a/Cargo.toml"), "depth1={depth1}");

    let gl = call_ok(&engine, "find_files", json!({ "glob": "*.rs" })).await;
    assert!(gl.contains("crates/a/src/lib.rs"), "gl={gl}");
    assert!(!gl.contains("Cargo.toml"), "gl={gl}");

    let lim = call_ok(&engine, "find_files", json!({ "max_results": 2 })).await;
    assert!(lim.contains("2 entries, truncated"), "lim={lim}");
}

#[tokio::test]
async fn read_files_batches_enforce_shared_budget_and_fail_closed() {
    let ws = TempDir::new("read-many");
    let outside = TempDir::new("read-many-outside");
    fs::write(outside.0.join("secret.txt"), "top-secret").unwrap();
    fs::write(ws.0.join("a.txt"), "alpha1\nalpha2\nalpha3\n").unwrap();
    fs::write(ws.0.join("b.txt"), "beta1\nbeta2\n").unwrap();
    symlink(outside.0.join("secret.txt"), ws.0.join("escape.txt")).unwrap();

    let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap());

    let ok = call_ok(
        &engine,
        "read_files",
        json!({
            "files": [
                { "path": "a.txt", "start_line": 2, "end_line": 3 },
                { "path": "missing.txt" },
                { "path": "b.txt" }
            ]
        }),
    )
    .await;
    assert!(ok.contains("## a.txt"), "ok={ok}");
    assert!(ok.contains("2: alpha2\n3: alpha3"), "ok={ok}");
    assert!(ok.contains("## missing.txt [error:"), "ok={ok}");
    assert!(
        ok.contains("## b.txt") && ok.contains("1: beta1"),
        "ok={ok}"
    );

    let exhausted = call_ok(
        &engine,
        "read_files",
        json!({
            "files": [
                { "path": "a.txt" },
                { "path": "b.txt", "start_line": 2 }
            ],
            "max_bytes": 20
        }),
    )
    .await;
    assert!(exhausted.contains("truncated"), "exhausted={exhausted}");
    assert!(
        exhausted.contains("## b.txt [skipped: budget exhausted, next_start_line: 2]"),
        "exhausted={exhausted}"
    );

    call_err(
        &engine,
        "read_files",
        json!({
            "files": [
                { "path": "a.txt" },
                { "path": "../read-many-outside/secret.txt" }
            ],
            "max_bytes": 1
        }),
        ToolErrorCode::PermissionDenied,
    )
    .await;

    call_err(
        &engine,
        "read_files",
        json!({
            "files": [
                { "path": "a.txt" },
                { "path": "escape.txt" }
            ],
            "max_bytes": 1
        }),
        ToolErrorCode::PermissionDenied,
    )
    .await;
}

#[tokio::test]
async fn read_files_known_and_expected_sha256_gate_content() {
    let ws = TempDir::new("read-sha");
    fs::write(ws.0.join("page.txt"), "p1\np2\np3\n").unwrap();

    let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap());
    let sha = read_sha(&engine, "page.txt").await;

    let unchanged = call_ok(
        &engine,
        "read_files",
        json!({ "files": [{ "path": "page.txt", "known_sha256": sha }] }),
    )
    .await;
    assert!(unchanged.contains("unchanged, sha256:"), "text={unchanged}");
    assert!(!unchanged.contains("1: p1"), "text={unchanged}");

    let batch = call_ok(
        &engine,
        "read_files",
        json!({
            "files": [
                { "path": "page.txt", "expected_sha256": "deadbeef" },
                { "path": "page.txt" }
            ],
            "include_sha256": false
        }),
    )
    .await;
    assert!(
        batch.contains(&format!("[conflict: file changed, current sha256: {sha}]")),
        "batch={batch}"
    );

    let hard = call_err(
        &engine,
        "read_files",
        json!({ "files": [{ "path": "page.txt", "expected_sha256": "deadbeef" }] }),
        ToolErrorCode::Conflict,
    )
    .await;
    assert!(hard.contains("re-read the file from the beginning"));

    let part = call_ok(
        &engine,
        "read_files",
        json!({ "files": [{ "path": "page.txt", "max_bytes": 8 }] }),
    )
    .await;
    let next: usize = extract_labeled_token(&part, "next_start_line: ")
        .parse()
        .unwrap();
    fs::write(ws.0.join("page.txt"), "p1\np2\np3-CHANGED\n").unwrap();
    call_err(
        &engine,
        "read_files",
        json!({
            "files": [{ "path": "page.txt", "start_line": next, "expected_sha256": sha }]
        }),
        ToolErrorCode::Conflict,
    )
    .await;
}

#[tokio::test]
async fn edit_files_supports_multi_hunk_write_move_delete_and_rollback_safety() {
    let ws = TempDir::new("multi-edit");
    let outside = TempDir::new("edit-outside");
    fs::write(outside.0.join("ext.txt"), "ext").unwrap();
    fs::write(
        ws.0.join("lib.rs"),
        "use a;\n\nfn main() {\n    old();\n}\n",
    )
    .unwrap();
    fs::create_dir_all(ws.0.join(".git/hooks")).unwrap();
    fs::write(ws.0.join(".git/config"), "[core]\n").unwrap();
    symlink(outside.0.join("ext.txt"), ws.0.join("ext_link.txt")).unwrap();

    let rw = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_write()).unwrap());
    let sha = read_sha(&rw, "lib.rs").await;

    call_err(
        &rw,
        "edit_files",
        json!({
            "changes": [
                { "kind": "patch", "path": "lib.rs", "expected_sha256": sha,
                  "edits": [
                      { "old_string": "use a;", "new_string": "use b;" },
                      { "old_string": "nonexistent();", "new_string": "x();" }
                  ] }
            ]
        }),
        ToolErrorCode::InvalidInput,
    )
    .await;
    assert_eq!(
        fs::read_to_string(ws.0.join("lib.rs")).unwrap(),
        "use a;\n\nfn main() {\n    old();\n}\n"
    );

    let ok = call_ok(
        &rw,
        "edit_files",
        json!({
            "changes": [
                { "kind": "patch", "path": "lib.rs", "expected_sha256": sha,
                  "edits": [
                      { "old_string": "use a;", "new_string": "use b;" },
                      { "old_string": "old();", "new_string": "new();" }
                  ] },
                { "kind": "write", "path": "nested/new.txt", "content": "v1\n" }
            ]
        }),
    )
    .await;
    assert!(
        ok.contains("## patched lib.rs (edits: 2, replacements: 2"),
        "ok={ok}"
    );
    assert!(ok.contains("## created nested/new.txt"), "ok={ok}");
    assert_eq!(
        fs::read_to_string(ws.0.join("lib.rs")).unwrap(),
        "use b;\n\nfn main() {\n    new();\n}\n"
    );
    assert_eq!(
        fs::read_to_string(ws.0.join("nested/new.txt")).unwrap(),
        "v1\n"
    );

    // Self-healing overwrite conflict shows current sha256
    let new_sha = read_sha(&rw, "nested/new.txt").await;
    let missing_sha_err = call_err(
        &rw,
        "edit_files",
        json!({
            "changes": [{ "kind": "write", "path": "nested/new.txt", "content": "v2\n" }]
        }),
        ToolErrorCode::Conflict,
    )
    .await;
    assert!(missing_sha_err.contains(&new_sha));

    // Delete requires delete capability; .git & external symlinks remain denied
    call_err(
        &rw,
        "edit_files",
        json!({ "changes": [{ "kind": "delete", "path": "nested/new.txt", "expected_sha256": new_sha }] }),
        ToolErrorCode::PermissionDenied,
    )
    .await;
    call_err(
        &rw,
        "edit_files",
        json!({ "changes": [{ "kind": "write", "path": ".git/hooks/pre-commit", "content": "x" }] }),
        ToolErrorCode::PermissionDenied,
    )
    .await;
    call_err(
        &rw,
        "edit_files",
        json!({ "changes": [{ "kind": "move", "from": "ext_link.txt", "to": "stolen.txt" }] }),
        ToolErrorCode::PermissionDenied,
    )
    .await;

    let rwd = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_edit_delete()).unwrap());
    let del_ok = call_ok(
        &rwd,
        "edit_files",
        json!({ "changes": [{ "kind": "delete", "path": "nested/new.txt", "expected_sha256": new_sha }] }),
    )
    .await;
    assert!(
        del_ok.contains("## deleted nested/new.txt"),
        "del_ok={del_ok}"
    );
    assert!(!ws.0.join("nested/new.txt").exists());
}

#[test]
fn doctor_smoke_test() {
    let report = run_doctor(Some(Path::new(".")));
    assert!(!report.os.is_empty());
    let ws = report.workspace_check.as_ref().unwrap();
    assert!(ws.readable);
    assert!(ws.sensitive_scan.is_some());
    assert_eq!(ws.capability_resolutions.len(), 3);
    if matches!(report.sandbox, SandboxBackend::Unavailable { .. }) {
        assert!(
            ws.capability_resolutions
                .iter()
                .all(|scenario| !scenario.resolution.effective.exec)
        );
        assert!(report.recommendation.is_some());
    }
    if matches!(
        report.sandbox,
        SandboxBackend::Bubblewrap {
            net_isolated: true,
            ..
        }
    ) {
        assert!(report.recommendation.is_none());
    }
}

#[tokio::test]
async fn exec_command_enforces_capability_gate_and_validation() {
    let ws = TempDir::new("exec-gate");
    fs::write(ws.0.join("hello.txt"), "hello\n").unwrap();

    let ro = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap());
    call_err(
        &ro,
        "run_command",
        json!({ "action": "run", "program": "cat", "args": ["hello.txt"] }),
        ToolErrorCode::PermissionDenied,
    )
    .await;

    let re = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_exec()).unwrap());
    call_err(
        &re,
        "run_command",
        json!({ "action": "run", "program": "/bin/cat", "args": ["hello.txt"] }),
        ToolErrorCode::PermissionDenied,
    )
    .await;

    call_err(
        &re,
        "run_command",
        json!({ "action": "run", "program": "../outside.sh" }),
        ToolErrorCode::PermissionDenied,
    )
    .await;
}

#[tokio::test]
async fn exec_command_tier1_bwrap_enforces_ro_rw_git_env_net_timeout_and_truncation() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let backend = SandboxBackend::detect();
    let SandboxBackend::Bubblewrap { net_isolated, .. } = backend else {
        eprintln!("skipping Tier 1 Bubblewrap test (host sandbox={backend:?})");
        return;
    };
    if !net_isolated {
        eprintln!("skipping Tier 1 Bubblewrap no-network test (net_isolated=false)");
        return;
    }

    let ws = TempDir::new("exec-bwrap");
    fs::create_dir_all(ws.0.join(".git")).unwrap();
    fs::write(ws.0.join(".git/config"), "[core]\n").unwrap();
    fs::write(ws.0.join(".env"), "SECRET_KEY=supersecret\n").unwrap();
    fs::write(ws.0.join(".envrc"), "export SECRET=1\n").unwrap();
    fs::write(ws.0.join(".env.example"), "SECRET_KEY=changeme\n").unwrap();
    fs::write(ws.0.join(".env.sample"), "SAMPLE=1\n").unwrap();
    fs::write(ws.0.join(".env.template"), "TEMPLATE=1\n").unwrap();
    fs::write(ws.0.join(".env.dist"), "DIST=1\n").unwrap();
    fs::write(ws.0.join("data.txt"), "hello bwrap\n").unwrap();

    // Large nested layout (>2000 dirs, >6 depth, >64 sensitive files, plus .env in .git/target/node_modules).
    fs::create_dir_all(ws.0.join(".git/hooks")).unwrap();
    fs::write(ws.0.join(".git/hooks/.env"), "GIT_HOOK_SECRET=1\n").unwrap();
    fs::create_dir_all(ws.0.join("target/debug")).unwrap();
    fs::write(ws.0.join("target/debug/.env.local"), "TARGET_SECRET=1\n").unwrap();
    fs::create_dir_all(ws.0.join("node_modules/pkg")).unwrap();
    fs::write(ws.0.join("node_modules/pkg/.env"), "NM_SECRET=1\n").unwrap();
    for i in 0..2_050usize {
        fs::create_dir_all(ws.0.join(format!("tree/b_{:02}/d_{i:04}", i % 50))).unwrap();
    }
    let mut deep = ws.0.join("deep");
    for level in 0..9 {
        deep = deep.join(format!("l{level}"));
    }
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join(".env.prod"), "DEEP=1\n").unwrap();
    for i in 0..70usize {
        let d = ws.0.join(format!("bulk/s_{i:03}"));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join(".env"), format!("S={i}\n")).unwrap();
    }

    let re = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_exec()).unwrap());
    assert!(re.capabilities().exec);
    let deep_rel = format!(
        "{}/.env.prod",
        deep.strip_prefix(&ws.0).unwrap().to_string_lossy()
    );
    let text = call_ok(
        &re,
        "run_command",
        json!({
            "action": "run",
            "program": "sh",
            "args": ["-c", format!(
                "cat data.txt; echo ENV=$(wc -c < .env); echo RC=$(wc -c < .envrc); echo GITENV=$(wc -c < .git/hooks/.env); echo TGT=$(wc -c < target/debug/.env.local); echo NM=$(wc -c < node_modules/pkg/.env); echo DEEP=$(wc -c < {deep_rel}); echo B69=$(wc -c < bulk/s_069/.env); echo EX=$(cat .env.example) $(cat .env.sample) $(cat .env.template) $(cat .env.dist); echo HOME=$HOME"
            )]
        }),
    )
    .await;
    assert!(text.starts_with("# exec [bwrap] exit=0"), "text={text}");
    assert!(text.contains("hello bwrap"), "text={text}");
    assert!(text.contains("ENV=0"), "text={text}");
    assert!(text.contains("RC=0"), "text={text}");
    assert!(text.contains("GITENV=0"), "text={text}");
    assert!(text.contains("TGT=0"), "text={text}");
    assert!(text.contains("NM=0"), "text={text}");
    assert!(text.contains("DEEP=0"), "text={text}");
    assert!(text.contains("B69=0"), "text={text}");
    assert!(
        text.contains("EX=SECRET_KEY=changeme SAMPLE=1 TEMPLATE=1 DIST=1"),
        "text={text}"
    );
    assert!(text.contains("HOME=/tmp/mcptun-home"), "text={text}");

    let ro_write = call_ok(
        &re,
        "run_command",
        json!({ "action": "run", "program": "sh", "args": ["-c", "touch blocked.txt"] }),
    )
    .await;
    assert!(!ro_write.contains("exit=0"), "ro_write={ro_write}");
    assert!(!ws.0.join("blocked.txt").exists());

    // Network isolation (--unshare-net): blocks BOTH TCP and UDP.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicBool::new(false));
    let accepted_bg = Arc::clone(&accepted);
    let accept_task = tokio::spawn(async move {
        if listener.accept().await.is_ok() {
            accepted_bg.store(true, Ordering::SeqCst);
        }
    });
    let net_res = call_ok(
        &re,
        "run_command",
        json!({
            "action": "run",
            "program": "git",
            "args": ["ls-remote", format!("http://127.0.0.1:{port}/repo.git")]
        }),
    )
    .await;
    assert!(!net_res.contains("exit=0"), "net_res={net_res}");
    assert!(
        !accepted.load(Ordering::SeqCst),
        "TCP network must be isolated inside bwrap"
    );
    accept_task.abort();

    let udp_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp_sock.local_addr().unwrap().port();
    let udp_received = Arc::new(AtomicBool::new(false));
    let udp_received_bg = Arc::clone(&udp_received);
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        if udp_sock.recv_from(&mut buf).await.is_ok() {
            udp_received_bg.store(true, Ordering::SeqCst);
        }
    });
    let _udp_res = call_ok(
        &re,
        "run_command",
        json!({
            "action": "run",
            "program": "bash",
            "args": ["-c", format!("echo udp-ping >/dev/udp/127.0.0.1/{udp_port}")]
        }),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(
        !udp_received.load(Ordering::SeqCst),
        "host loopback UDP socket must never receive packets from isolated bwrap netns"
    );
    udp_task.abort();

    let ext_udp_res = call_ok(
        &re,
        "run_command",
        json!({
            "action": "run",
            "program": "bash",
            "args": ["-c", "echo udp-ping >/dev/udp/192.0.2.1/9"]
        }),
    )
    .await;
    assert!(
        !ext_udp_res.contains("exit=0") && ext_udp_res.contains("Network is unreachable"),
        "expected outbound UDP to fail with Network is unreachable, got ext_udp_res={ext_udp_res}"
    );

    // Unmaskable `.env` symlink / dir degrades exec at startup and fails closed at runtime.
    let bad_ws = TempDir::new("exec-bwrap-unmaskable");
    fs::create_dir_all(bad_ws.0.join(".env")).unwrap();
    let bad_eng = Arc::new(WorkspaceEngine::open(&bad_ws.0, Capabilities::read_exec()).unwrap());
    assert!(!bad_eng.capabilities().exec);
    call_err(
        &bad_eng,
        "run_command",
        json!({ "action": "run", "program": "echo", "args": ["nope"] }),
        ToolErrorCode::PermissionDenied,
    )
    .await;

    fs::create_dir_all(ws.0.join("dir_env_later/.env")).unwrap();
    call_err(
        &re,
        "run_command",
        json!({ "action": "run", "program": "echo", "args": ["blocked"] }),
        ToolErrorCode::PermissionDenied,
    )
    .await;
    fs::remove_dir_all(ws.0.join("dir_env_later")).unwrap();

    // Writable exec: workspace writes succeed, .git and .env stay locked
    let rwe = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_edit_exec()).unwrap());
    let rw_ok = call_ok(
        &rwe,
        "run_command",
        json!({
            "action": "run",
            "program": "sh",
            "args": ["-c", "echo created > ok.txt && (echo bad > .git/config 2>/dev/null; echo GIT=$?) && (rm -f .env 2>/dev/null; echo ENV_RM=$?)"]
        }),
    )
    .await;
    assert_eq!(
        fs::read_to_string(ws.0.join("ok.txt")).unwrap(),
        "created\n"
    );
    assert!(
        rw_ok.contains("GIT=1") || rw_ok.contains("GIT=2"),
        "rw_ok={rw_ok}"
    );
    assert!(rw_ok.contains("ENV_RM=1"), "rw_ok={rw_ok}");
    assert_eq!(
        fs::read_to_string(ws.0.join(".git/config")).unwrap(),
        "[core]\n"
    );
    assert_eq!(
        fs::read_to_string(ws.0.join(".env")).unwrap(),
        "SECRET_KEY=supersecret\n"
    );

    // Non-git workspace must NOT be polluted with a placeholder .git file
    let no_git_ws = TempDir::new("exec-bwrap-nogit");
    let rwe_nogit =
        Arc::new(WorkspaceEngine::open(&no_git_ws.0, Capabilities::read_edit_exec()).unwrap());
    let _ = call_ok(
        &rwe_nogit,
        "run_command",
        json!({ "action": "run", "program": "sh", "args": ["-c", "echo hi > a.txt"] }),
    )
    .await;
    assert!(no_git_ws.0.join("a.txt").exists());
    assert!(!no_git_ws.0.join(".git").exists());

    // Timeout and output truncation
    let to_res = call_ok(
        &re,
        "run_command",
        json!({ "action": "run", "program": "sleep", "args": ["10"], "timeout_ms": 250 }),
    )
    .await;
    assert!(to_res.contains("timed_out=true"), "to_res={to_res}");

    let trunc_res = call_ok(
        &re,
        "run_command",
        json!({ "action": "run", "program": "sh", "args": ["-c", "head -c 100000 /dev/zero | tr '\\0' 'x'"] }),
    )
    .await;
    assert!(
        trunc_res.contains("truncated=true"),
        "trunc_res={trunc_res}"
    );
    assert!(trunc_res.len() <= 48 * 1024 + 256);
}

#[tokio::test]
async fn exec_command_tier2_landlock_enforces_asymmetric_ro_containment_net_and_timeout() {
    let Some(abi) = mcptun_engine::doctor::probe_landlock_abi() else {
        eprintln!("skipping Tier 2 Landlock test (Landlock LSM unavailable on host)");
        return;
    };
    let ll_backend = SandboxBackend::Landlock {
        abi,
        tcp_isolated: abi >= 4,
        scoped_ipc: abi >= 6,
    };

    let ws = TempDir::new("exec-landlock");
    let outside = TempDir::new("exec-landlock-outside");
    fs::write(outside.0.join("secret.txt"), "outside-secret\n").unwrap();
    fs::write(ws.0.join("inside.txt"), "inside-ok\n").unwrap();
    fs::write(ws.0.join(".env.example"), "PUBLIC_SAMPLE=1\n").unwrap();

    let root = WorkspaceRoot::open(&ws.0).unwrap();
    let req_ro_net = Capabilities {
        net: true,
        ..Capabilities::read_exec()
    };

    if abi < 3 {
        let denied = exec_command(
            &root,
            &req_ro_net,
            &ll_backend,
            serde_json::from_value(json!({ "program": "cat" })).unwrap(),
        )
        .await;
        assert!(
            matches!(denied, Err(ToolError::PermissionDenied(ref m)) if m.contains("FS_TRUNCATE"))
        );
        eprintln!("skipping Landlock >=3 runtime checks (host ABI v{abi} < 3)");
        return;
    }

    // 1. Default no-net denied under Landlock (cannot isolate UDP).
    let no_net_denied = exec_command(
        &root,
        &Capabilities::read_exec(),
        &ll_backend,
        serde_json::from_value::<ExecArgs>(json!({ "program": "cat", "args": ["inside.txt"] }))
            .unwrap(),
    )
    .await;
    assert!(
        matches!(no_net_denied, Err(ToolError::PermissionDenied(ref m)) if m.contains("UDP")),
        "{no_net_denied:?}"
    );

    // 2. Writable exec denied under Landlock even with explicit --allow-net.
    let rw_net = Capabilities {
        net: true,
        ..Capabilities::read_edit_exec()
    };
    let writable_denied = exec_command(
        &root,
        &rw_net,
        &ll_backend,
        serde_json::from_value::<ExecArgs>(json!({ "program": "cat", "args": ["inside.txt"] }))
            .unwrap(),
    )
    .await;
    assert!(
        matches!(writable_denied, Err(ToolError::PermissionDenied(ref m)) if m.contains("WritableExecUnsupported")),
        "{writable_denied:?}"
    );

    // 3. ABI < 3 denied (lacks FS_TRUNCATE).
    let abi2_backend = SandboxBackend::Landlock {
        abi: 2,
        tcp_isolated: false,
        scoped_ipc: false,
    };
    let abi2_denied = exec_command(
        &root,
        &req_ro_net,
        &abi2_backend,
        serde_json::from_value::<ExecArgs>(json!({ "program": "cat", "args": ["inside.txt"] }))
            .unwrap(),
    )
    .await;
    assert!(
        matches!(abi2_denied, Err(ToolError::PermissionDenied(ref m)) if m.contains("FS_TRUNCATE")),
        "{abi2_denied:?}"
    );

    // 4. Clean read-only Landlock with --allow-net succeeds with warning == None.
    let ok = exec_command(
        &root,
        &req_ro_net,
        &ll_backend,
        serde_json::from_value::<ExecArgs>(json!({ "program": "cat", "args": ["inside.txt"] }))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(ok.backend, "landlock");
    assert_eq!(ok.exit_code, Some(0));
    assert_eq!(ok.stdout, "inside-ok\n");
    assert!(ok.warning.is_none());

    // Blocks writes AND truncates inside workspace, and reads outside workspace.
    let write_blocked = exec_command(
        &root,
        &req_ro_net,
        &ll_backend,
        serde_json::from_value::<ExecArgs>(
            json!({ "program": "sh", "args": ["-c", "echo bad > pwn.txt"] }),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert_ne!(write_blocked.exit_code, Some(0));
    assert!(!ws.0.join("pwn.txt").exists());

    let trunc_blocked = exec_command(
        &root,
        &req_ro_net,
        &ll_backend,
        serde_json::from_value::<ExecArgs>(
            json!({ "program": "truncate", "args": ["-s", "0", "inside.txt"] }),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert_ne!(trunc_blocked.exit_code, Some(0));
    assert_eq!(
        fs::read_to_string(ws.0.join("inside.txt")).unwrap(),
        "inside-ok\n"
    );

    let outside_blocked = exec_command(
        &root,
        &req_ro_net,
        &ll_backend,
        serde_json::from_value::<ExecArgs>(json!({
            "program": "cat",
            "args": [outside.0.join("secret.txt").to_string_lossy().into_owned()]
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    assert_ne!(outside_blocked.exit_code, Some(0));

    // 5. Introducing sensitive file (even nested under node_modules/) blocks Landlock exec immediately.
    fs::create_dir_all(ws.0.join("node_modules/pkg")).unwrap();
    fs::write(ws.0.join("node_modules/pkg/.env"), "TOKEN=123\n").unwrap();
    let env_denied = exec_command(
        &root,
        &req_ro_net,
        &ll_backend,
        serde_json::from_value::<ExecArgs>(json!({ "program": "cat", "args": ["inside.txt"] }))
            .unwrap(),
    )
    .await;
    assert!(
        matches!(
            env_denied,
            Err(ToolError::PermissionDenied(ref m))
                if m.contains("SensitiveFileMaskingUnavailable")
                    && m.contains("node_modules/pkg/.env")
        ),
        "{env_denied:?}"
    );
    fs::remove_dir_all(ws.0.join("node_modules")).unwrap();

    // 6. Timeout + process group kill.
    let to_res = exec_command(
        &root,
        &req_ro_net,
        &ll_backend,
        serde_json::from_value::<ExecArgs>(
            json!({ "program": "sleep", "args": ["10"], "timeout_ms": 250 }),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(to_res.timed_out);
}

#[tokio::test]
async fn run_command_session_shares_cwd_and_env() {
    let ws = TempDir::new("session");
    let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_edit_exec()).unwrap());
    if !engine.capabilities().exec {
        eprintln!(
            "skipping writable session integration test (effective exec disabled: {:?})",
            engine.capability_resolution().restrictions
        );
        return;
    }

    let started = call_ok(&engine, "run_command", json!({ "action": "start_session" })).await;
    let session_id = extract_header_id(&started, "# session ");

    let set = call_ok(
        &engine,
        "run_command",
        json!({ "action": "session_command", "session_id": session_id, "command": "export MCPTUN_T=42 && mkdir -p sub" }),
    )
    .await;
    assert!(set.contains("exit=0"), "set={set}");

    let get = call_ok(
        &engine,
        "run_command",
        json!({ "action": "session_command", "session_id": session_id, "command": "cd sub && pwd && echo V=$MCPTUN_T" }),
    )
    .await;
    assert!(get.contains("V=42"), "get={get}");
    assert!(get.contains("/sub"), "get={get}");

    let fail = call_ok(
        &engine,
        "run_command",
        json!({ "action": "session_command", "session_id": session_id, "command": "exit 7" }),
    )
    .await;
    assert!(fail.contains("session_dead=true"), "fail={fail}");

    call_err(
        &engine,
        "run_command",
        json!({ "action": "session_command", "session_id": session_id, "command": "echo hi" }),
        ToolErrorCode::Conflict,
    )
    .await;

    let closed = call_ok(
        &engine,
        "run_command",
        json!({ "action": "close_session", "session_id": session_id }),
    )
    .await;
    assert!(closed.contains("closed"), "closed={closed}");
}

#[tokio::test]
async fn jobs_start_wait_cancel_and_tool_steps() {
    let ws = TempDir::new("jobs");
    fs::write(ws.0.join("f.txt"), "content-one\n").unwrap();
    let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_exec()).unwrap());
    if !engine.capabilities().exec {
        eprintln!(
            "skipping jobs exec integration test (effective exec disabled: {:?})",
            engine.capability_resolution().restrictions
        );
        return;
    }

    let started = call_ok(
        &engine,
        "jobs",
        json!({
            "action": "start",
            "steps": [
                { "kind": "exec", "program": "sh", "args": ["-c", "echo step-one"] },
                { "kind": "tool", "tool": "read_files", "arguments": { "files": [{"path": "f.txt"}], "include_sha256": false } }
            ]
        }),
    )
    .await;
    let job_id = extract_header_id(&started, "# job ");

    let waited = call_ok(
        &engine,
        "jobs",
        json!({ "action": "wait", "job_id": job_id, "timeout_ms": 30000 }),
    )
    .await;
    assert!(
        waited.starts_with(&format!("# job {job_id} (ok)")),
        "waited={waited}"
    );
    assert!(waited.contains("step 0 exec: ok"), "waited={waited}");
    assert!(waited.contains("step 1 tool: ok"), "waited={waited}");
    assert!(waited.contains("step-one"), "waited={waited}");
    assert!(waited.contains("content-one"), "waited={waited}");

    let failed = call_ok(
        &engine,
        "jobs",
        json!({
            "action": "start",
            "steps": [
                { "kind": "exec", "program": "false" },
                { "kind": "exec", "program": "sh", "args": ["-c", "echo should-not-run > nope.txt"] }
            ]
        }),
    )
    .await;
    let fid = extract_header_id(&failed, "# job ");
    let fw = call_ok(
        &engine,
        "jobs",
        json!({ "action": "wait", "job_id": fid, "timeout_ms": 30000 }),
    )
    .await;
    assert!(fw.starts_with(&format!("# job {fid} (failed)")), "fw={fw}");
    assert!(!ws.0.join("nope.txt").exists());

    let slow = call_ok(
        &engine,
        "jobs",
        json!({
            "action": "start",
            "steps": [{ "kind": "exec", "program": "sleep", "args": ["30"] }]
        }),
    )
    .await;
    let sid = extract_header_id(&slow, "# job ");
    let _ = call_ok(
        &engine,
        "jobs",
        json!({ "action": "cancel", "job_id": sid }),
    )
    .await;
    let cw = call_ok(
        &engine,
        "jobs",
        json!({ "action": "wait", "job_id": sid, "timeout_ms": 30000 }),
    )
    .await;
    assert!(
        cw.contains("(cancelled)") || cw.contains("(timeout)"),
        "cw={cw}"
    );

    let list = call_ok(&engine, "jobs", json!({ "action": "list" })).await;
    assert!(
        list.contains(&job_id) && list.contains(&fid) && list.contains(&sid),
        "list={list}"
    );

    call_err(
        &engine,
        "jobs",
        json!({
            "action": "start",
            "steps": [{ "kind": "tool", "tool": "jobs", "arguments": {"action":"list"} }]
        }),
        ToolErrorCode::InvalidInput,
    )
    .await;
}

#[tokio::test]
async fn jobs_parallel_fans_out_calls() {
    let ws = TempDir::new("jobs-par");
    fs::write(ws.0.join("a.txt"), "AAA\n").unwrap();
    fs::write(ws.0.join("b.txt"), "BBB\n").unwrap();
    let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_exec()).unwrap());
    if !engine.capabilities().exec {
        eprintln!(
            "skipping parallel jobs integration test (effective exec disabled: {:?})",
            engine.capability_resolution().restrictions
        );
        return;
    }

    let res = call_ok(
        &engine,
        "jobs",
        json!({
            "action": "parallel",
            "timeout_ms": 30000,
            "calls": [
                { "tool": "read_files", "arguments": {"files": [{"path":"a.txt"}], "include_sha256": false} },
                { "tool": "read_files", "arguments": {"files": [{"path":"b.txt"}], "include_sha256": false} }
            ]
        }),
    )
    .await;
    if res.starts_with("# job ") {
        let jid = extract_header_id(&res, "# job ");
        let w = call_ok(
            &engine,
            "jobs",
            json!({ "action": "wait", "job_id": jid, "timeout_ms": 30000 }),
        )
        .await;
        assert!(w.contains("(ok)"), "w={w}");
    } else {
        assert!(res.starts_with("# parallel (status: ok)"), "res={res}");
        assert!(
            res.contains("step 0: ok") && res.contains("step 1: ok"),
            "res={res}"
        );
        assert!(res.contains("AAA") && res.contains("BBB"), "res={res}");
    }
}

#[tokio::test]
async fn git_status_diff_log_and_worktrees() {
    let ws = TempDir::new("git-tools");
    let init = std::process::Command::new("git")
        .args(["init", "-b", "main"])
        .current_dir(&ws.0)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("git must exist for this test");
    assert!(init.status.success());
    for args in [
        vec!["config", "user.email", "t@t"],
        vec!["config", "user.name", "t"],
        vec!["config", "commit.gpgsign", "false"],
    ] {
        std::process::Command::new("git")
            .args(&args)
            .current_dir(&ws.0)
            .output()
            .unwrap();
    }
    fs::write(ws.0.join("tracked.txt"), "v1\n").unwrap();
    std::process::Command::new("git")
        .args(["add", "tracked.txt"])
        .current_dir(&ws.0)
        .output()
        .unwrap();
    std::process::Command::new("git")
        .args(["commit", "-m", "initial"])
        .current_dir(&ws.0)
        .output()
        .unwrap();
    fs::write(ws.0.join("tracked.txt"), "v2\n").unwrap();
    fs::write(ws.0.join("new.txt"), "new\n").unwrap();

    let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_edit_exec()).unwrap());

    let st = call_ok(&engine, "git", json!({ "action": "status" })).await;
    assert!(st.contains("branch=main"), "st={st}");
    assert!(
        st.contains("tracked.txt") && st.contains("new.txt"),
        "st={st}"
    );

    let df = call_ok(&engine, "git", json!({ "action": "diff" })).await;
    assert!(df.contains("-v1") && df.contains("+v2"), "diff={df}");

    let lg = call_ok(&engine, "git", json!({ "action": "log", "count": 5 })).await;
    assert!(lg.contains("initial"), "lg={lg}");

    let wc = call_ok(
        &engine,
        "worktrees",
        json!({ "action": "create", "to": "wt-one", "new_branch": "wt-branch" }),
    )
    .await;
    assert!(wc.starts_with("# worktree created"), "wc={wc}");
    assert!(ws.0.join("wt-one/.git").exists());

    let wl2 = call_ok(&engine, "worktrees", json!({ "action": "list" })).await;
    assert!(wl2.contains("[wt-branch]"), "wl2={wl2}");

    let ro = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap());
    call_err(
        &ro,
        "worktrees",
        json!({ "action": "create", "to": "wt-two" }),
        ToolErrorCode::PermissionDenied,
    )
    .await;
}

#[tokio::test]
async fn checks_discover_preview_and_run() {
    let ws = TempDir::new("checks");
    fs::write(
        ws.0.join("Makefile"),
        "test:\n\t@echo make-test-ok\nlint:\n\t@exit 3\n",
    )
    .unwrap();

    let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_exec()).unwrap());
    if !engine.capabilities().exec {
        eprintln!(
            "skipping checks exec integration test (effective exec disabled: {:?})",
            engine.capability_resolution().restrictions
        );
        return;
    }

    let disc = call_ok(&engine, "checks", json!({ "action": "discover" })).await;
    assert!(
        disc.contains("make:test") && disc.contains("make:lint"),
        "disc={disc}"
    );

    let prev = call_ok(
        &engine,
        "checks",
        json!({ "action": "preview", "id": "make:test" }),
    )
    .await;
    assert!(prev.contains("make test"), "prev={prev}");

    let run = call_ok(
        &engine,
        "checks",
        json!({ "action": "run", "id": "make:test", "timeout_ms": 60000 }),
    )
    .await;
    assert!(
        run.contains("status=ok") && run.contains("make-test-ok"),
        "run={run}"
    );

    let fail = call_ok(
        &engine,
        "checks",
        json!({ "action": "run", "id": "make:lint", "timeout_ms": 60000 }),
    )
    .await;
    assert!(fail.contains("status=failed"), "fail={fail}");

    let ro = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap());
    let _ = call_ok(&ro, "checks", json!({ "action": "discover" })).await;
    call_err(
        &ro,
        "checks",
        json!({ "action": "run", "id": "make:test" }),
        ToolErrorCode::PermissionDenied,
    )
    .await;
}

#[tokio::test]
async fn project_context_reports_manifests_git_and_readme() {
    let ws = TempDir::new("ctx");
    fs::write(ws.0.join("Cargo.toml"), "[package]\nname='x'\n").unwrap();
    fs::write(ws.0.join("README.md"), "# Hello\nworld\n").unwrap();
    fs::create_dir_all(ws.0.join("src")).unwrap();
    fs::create_dir_all(ws.0.join(".git")).unwrap();
    fs::write(ws.0.join(".git/HEAD"), "ref: refs/heads/dev\n").unwrap();
    fs::write(
        ws.0.join(".git/config"),
        "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = git@example.com:x/y.git\n",
    )
    .unwrap();

    let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap());
    let v = call_ok(&engine, "project_context", json!({})).await;
    assert!(v.contains("git:dev"), "v={v}");
    assert!(v.contains("Cargo.toml"), "v={v}");
    assert!(v.contains("# Hello"), "v={v}");
    assert!(v.contains("src"), "v={v}");
}
