use std::fs;
use std::sync::Arc;

use mcptun_engine::{Mount, SandboxBackend};
use mcptun_protocol::{Capabilities, ToolErrorCode, ToolOutcome};
use serde_json::json;

use super::support::{TempDir, call_err, call_ok, extract_header_id};

fn available() -> bool {
    if matches!(SandboxBackend::detect(), SandboxBackend::Bubblewrap { .. }) {
        return true;
    }
    eprintln!("skipping Bubblewrap test (requires network isolation)");
    false
}

#[tokio::test]
async fn home_persists_per_project_and_owner_while_tmp_is_fresh() {
    if !available() {
        return;
    }
    let projects = TempDir::new("home-projects");
    let state = TempDir::new("home-state");
    for name in ["one", "two"] {
        fs::create_dir(projects.0.join(name)).unwrap();
    }
    let open = |owner: &str| {
        let approved = mcptun_engine::Collection::discover(&projects.0).unwrap();
        let mount =
            Mount::open_collection(&projects.0, Capabilities::read_exec(), approved).unwrap();
        mount.bind_state_owner_at(&state.0, owner).unwrap();
        Arc::new(mount)
    };
    let run = async |engine: &Arc<Mount>, project: &str, script: &str| {
        let text = call_ok(
            engine,
            "run_command",
            json!({
                "program":"sh","cwd":project,"args":["-ec",script]
            }),
        )
        .await;
        assert!(text.contains("exit=0"), "{text}");
    };
    let first = open("owner");
    run(
        &first,
        "one",
        r#"test -z "$CARGO_HOME$CARGO_NET_OFFLINE"
        echo persisted > "$HOME/marker"
        touch "$TMPDIR/transient""#,
    )
    .await;
    drop(first);
    let reopened = open("owner");
    run(
        &reopened,
        "one",
        r#"test "$(cat "$HOME/marker")" = persisted
        test ! -e "$TMPDIR/transient""#,
    )
    .await;
    run(&reopened, "two", r#"test ! -e "$HOME/marker""#).await;
    run(&open("other"), "one", r#"test ! -e "$HOME/marker""#).await;
}

#[tokio::test]
async fn progress_folding_keeps_diagnostics_and_original_streams() {
    if !available() {
        return;
    }
    let ws = TempDir::new("progress");
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_edit_exec()).unwrap());
    let progress = "    Checking sample v1.2.3\n";
    let raw = format!(
        "{}warning: keep me\n{}Finished\n",
        progress.repeat(1200),
        progress.repeat(1200)
    );
    fs::write(ws.0.join("log"), &raw).unwrap();
    let reply = engine
        .call(
            "run_command",
            json!({"program":"sh","args":["-c","cat log >&2"]}),
        )
        .await;
    let text = reply.first_text().unwrap();
    assert!(
        text.contains("1196 progress lines folded")
            && text.contains("warning: keep me")
            && text.contains("Finished")
            && text.len() < 1000,
        "{text}"
    );
    let ToolOutcome::Report { structured, .. } = reply else {
        panic!()
    };
    let meta = &structured["outputs"][0];
    assert_eq!(meta["name"], "stderr.log");
    let log = engine
        .call(
            "read_files",
            json!({"files":[{"path":meta["path"],"offset":0,"max_bytes":100000}]}),
        )
        .await;
    let ToolOutcome::Report { content, .. } = log else {
        panic!()
    };
    let mcptun_protocol::ContentBlock::Text { text } = &content[1] else {
        panic!("missing original log")
    };
    assert_eq!(text.as_bytes(), raw.as_bytes());
    let tail = engine
        .call(
            "read_files",
            json!({"files":[{"path":meta["path"],"tail_lines":1}]}),
        )
        .await;
    let ToolOutcome::Report {
        content,
        structured,
        ..
    } = tail
    else {
        panic!()
    };
    assert_eq!(structured["files"][0]["total_lines"], 2402);
    assert!(
        matches!(&content[0], mcptun_protocol::ContentBlock::Text {text} if text.contains("2402: Finished"))
    );
    call_err(
        &engine,
        "run_command",
        json!({"program":"cat","output_mode":"summary"}),
        ToolErrorCode::InvalidInput,
    )
    .await;
    for (mode, count, fold) in [("auto", 9, false), ("auto", 10, true), ("raw", 20, false)] {
        fs::write(ws.0.join("log"), progress.repeat(count)).unwrap();
        let out = call_ok(
            &engine,
            "run_command",
            json!({"program":"cat","args":["log"],"output_mode":mode}),
        )
        .await;
        assert_eq!(out.contains("mcptun://output/"), fold, "{out}");
    }
}

#[tokio::test]
async fn cargo_test_uses_exit_policy_across_jobs_history_and_retries() {
    if !available() {
        return;
    }
    let ws = TempDir::new("job-cargo");
    let state = TempDir::new("job-cargo-history");
    let open = || {
        Arc::new(
            Mount::open(&ws.0, Capabilities::read_edit_exec())
                .unwrap()
                .with_state_dir(&state.0, "cargo")
                .unwrap(),
        )
    };
    let engine = open();
    let tools = call_ok(
        &engine,
        "run_command",
        json!({ "program":"sh", "args":["-c","command -v cargo && command -v rustc && command -v cc"]}),
    ).await;
    if !tools.lines().next().unwrap().contains("exit=0") {
        eprintln!("skipping cargo fixture (sandbox needs cargo, rustc and cc)");
        return;
    }
    fs::write(
        ws.0.join("Cargo.toml"),
        "[package]\nname = 'sample'\nversion = '0.1.0'\nedition = '2021'\n[lib]\npath = 'lib.rs'\n",
    )
    .unwrap();
    fs::write(ws.0.join("lib.rs"), "").unwrap();
    let check = json!({ "program":"cargo", "args":["test","--workspace"]});
    let zero = engine.call("run_command", check.clone()).await;
    let ToolOutcome::Report {
        is_error: false,
        ref structured,
        ..
    } = zero
    else {
        panic!("{zero:?}");
    };
    assert_eq!(structured["exit_code"], 0);
    assert!(structured.get("evidence").is_none());
    assert!(zero.first_text().unwrap().contains("running 0 tests"));

    fs::write(ws.0.join("lib.rs"), "#[test] fn unit() {}").unwrap();
    fs::create_dir(ws.0.join("tests")).unwrap();
    fs::write(ws.0.join("tests/other.rs"), "#[test] fn integration() {}").unwrap();
    let started = call_ok(
        &engine,
        "run_command",
        json!({"program":"cargo","args":["test","--workspace","--locked"],"wait_ms":0}),
    )
    .await;
    let id = extract_header_id(&started, "# job ");
    let native = engine
        .call(
            "jobs",
            json!({"action":"observe","wait_ms":30000,"targets":[{"job_id":id}]}),
        )
        .await;
    let ToolOutcome::Report {
        is_error: false,
        structured,
        ..
    } = native
    else {
        panic!("{native:?}");
    };
    let step = &structured["jobs"][0];
    assert_eq!(step["exit_code"], 0);
    assert!(step.get("evidence").is_none());
    drop(engine);
    let engine = open();
    let restored = call_ok(
        &engine,
        "jobs",
        json!({"action":"observe","targets":[{"job_id":id}]}),
    )
    .await;
    assert!(restored.contains("ok exit=0"), "{restored}");

    fs::write(
        ws.0.join("lib.rs"),
        "#[test] fn unit() {}\n#[test] #[ignore] fn skipped() {}\n",
    )
    .unwrap();
    fs::write(
        ws.0.join("tests/other.rs"),
        "#[test]\nfn integration() {\n    println!(\"running fixture\");\n    println!(\"test result: custom\");\n    panic!(\"boom\");\n}\n",
    )
    .unwrap();
    let failed = engine.call("run_command", check.clone()).await;
    assert!(matches!(failed, ToolOutcome::Report { is_error: true, .. }));
    let mut check = check;
    check["allowed_exit_codes"] = json!([0, 101]);
    check["request_key"] = json!("allowed-failure");
    let allowed = engine.call("run_command", check.clone()).await;
    let ToolOutcome::Report {
        is_error: false,
        ref structured,
        ..
    } = allowed
    else {
        panic!("{allowed:?}");
    };
    assert_eq!(structured["status"], "ok");
    assert_eq!(structured["exit_code"], 101);
    assert!(structured.get("evidence").is_none());
    assert!(
        allowed
            .first_text()
            .unwrap()
            .contains("test result: FAILED")
    );
    fs::remove_file(ws.0.join("tests/other.rs")).unwrap();
    let replay = engine.call("run_command", check).await;
    let ToolOutcome::Report {
        is_error: false,
        structured: replayed,
        ..
    } = replay
    else {
        panic!("{replay:?}");
    };
    assert_eq!(replayed["job_id"], structured["job_id"]);
    assert_eq!(replayed["exit_code"], 101);
    assert!(replayed.get("evidence").is_none());
}

#[tokio::test]
async fn masks_sensitive_files_in_large_and_nested_workspaces() {
    if !available() {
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

    let re = Arc::new(Mount::open(&ws.0, Capabilities::read_exec()).unwrap());
    assert!(re.capabilities().exec);
    let deep_rel = format!(
        "{}/.env.prod",
        deep.strip_prefix(&ws.0).unwrap().to_string_lossy()
    );
    let text = call_ok(
        &re,
        "run_command",
        json!({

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
    let home = std::env::var("HOME").unwrap_or_default();
    let expected = if home == "/root"
        || std::path::Path::new(&home).parent() == Some(std::path::Path::new("/home"))
    {
        &home
    } else {
        "/home/mcptun"
    };
    assert!(text.contains(&format!("HOME={expected}")), "text={text}");

    let ro_write = call_ok(
        &re,
        "run_command",
        json!({  "program": "sh", "args": ["-c", "touch blocked.txt"] }),
    )
    .await;
    assert!(!ro_write.contains("exit=0"), "ro_write={ro_write}");
    assert!(!ws.0.join("blocked.txt").exists());
}

#[tokio::test]
async fn isolates_tcp_and_udp() {
    if !available() {
        return;
    }
    use std::sync::atomic::{AtomicBool, Ordering};
    let ws = TempDir::new("bwrap");
    let re = Arc::new(Mount::open(&ws.0, Capabilities::read_exec()).unwrap());
    assert!(re.capabilities().exec);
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

            "program": "bash",
            "args": ["-c", "echo udp-ping >/dev/udp/192.0.2.1/9"]
        }),
    )
    .await;
    assert!(
        !ext_udp_res.contains("exit=0") && ext_udp_res.contains("Network is unreachable"),
        "expected outbound UDP to fail with Network is unreachable, got ext_udp_res={ext_udp_res}"
    );
}

#[tokio::test]
async fn rejects_unmaskable_entries_at_startup_and_runtime() {
    if !available() {
        return;
    }
    let ws = TempDir::new("bwrap");
    let re = Arc::new(Mount::open(&ws.0, Capabilities::read_exec()).unwrap());
    assert!(re.capabilities().exec);
    // Unmaskable `.env` symlink / dir degrades exec at startup and fails closed at runtime.
    let bad_ws = TempDir::new("exec-bwrap-unmaskable");
    fs::create_dir_all(bad_ws.0.join(".env")).unwrap();
    let bad_eng = Arc::new(Mount::open(&bad_ws.0, Capabilities::read_exec()).unwrap());
    assert!(!bad_eng.capabilities().exec);
    call_err(
        &bad_eng,
        "run_command",
        json!({  "program": "echo", "args": ["nope"] }),
        ToolErrorCode::PermissionDenied,
    )
    .await;

    fs::create_dir_all(ws.0.join("dir_env_later/.env")).unwrap();
    call_err(
        &re,
        "run_command",
        json!({  "program": "echo", "args": ["blocked"] }),
        ToolErrorCode::PermissionDenied,
    )
    .await;
    fs::remove_dir_all(ws.0.join("dir_env_later")).unwrap();
}

#[tokio::test]
async fn allows_workspace_writes_but_protects_git_and_masked_files() {
    if !available() {
        return;
    }
    let ws = TempDir::new("exec-bwrap");
    fs::create_dir_all(ws.0.join(".git")).unwrap();
    fs::write(ws.0.join(".git/config"), "[core]\n").unwrap();
    fs::write(ws.0.join(".env"), "SECRET_KEY=supersecret\n").unwrap();
    // Writable exec: workspace writes succeed, .git and .env stay locked
    let rwe = Arc::new(Mount::open(&ws.0, Capabilities::read_edit_exec()).unwrap());
    let rw_ok = call_ok(
        &rwe,
        "run_command",
        json!({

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
}

#[tokio::test]
async fn does_not_create_git_metadata() {
    if !available() {
        return;
    }
    // Non-git workspace must NOT be polluted with a placeholder .git file
    let no_git_ws = TempDir::new("exec-bwrap-nogit");
    let rwe_nogit = Arc::new(Mount::open(&no_git_ws.0, Capabilities::read_edit_exec()).unwrap());
    let _ = call_ok(
        &rwe_nogit,
        "run_command",
        json!({  "program": "sh", "args": ["-c", "echo hi > a.txt"] }),
    )
    .await;
    assert!(no_git_ws.0.join("a.txt").exists());
    assert!(!no_git_ws.0.join(".git").exists());
}

#[tokio::test]
async fn reports_timeouts_and_bounded_output() {
    if !available() {
        return;
    }
    let ws = TempDir::new("bwrap");
    let re = Arc::new(Mount::open(&ws.0, Capabilities::read_exec()).unwrap());
    assert!(re.capabilities().exec);
    // Timeout and output truncation
    let to_res = call_ok(
        &re,
        "run_command",
        json!({  "program": "sleep", "args": ["10"], "timeout_ms": 250 }),
    )
    .await;
    assert!(to_res.contains("timed_out=true"), "to_res={to_res}");

    let trunc_res = call_ok(
        &re,
        "run_command",
        json!({  "program": "sh", "args": ["-c", "head -c 100000 /dev/zero | tr '\\0' 'x'"] }),
    )
    .await;
    assert!(
        trunc_res.contains("truncated=true"),
        "trunc_res={trunc_res}"
    );
    assert!(trunc_res.len() <= 48 * 1024 + 256);
}

#[tokio::test]
async fn run_command_session_shares_cwd_and_env() {
    let ws = TempDir::new("session");
    fs::create_dir(ws.0.join("sub")).unwrap();
    let Some(engine) = ws.read_exec_engine() else {
        return;
    };
    let started = call_ok(&engine, "shell", json!({ "action":"start" })).await;
    assert!(started.contains(" backend="));
    let session_id = extract_header_id(&started, "# session ");

    let set = call_ok(
        &engine,
        "shell",
        json!({ "action":"exec", "session_id": session_id, "command": "export MCPTUN_T=42" }),
    )
    .await;
    assert!(set.contains("exit=0"), "set={set}");

    let get = call_ok(
        &engine,
        "shell",
        json!({ "action":"exec", "session_id": session_id, "command": "cd sub && pwd && echo V=$MCPTUN_T" }),
    )
    .await;
    assert!(get.contains("/workspace/sub\nV=42"), "get={get}");
    assert!(get.lines().next().unwrap().contains("cwd=sub"), "get={get}");
    assert!(get.contains("exit=0"), "get={get}");

    let folded = call_ok(&engine,"shell",json!({"action":"exec","session_id":session_id,"output_mode":"auto","command":"for i in a b c d e f g h i j; do echo Compiling sample v1.0.0; done"})).await;
    assert!(
        folded.contains("6 progress lines folded") && folded.contains("session.log"),
        "{folded}"
    );
    let fail = call_ok(
        &engine,
        "shell",
        json!({ "action":"exec", "session_id": session_id, "command": "exit 7" }),
    )
    .await;
    assert!(fail.contains("session_dead=true"), "fail={fail}");

    call_err(
        &engine,
        "shell",
        json!({ "action":"exec", "session_id": session_id, "command": "echo hi" }),
        ToolErrorCode::Conflict,
    )
    .await;

    let closed = call_ok(
        &engine,
        "shell",
        json!({ "action":"close", "session_id": session_id }),
    )
    .await;
    assert!(closed.contains("closed"), "closed={closed}");
}
