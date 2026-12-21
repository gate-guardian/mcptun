use std::fs;
use std::sync::Arc;

use mcptun_engine::{SandboxBackend, WorkspaceEngine};
use mcptun_protocol::{Capabilities, ToolErrorCode, ToolOutcome};
use serde_json::json;

use super::support::{TempDir, call_err, call_ok, extract_header_id};

fn available() -> bool {
    if matches!(
        SandboxBackend::detect(),
        SandboxBackend::Bubblewrap {
            net_isolated: true,
            ..
        }
    ) {
        return true;
    }
    eprintln!("skipping Bubblewrap test (requires network isolation)");
    false
}

#[tokio::test]
async fn progress_folding_keeps_diagnostics_and_original_streams() {
    if !available() {
        return;
    }
    let ws = TempDir::new("progress");
    let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_edit_exec()).unwrap());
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
            json!({"action":"run","program":"sh","args":["-c","cat log >&2"]}),
        )
        .await;
    let text = reply.first_text().unwrap();
    assert!(
        text.contains("1196 build progress lines folded")
            && text.contains("warning: keep me")
            && text.contains("Finished")
            && text.len() < 1000,
        "{text}"
    );
    let ToolOutcome::Report { structured, .. } = reply else {
        panic!()
    };
    let meta = &structured["artifacts"][0];
    assert_eq!(meta["name"], "stderr.log");
    let log = engine
        .call(
            "jobs",
            json!({"action":"read_artifact","artifact_id":meta["artifact_id"],"max_bytes":100000}),
        )
        .await;
    let ToolOutcome::Report { content, .. } = log else {
        panic!()
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let mcptun_protocol::ContentBlock::Text { text } = &content[1] else {
        panic!("missing original log")
    };
    assert_eq!(STANDARD.decode(text).unwrap(), raw.as_bytes());
    for (mode, count, fold) in [("auto", 5, false), ("summary", 5, true), ("raw", 20, false)] {
        fs::write(ws.0.join("log"), progress.repeat(count)).unwrap();
        let out = call_ok(
            &engine,
            "run_command",
            json!({"action":"run","program":"cat","args":["log"],"output_mode":mode}),
        )
        .await;
        assert_eq!(out.contains("artifact_id="), fold, "{out}");
    }
}

#[tokio::test]
async fn cargo_test_reports_observations_across_targets_and_history() {
    if !available() {
        return;
    }
    let ws = TempDir::new("job-cargo");
    let state = TempDir::new("job-cargo-history");
    let open = || {
        Arc::new(
            WorkspaceEngine::open(&ws.0, Capabilities::read_edit_exec())
                .unwrap()
                .with_state_dir(&state.0, "cargo")
                .unwrap(),
        )
    };
    let engine = open();
    let tools = call_ok(
        &engine,
        "run_command",
        json!({"action":"run", "program":"sh", "args":["-c","command -v cargo && command -v rustc && command -v cc"]}),
    ).await;
    if !tools.lines().next().unwrap().contains("exit=0") {
        eprintln!("skipping cargo evidence fixture (sandbox needs cargo, rustc and cc)");
        return;
    }
    fs::write(
        ws.0.join("Cargo.toml"),
        "[package]\nname = 'sample'\nversion = '0.1.0'\nedition = '2021'\n[lib]\npath = 'lib.rs'\n",
    )
    .unwrap();
    fs::write(ws.0.join("lib.rs"), "").unwrap();
    let check = json!({"action":"run", "program":"cargo", "args":["test","--workspace"]});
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
    assert_eq!(
        structured["evidence"],
        json!({"result":"inconclusive","reason":"zero_tests_run"})
    );
    assert!(
        zero.first_text()
            .unwrap()
            .contains("tests=inconclusive reason=zero_tests_run"),
        "{zero:?}"
    );

    fs::write(ws.0.join("lib.rs"), "#[test] fn unit() {}").unwrap();
    fs::create_dir(ws.0.join("tests")).unwrap();
    fs::write(ws.0.join("tests/other.rs"), "#[test] fn integration() {}").unwrap();
    let report = call_ok(
        &engine,
        "jobs",
        json!({
            "action":"parallel", "calls":[{"tool":"run_command","arguments":check}]
        }),
    )
    .await;
    let id = extract_header_id(&report, "# job ");
    assert!(
        report.contains("step 0 tool: ok exit=0 tests=passed passed=2 failed=0"),
        "{report}"
    );
    let started = call_ok(
        &engine,
        "jobs",
        json!({
            "action":"start","steps":[
                {"kind":"exec","program":"cargo","args":["test","--workspace","--locked"]}
            ]
        }),
    )
    .await;
    let native_id = extract_header_id(&started, "# job ");
    let native = engine
        .call(
            "jobs",
            json!({"action":"wait","targets":[{"job_id":native_id}]}),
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
    assert_eq!(
        structured["jobs"][0]["steps"][0]["evidence"],
        json!({"result":"passed","passed":2})
    );
    drop(engine);
    let engine = open();
    let restored = call_ok(
        &engine,
        "jobs",
        json!({"action":"get","targets":[{"job_id":id}]}),
    )
    .await;
    assert!(
        restored.contains("step 0 tool: ok exit=0 tests=passed passed=2 failed=0"),
        "{restored}"
    );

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
    let mut check = check;
    check["allowed_exit_codes"] = json!([0, 101]);
    check["request_key"] = json!("failed-test");
    let failed = engine.call("run_command", check.clone()).await;
    let ToolOutcome::Report {
        is_error: true,
        ref structured,
        ..
    } = failed
    else {
        panic!("{failed:?}");
    };
    assert_eq!(structured["status"], "failed");
    assert_eq!(structured["exit_code"], 101);
    assert_eq!(
        structured["evidence"],
        json!({"result":"failed","passed":1,"failed":1,"ignored":1})
    );
    assert!(
        failed
            .first_text()
            .unwrap()
            .contains("tests=failed passed=1 failed=1 ignored=1"),
        "{failed:?}"
    );
    fs::remove_file(ws.0.join("tests/other.rs")).unwrap();
    let replay = engine.call("run_command", check).await;
    let ToolOutcome::Report {
        is_error: true,
        structured: replayed,
        ..
    } = replay
    else {
        panic!("{replay:?}");
    };
    assert_eq!(replayed["job_id"], structured["job_id"]);
    assert_eq!(replayed["evidence"], structured["evidence"]);
}

#[tokio::test]
async fn native_and_tool_steps_gate_writes_on_the_same_exit_policy() {
    if !available() {
        return;
    }
    let ws = TempDir::new("job-exit-policy");
    let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_edit_exec()).unwrap());
    for kind in ["exec", "tool"] {
        for allowed in [false, true] {
            let mut first = json!({"kind": kind, "program": "false"});
            if allowed {
                first["allowed_exit_codes"] = json!([0, 1]);
            }
            if kind == "tool" {
                first.as_object_mut().unwrap().remove("kind");
                first["action"] = json!("run");
                first = json!({"kind": kind, "tool": "run_command", "arguments": first});
            }
            let path = format!("{kind}-{allowed}.txt");
            let started = call_ok(
                &engine,
                "jobs",
                json!({"action": "start", "steps": [
                    first,
                    {"kind": "exec", "program": "touch", "args": [path]}
                ]}),
            )
            .await;
            let id = extract_header_id(&started, "# job ");
            let report = call_ok(
                &engine,
                "jobs",
                json!({"action":"wait","targets":[{"job_id":id}]}),
            )
            .await;
            let status = if allowed { "ok" } else { "failed" };
            assert!(report.contains(&format!("job {id} ({status})")), "{report}");
            assert!(
                report
                    .lines()
                    .any(|line| line.starts_with(&format!("step 0 {kind}:"))
                        && line.ends_with("exit=1")),
                "{report}"
            );
            assert_eq!(report.contains("step 1 exec:"), allowed, "{report}");
            assert_eq!(ws.0.join(path).exists(), allowed, "{report}");
        }
    }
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
}

#[tokio::test]
async fn isolates_tcp_and_udp() {
    if !available() {
        return;
    }
    use std::sync::atomic::{AtomicBool, Ordering};
    let ws = TempDir::new("bwrap");
    let re = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_exec()).unwrap());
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
}

#[tokio::test]
async fn rejects_unmaskable_entries_at_startup_and_runtime() {
    if !available() {
        return;
    }
    let ws = TempDir::new("bwrap");
    let re = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_exec()).unwrap());
    assert!(re.capabilities().exec);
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
}

#[tokio::test]
async fn does_not_create_git_metadata() {
    if !available() {
        return;
    }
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
}

#[tokio::test]
async fn reports_timeouts_and_bounded_output() {
    if !available() {
        return;
    }
    let ws = TempDir::new("bwrap");
    let re = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_exec()).unwrap());
    assert!(re.capabilities().exec);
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
async fn run_command_session_shares_cwd_and_env() {
    if !available() {
        return;
    }
    let ws = TempDir::new("session");
    let engine = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_edit_exec()).unwrap());
    assert!(engine.capabilities().exec);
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

    let folded = call_ok(&engine,"run_command",json!({"action":"session_command","session_id":session_id,"output_mode":"summary","command":"for i in a b c d e; do echo Compiling sample v1.0.0; done"})).await;
    assert!(
        folded.contains("3 build progress lines folded") && folded.contains("session.log"),
        "{folded}"
    );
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
