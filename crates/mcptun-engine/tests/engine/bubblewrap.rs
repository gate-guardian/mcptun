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
async fn home_is_read_only_and_commands_use_the_selected_real_path() {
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
        &format!(
            r#"test "$PWD" = "{}/one"
        test ! -e ../two
        test ! -e "$HOME/.ssh"
        test ! -w "$HOME"
        touch "$TMPDIR/transient""#,
            projects.0.display()
        ),
    )
    .await;
    run(&first, "two", r#"test ! -e "$TMPDIR/transient""#).await;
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
async fn trusts_project_environment_but_protects_git() {
    if !available() {
        return;
    }
    let ws = TempDir::new("exec-bwrap");
    fs::create_dir_all(ws.0.join(".git")).unwrap();
    fs::write(ws.0.join(".git/config"), "[core]\n").unwrap();
    fs::write(ws.0.join(".env"), "SECRET_KEY=supersecret\n").unwrap();
    fs::write(ws.0.join(".envrc"), "export TEST_ENV=ready").unwrap();
    let rwe = Arc::new(Mount::open(&ws.0, Capabilities::read_edit_exec()).unwrap());
    let rw_ok = call_ok(
        &rwe,
        "run_command",
        json!({

            "program": "sh",
            "args": ["-c", "echo created > ok.txt && (echo bad > .git/config 2>/dev/null; echo GIT=$?) && cat .env .envrc"]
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
    assert!(
        rw_ok.contains("SECRET_KEY=supersecret\nexport TEST_ENV=ready"),
        "rw_ok={rw_ok}"
    );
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
    assert!(
        get.contains(&format!("{}/sub\nV=42", ws.0.display())),
        "get={get}"
    );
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

#[tokio::test]
async fn approved_home_writes_are_scoped_to_the_launch_and_project() {
    use mcptun_protocol::AccessDecision;
    if !available() {
        return;
    }
    // Only the subprocess gets a synthetic host account. Never edit the runner's HOME.
    if std::env::var_os("MCPTUN_HOME_TEST_CHILD").is_none() {
        let tmp = tempfile::tempdir().unwrap();
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .env("HOME", tmp.path())
            .env("MCPTUN_HOME", tmp.path().join("state"))
            .env("MCPTUN_HOME_TEST_CHILD", "1")
            .args([
                "--exact",
                "bubblewrap::approved_home_writes_are_scoped_to_the_launch_and_project",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(
            result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
            "{result:?}"
        );
        return;
    }
    let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
    let project = home.join("projects/app");
    for dir in [
        "projects/app",
        "projects/other",
        "Documents",
        ".cargo/registry",
        ".ssh",
        "dev",
        "state",
    ] {
        fs::create_dir_all(home.join(dir)).unwrap();
    }
    fs::write(home.join(".cargo/credentials.toml"), "private").unwrap();
    fs::write(home.join("Documents/note"), "ordinary").unwrap();
    fs::write(home.join(".ssh/key"), "private").unwrap();
    fs::write(home.join("state/account"), "private").unwrap();
    let open = || {
        let mut mount = Mount::open(&project, Capabilities::read_edit_exec()).unwrap();
        mount.configure_home(vec![], &["~/dev".into()]).unwrap();
        mount.enable_access_review();
        mount
            .bind_state_owner_at(&home.join("state"), "owner")
            .unwrap();
        Arc::new(mount)
    };
    let engine = open();
    let args = json!({"program":"sh","args":["-ec",r#"test -w "$HOME/Documents/note"
        test ! -w "$HOME"
        test -w "$HOME/.cargo/registry"
        test ! -s "$HOME/.cargo/credentials.toml"
        test ! -w "$HOME/.cargo/credentials.toml"
        test ! -e "$HOME/state/account"
        test ! -e "$HOME/.ssh/key"
        test ! -e ../other
        test "$PWD" = "$HOME/projects/app"
        echo approved > "$HOME/dev/marker""#],"write_dirs":["~/dev"]});
    std::os::unix::fs::symlink(home.join("dev"), home.join("link")).unwrap();
    for dir in ["~/.ssh", "~/state", "~/projects", "~/link", "~/../dev"] {
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            engine.call("run_command", json!({"program":"true","write_dirs":[dir]})),
        )
        .await
        .unwrap();
        assert!(
            result.first_text().unwrap().contains("excluded"),
            "{dir}: {result:?}"
        );
        assert!(engine.access_reviews().is_empty());
    }
    let mut updates = engine.watch_access().unwrap();
    let read = json!({"program":"sh","args":["-ec","test -d ~/dev && test ! -w ~/dev"],"read_dirs":["~/dev"]});
    let (result, ()) = tokio::join!(call_ok(&engine, "run_command", read), async {
        updates.changed().await.unwrap();
        let row = engine.access_reviews().pop().unwrap();
        assert!(matches!(
            row.target,
            mcptun_protocol::AccessTarget::Directory {
                writable: false,
                ..
            }
        ));
        assert!(engine.decide_access(&row.id, AccessDecision::Execution));
    });
    assert!(result.contains("exit=0"), "{result}");
    let mut updates = engine.watch_access().unwrap();
    let (result, ()) = tokio::join!(call_ok(&engine, "run_command", args.clone()), async {
        tokio::time::timeout(std::time::Duration::from_secs(5), updates.changed())
            .await
            .unwrap()
            .unwrap();
        let pending = engine.access_reviews();
        assert_eq!(pending.len(), 1);
        assert!(!home.join("dev/marker").exists());
        assert!(!engine.decide_access(&pending[0].id, AccessDecision::Project));
        assert!(engine.decide_access(&pending[0].id, AccessDecision::AutoMount));
    });
    assert!(result.contains("exit=0"), "{result}");
    assert_eq!(
        fs::read_to_string(home.join("dev/marker")).unwrap(),
        "approved\n"
    );
    let engine = open();
    let shell = call_ok(&engine, "shell", json!({"action":"start"})).await;
    let id = extract_header_id(&shell, "# session ");
    fs::write(home.join("replacement"), "updated fixture").unwrap();
    fs::rename(
        home.join("replacement"),
        home.join(".cargo/credentials.toml"),
    )
    .unwrap();
    let text = call_ok(
        &engine,
        "shell",
        json!({"action":"exec","session_id":id,"command":"test ! -e ~/.cargo/credentials.toml && touch ~/dev/second"}),
    )
    .await;
    assert!(
        text.contains("exit=0") && home.join("dev/second").exists(),
        "{text}"
    );
    call_ok(&engine, "shell", json!({"action":"close","session_id":id})).await;
    fs::rename(home.join("dev"), home.join("original")).unwrap();
    fs::create_dir(home.join("dev")).unwrap();
    let hidden = json!({"program":"sh","args":["-c","test ! -e ~/dev"]});
    let text = call_ok(&engine, "run_command", hidden.clone()).await;
    assert!(text.contains("exit=0"), "{text}");
    fs::remove_dir(home.join("dev")).unwrap();
    fs::rename(home.join("original"), home.join("dev")).unwrap();
    let key = engine.access_reviews()[0].id.clone();
    assert!(engine.decide_access(&key, AccessDecision::Revoke));
    assert!(open().access_reviews().is_empty());
    let text = call_ok(&engine, "run_command", hidden).await;
    assert!(text.contains("exit=0"), "{text}");
}

#[tokio::test]
async fn full_access_binds_only_at_mount_creation() {
    let ws = TempDir::new("mode-test");
    let external = tempfile::tempdir().unwrap();
    let marker = external.path().join("marker");
    let host = Arc::new(Mount::open(&ws.0, Capabilities::full_access()).unwrap());
    let sandbox = Arc::new(
        Mount::open(
            &ws.0,
            Capabilities {
                exec: true,
                net: true,
                ..Capabilities::read_edit_delete()
            },
        )
        .unwrap(),
    );
    assert_ne!(
        host.authorization_fingerprint(),
        sandbox.authorization_fingerprint()
    );
    let args = json!({"program":"sh","args":["-c","echo ok > \"$1\"","sh",marker]});
    let result = call_ok(&host, "run_command", args.clone()).await;
    assert!(result.contains("[full-access]"));
    assert_eq!(fs::read_to_string(&marker).unwrap(), "ok\n");
    let session = call_ok(&host, "shell", json!({"action":"start"})).await;
    let id = extract_header_id(&session, "# session ");
    assert!(session.contains("backend=full-access"));
    call_ok(&host, "shell", json!({"action":"close","session_id":id})).await;
    if sandbox.capabilities().exec {
        let mut attempted = args;
        attempted["mode"] = json!("full-access");
        let out = sandbox.call("run_command", attempted).await;
        assert!(matches!(
            out,
            ToolOutcome::Rejected { .. } | ToolOutcome::Report { is_error: true, .. }
        ));
    }
}
