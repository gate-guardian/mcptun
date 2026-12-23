use std::time::Duration;

use mcptun_agent::{AgentConfig, AgentExit, run_agent};
use mcptun_engine::SandboxBackend;
use mcptun_protocol::Capabilities;
use serde_json::{Value, json};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use super::support::{
    TempDir, list_tools, local_client, mcp_post, mcp_url, start_relay, tool_text, wait_status,
    ws_spec,
};

pub(super) async fn invoke(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    tool: &str,
    args: Value,
) -> Value {
    mcp_post(
        client,
        url,
        Some(token),
        json!({
            "jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":tool,"arguments":args}
        }),
    )
    .header("mcp-protocol-version", "2025-11-25")
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap()
}

#[tokio::test]
async fn profiles_on_the_same_root_isolate_catalog_receipts_and_oversized_results() {
    use sha2::{Digest, Sha256};
    use std::fs;

    let dir = TempDir::new("profiles");
    let root = dir.0.join("work");
    fs::create_dir(&root).unwrap();
    let body = "\u{1}".repeat(185_000);
    fs::write(root.join("escaped.txt"), &body).unwrap();
    let config = dir.0.join("local.toml");
    fs::write(
        &config,
        format!(
            r#"
        [profiles.writer]
        capabilities = ["read", "edit"]
        [profiles.review]
        mcp = ["issues"]
        agents = ["coder"]
        [mcp.issues]
        command = "local-private-command"
        args = ["local-private-argument"]
        tools = ["get_issue"]
        lifecycle = "shared"
        [agents.coder]
        adapter = "acp"
        command = "local-private-agent"
        workspaces = ["current"]
        [mounts.a]
        path = {root:?}
        profile = "writer"
        [mounts.b]
        path = {root:?}
        profile = "review"
    "#
        ),
    )
    .unwrap();
    let (state, base, admin) = start_relay("profiles", None).await;
    let client = local_client();
    let agent = tokio::spawn(run_agent(AgentConfig {
        relay_url: base.clone(),
        pair_token: Some(state.mint_pair_token().await.unwrap().pair_token),
        device_token: None,
        device_name: "profiles".into(),
        workspaces: mcptun_agent::load_mounts(&config, &[]).unwrap(),
    }));
    let snap = wait_status(&client, &admin, "profiles", |s| s.total_workspaces == 2).await;
    let a = &snap.workspaces[0];
    let b = &snap.workspaces[1];
    assert_eq!(a.root_label, b.root_label);
    assert_eq!(b.capabilities, Capabilities::read_only());
    assert!(b.extensions.mcp["issues"].contains("get_issue"));
    assert_eq!(b.extensions.agents["coder"].len(), 1);
    let summary = serde_json::to_string(&snap).unwrap();
    assert!(!summary.contains("local-private") && !summary.contains("fingerprint"));
    let token_a = super::support::rotate_token(&state, "a").await;
    let token_b = super::support::rotate_token(&state, "b").await;
    let (token_a, token_b) = (token_a.as_str(), token_b.as_str());
    assert_ne!(token_a, token_b);
    let tools_a = list_tools(&client, &base, "a", token_a).await;
    let tools_b = list_tools(&client, &base, "b", token_b).await;
    assert!(tools_a.iter().any(|t| t == "change_files"));
    assert!(!tools_a.iter().any(|t| t == "subagent"));
    assert!(tools_b.iter().any(|t| t == "subagent"));
    assert!(tools_b.iter().any(|t| t == "mcp"));
    assert!(
        !tools_b
            .iter()
            .any(|t| matches!(t.as_str(), "change_files" | "run_command"))
    );
    let url_a = mcp_url(&base, "a");
    let url_b = mcp_url(&base, "b");
    let edit = json!({"writes":[{"path":"file","content":"hello"}],"request_key":"same"});
    let written = invoke(&client, &url_a, token_a, "change_files", edit).await;
    assert_eq!(written["result"]["isError"], false, "{written}");
    let recover = json!({"action":"recover","request_key":"same"});
    let recovered = invoke(&client, &url_a, token_a, "jobs", recover.clone()).await;
    assert_eq!(recovered["result"]["structuredContent"]["status"], "ok");
    let files = &written["result"]["structuredContent"]["files"];
    assert_eq!(files[0]["status"], "applied");
    assert_eq!(&recovered["result"]["structuredContent"]["files"], files);
    let bad = invoke(&client, &url_a, token_a, "change_files", json!({
        "request_key":"failed", "writes":[{"path":"missing","content":"no"}],
        "edits":[{"path":"file","replacements":[{"old_string":"x","new_string":"y"},{"old_string":"z","new_string":"y"}]}]
    })).await;
    assert_eq!(bad["result"]["isError"], true, "{bad}");
    let facts = &bad["result"]["structuredContent"];
    assert_eq!(facts["result"], "preflight_failed");
    assert_eq!(facts["errors"][1]["input"], "edits[0].replacements[1]");
    let failed = invoke(
        &client,
        &url_a,
        token_a,
        "jobs",
        json!({"action":"recover","request_key":"failed"}),
    )
    .await;
    assert_eq!(failed["result"]["structuredContent"]["status"], "failed");
    assert_eq!(
        failed["result"]["structuredContent"]["errors"],
        facts["errors"]
    );
    let other = invoke(&client, &url_b, token_b, "jobs", recover).await;
    assert_eq!(other["result"]["structuredContent"]["status"], "unknown");
    let large = invoke(
        &client,
        &url_b,
        token_b,
        "read_files",
        json!({
            "files":[{"path":"escaped.txt","max_bytes":204800}], "max_bytes":204800
        }),
    )
    .await;
    assert_eq!(large["result"]["isError"], false);
    let meta = &large["result"]["structuredContent"]["outputs"][0];
    let id = meta["path"]
        .as_str()
        .expect("escaped wire content should spill");
    assert_eq!(large["result"]["content"][1]["type"], "resource_link");
    let read = |offset| json!({"files":[{"path":id,"offset":offset,"max_bytes":49152}]});
    let other = invoke(&client, &url_a, token_a, "read_files", read(0)).await;
    assert_eq!(other["result"]["isError"], true);
    let mut bytes = Vec::new();
    for _ in 0..5 {
        let page = invoke(&client, &url_b, token_b, "read_files", read(bytes.len())).await;
        let page = &page["result"];
        let facts = &page["structuredContent"];
        assert_eq!(facts["offset"], bytes.len());
        assert_eq!(facts["encoding"], "utf8");
        bytes.extend_from_slice(page["content"][1]["text"].as_str().unwrap().as_bytes());
        assert_eq!(facts["next_offset"], bytes.len());
        if facts["complete"] == true {
            break;
        }
    }
    assert_eq!(meta["length"], bytes.len());
    assert_eq!(meta["sha256"], hex::encode(Sha256::digest(&bytes)));
    assert!(String::from_utf8(bytes).unwrap().contains(&body));
    agent.abort();
}

#[tokio::test]
async fn subagent_acp_turns_over_relay_keep_identity_and_stop_on_revocation() {
    use std::fs;

    let dir = TempDir::new("acp");
    let root = dir.0.join("workspace");
    fs::create_dir(&root).unwrap();
    let script = dir.0.join("fixture.sh");
    fs::write(&script, include_str!("support/acp.sh")).unwrap();
    let config = dir.0.join("acp.toml");
    fs::write(
        &config,
        format!(
            r#"
        [profiles.delegate]
        capabilities = []
        agents = ["coder"]
        [agents.coder]
        adapter = "acp"
        command = "sh"
        args = [{script:?}]
        workspaces = ["current"]
        env = {{ PRIVATE_FIXTURE = "private-stderr" }}
        [mounts.a]
        path = {root:?}
        profile = "delegate"
        [mounts.b]
        path = {root:?}
        profile = "delegate"
    "#
        ),
    )
    .unwrap();
    let (state, base, admin) = start_relay("acp", None).await;
    let client = local_client();
    let agent = tokio::spawn(run_agent(AgentConfig {
        relay_url: base.clone(),
        pair_token: Some(state.mint_pair_token().await.unwrap().pair_token),
        device_token: None,
        device_name: "acp".into(),
        workspaces: mcptun_agent::load_mounts(&config, &[]).unwrap(),
    }));
    let snap = wait_status(&client, &admin, "acp", |s| s.total_workspaces == 2).await;
    let a = mcp_url(&base, "a");
    let b = mcp_url(&base, "b");
    let token_a = super::support::rotate_token(&state, "a").await;
    let token_b = super::support::rotate_token(&state, "b").await;
    let (token_a, token_b) = (token_a.as_str(), token_b.as_str());
    let delegate = |args| invoke(&client, &a, token_a, "subagent", args);
    let jobs = |args| invoke(&client, &a, token_a, "jobs", args);
    let listed = delegate(json!({"action":"list"})).await;
    let provider = &listed["result"]["structuredContent"]["providers"][0];
    assert_eq!(provider["capabilities"]["steer"], false, "{listed}");
    assert_eq!(provider["capabilities"]["incremental"], true);
    assert!(!root.join("launches").exists());
    let start = json!({"action":"start","provider":"coder","task":"begin","request_key":"turn-1"});
    let (one, two) = tokio::join!(delegate(start.clone()), delegate(start.clone()));
    let first = &one["result"]["structuredContent"];
    assert_eq!(first["status"], "ok", "{one}");
    assert!(first.get("git_before").is_none());
    assert!(first.get("evidence").is_none());
    let id = first["agent_id"].as_str().unwrap();
    let job = first["job_id"].as_str().unwrap();
    for response in [
        two,
        delegate(start).await,
        jobs(json!({"action":"recover","request_key":"turn-1"})).await,
    ] {
        let facts = &response["result"]["structuredContent"];
        assert_eq!(facts["agent_id"], id, "{response}");
        assert_eq!(facts["job_id"], job);
    }
    let other = invoke(
        &client,
        &b,
        token_b,
        "subagent",
        json!({"action":"message","agent_id":id,"message":"cross"}),
    )
    .await;
    assert_eq!(
        other["result"]["structuredContent"]["error_code"],
        "conflict"
    );
    let other = invoke(
        &client,
        &b,
        token_b,
        "jobs",
        json!({"action":"recover","request_key":"turn-1"}),
    )
    .await;
    assert_eq!(other["result"]["structuredContent"]["status"], "unknown");
    let second = delegate(json!({"action":"message","agent_id":id,"message":"hold","wait_ms":0,"request_key":"turn-2"})).await;
    let active = second["result"]["structuredContent"]["job_id"]
        .as_str()
        .unwrap();
    assert_ne!(active, job);
    let events = timeout(Duration::from_secs(5), async {
        loop {
            let reply =
                jobs(json!({"action":"observe","targets":[{"job_id":active,"cursor":0}]})).await;
            if tool_text(&reply).contains("round 2 tests passed") {
                break reply;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(tool_text(&events).contains("inspect file"));
    for private in [
        "wrong-session",
        "private-thought",
        "private-session",
        "private-tool-input",
        "private-stderr",
    ] {
        assert!(!events.to_string().contains(private));
    }
    for args in [
        json!({"action":"message","agent_id":id,"message":"busy"}),
        json!({"action":"close","agent_id":id}),
    ] {
        let busy = delegate(args).await;
        assert_eq!(busy["result"]["structuredContent"]["error_code"], "busy");
        assert!(tool_text(&busy).contains(active));
    }
    let steer =
        delegate(json!({"action":"steer","agent_id":id,"job_id":active,"message":"change"})).await;
    assert!(tool_text(&steer).contains("does not support steer"));
    let cancelled = jobs(json!({"action":"cancel","job_id":active})).await;
    assert_eq!(cancelled["result"]["isError"], false);
    let done = jobs(json!({"action":"observe","targets":[{"job_id":active}],"wait_ms":4000})).await;
    assert_eq!(
        done["result"]["structuredContent"]["jobs"][0]["status"], "cancelled",
        "{done}"
    );
    assert_eq!(
        fs::read_to_string(root.join("cancellations")).unwrap(),
        "4\n"
    );
    assert_eq!(
        fs::read_to_string(root.join("transcript")).unwrap(),
        "1 begin\n2 hold\n"
    );
    assert_eq!(
        fs::read_to_string(root.join("launches"))
            .unwrap()
            .lines()
            .count(),
        1
    );
    let stale = delegate(json!({"action":"message","agent_id":id,"message":"stale"})).await;
    assert_eq!(
        stale["result"]["structuredContent"]["error_code"],
        "conflict"
    );
    for (task, expected) in [
        ("permission", "failed"),
        ("disconnect", "unknown"),
        ("begin", "ok"),
    ] {
        let result =
            delegate(json!({"action":"start","provider":"coder","task":task,"request_key":task}))
                .await;
        assert_eq!(
            result["result"]["structuredContent"]["status"], expected,
            "{result}"
        );
        assert_eq!(result["result"]["isError"], expected != "ok");
        let recover = jobs(json!({"action":"recover","request_key":task})).await;
        assert_eq!(recover["result"]["structuredContent"]["status"], expected);
    }
    assert!(root.join("denied").exists());
    let hold =
        delegate(json!({"action":"start","provider":"coder","task":"hold","wait_ms":0})).await;
    assert_eq!(hold["result"]["isError"], false);
    timeout(Duration::from_secs(5), async {
        while !fs::read_to_string(root.join("transcript"))
            .unwrap()
            .ends_with("1 hold\n")
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(state.revoke_device(&snap.devices[0].id).await.unwrap());
    let exit = timeout(Duration::from_secs(5), agent)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(exit, AgentExit::Revoked(_)));
    assert_eq!(
        fs::read_to_string(root.join("cancellations")).unwrap(),
        "4\n3\n"
    );
    for pid in fs::read_to_string(root.join("launches")).unwrap().lines() {
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
    }
}

#[tokio::test]
async fn classified_http_waits_detach_and_leave_both_mounts_controllable() {
    if matches!(SandboxBackend::detect(), SandboxBackend::Unavailable { .. }) {
        if matches!(
            std::env::var("MCPTUN_REQUIRE_SANDBOX")
                .ok()
                .as_deref()
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("1" | "true")
        ) {
            panic!("sandbox required by MCPTUN_REQUIRE_SANDBOX (classified HTTP waits)");
        }
        eprintln!("skipping classified HTTP waits (no execution backend)");
        return;
    }
    let caps = Capabilities::read_exec();
    let a = TempDir::new("runtime-a");
    let b = TempDir::new("runtime-b");
    std::fs::write(a.0.join("Makefile"), "test:\n\t@false\n").unwrap();
    let (state, base, admin) = start_relay("runtime", None).await;
    let client = local_client();
    let agent = tokio::spawn(run_agent(AgentConfig {
        relay_url: base.clone(),
        pair_token: Some(state.mint_pair_token().await.unwrap().pair_token),
        device_token: None,
        device_name: "execution".into(),
        workspaces: vec![
            ws_spec("a", a.0.clone(), caps),
            ws_spec("b", b.0.clone(), caps),
        ],
    }));
    let snap = wait_status(&client, &admin, "runtime", |s| s.total_workspaces == 2).await;
    let token_a = super::support::rotate_token(&state, "a").await;
    let token_b = super::support::rotate_token(&state, "b").await;
    let token = |id: &str| match id {
        "a" => token_a.as_str(),
        "b" => token_b.as_str(),
        _ => panic!("unknown mount"),
    };
    let url_a = mcp_url(&base, "a");
    let url_b = mcp_url(&base, "b");
    let run = |args| invoke(&client, &url_a, token("a"), "run_command", args);
    let fail = json!({"program":"false","request_key":"failed-once"});
    let first = run(fail.clone()).await;
    let failed = &first["result"]["structuredContent"];
    assert_eq!(first["result"]["isError"], true, "{first}");
    assert_eq!(failed["phase"], "done");
    assert_eq!(failed["exit_code"], 1);
    assert_eq!(failed["status"], "failed");
    assert!(tool_text(&first).contains("exit=1"));
    let retry = run(fail).await;
    assert_eq!(retry["result"]["isError"], true);
    assert_eq!(&retry["result"]["structuredContent"], failed);
    let query = invoke(
        &client,
        &url_a,
        token("a"),
        "jobs",
        json!({"action":"observe","targets":[{"job_id":failed["job_id"]}]}),
    )
    .await;
    assert_eq!(query["result"]["isError"], false);
    let observed = &query["result"]["structuredContent"]["jobs"][0];
    assert_eq!(observed["status"], "failed");
    assert_eq!(observed["exit_code"], 1);
    let check = run(json!({"program":"make","args":["test"],"timeout_ms":600000})).await;
    assert_eq!(check["result"]["isError"], true);
    assert_eq!(
        check["result"]["structuredContent"]["status"], "failed",
        "{check}"
    );
    assert!(
        check["result"]["structuredContent"]
            .get("evidence")
            .is_none()
    );
    let shell = invoke(
        &client,
        &url_a,
        token("a"),
        "shell",
        json!({"action":"start"}),
    )
    .await;
    let session_id = shell["result"]["structuredContent"]["session_id"]
        .as_str()
        .unwrap();
    let cmd = invoke(
        &client,
        &url_a,
        token("a"),
        "shell",
        json!({"action":"exec","command":"false","session_id":session_id}),
    )
    .await;
    assert_eq!(cmd["result"]["isError"], true);
    assert_eq!(cmd["result"]["structuredContent"]["exit_code"], 1);

    let shell_job = run(json!({"program":"sh","args":["-c","sleep 60"],"wait_ms":0})).await;
    let id = &shell_job["result"]["structuredContent"]["job_id"];
    sleep(Duration::from_millis(80)).await;
    let started = std::time::Instant::now();
    let cancel = invoke(
        &client,
        &url_a,
        &token_a,
        "jobs",
        json!({"action":"cancel","job_id":id}),
    )
    .await;
    let ack = started.elapsed();
    assert_eq!(cancel["result"]["isError"], false);
    let done = invoke(
        &client,
        &url_a,
        &token_a,
        "jobs",
        json!({"action":"observe","targets":[{"job_id":id}],"wait_ms":2000}),
    )
    .await;
    eprintln!(
        "cancel case=relay ack_us={} done_us={}",
        ack.as_micros(),
        started.elapsed().as_micros()
    );
    assert_eq!(
        done["result"]["structuredContent"]["jobs"][0]["status"],
        "cancelled"
    );

    let start = json!({"program":"sleep","args":["30"],"timeout_ms":40000,"wait_ms":0});
    let job_a = run(start.clone()).await;
    let job_b = invoke(&client, &url_b, token("b"), "run_command", start).await;
    let mut ids = Vec::new();
    for job in [&job_a, &job_b] {
        assert_eq!(
            job["result"]["structuredContent"]["phase"], "accepted",
            "{job}"
        );
        ids.push(
            job["result"]["structuredContent"]["job_id"]
                .as_str()
                .unwrap(),
        );
    }
    let targets =
        json!([{"job_id":ids[0]}, {"job_id":failed["job_id"],"cursor":observed["next_cursor"]}]);
    let jobs = |args| invoke(&client, &url_a, token("a"), "jobs", args);
    let ready = jobs(json!({"action":"observe","wait_ms":30000,"targets":targets})).await;
    let facts = &ready["result"]["structuredContent"];
    assert_eq!(ready["result"]["isError"], false, "{ready}");
    assert_eq!(facts["wake"], "done");
    assert_eq!(facts["jobs"][0]["job_id"], ids[0]);
    assert_eq!(facts["jobs"][1], *observed);
    assert!(matches!(
        facts["jobs"][0]["status"].as_str(),
        Some("queued" | "running")
    ));
    let timed =
        jobs(json!({"action":"observe","targets":targets,"mode":"all","wait_ms":100})).await;
    assert_eq!(timed["result"]["structuredContent"]["wake"], "timeout");
    assert_eq!(
        timed["result"]["structuredContent"]["jobs"][0]["status"],
        "running"
    );
    assert_eq!(timed["result"]["structuredContent"]["jobs"][1], *observed);
    let waiters = |n| {
        let mut calls = JoinSet::new();
        for _ in 0..n {
            let client = client.clone();
            let url = url_a.clone();
            let token = token("a").to_owned();
            let args = json!({"action":"observe","targets":[{"job_id":ids[0]}],"wait_ms":25000});
            calls.spawn(async move { invoke(&client, &url, &token, "jobs", args).await });
        }
        calls
    };
    let mut calls = waiters(16);
    timeout(Duration::from_secs(3), async {
        for _ in 0..12 {
            let busy = calls.join_next().await.unwrap().unwrap();
            assert_eq!(
                busy["result"]["structuredContent"]["error_code"], "busy",
                "{busy}"
            );
            assert!(tool_text(&busy).contains("wait"));
        }
    })
    .await
    .unwrap();
    assert_eq!(state.pending_call_count(), 4);
    calls.shutdown().await;
    timeout(Duration::from_secs(2), async {
        while state.pending_call_count() != 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("HTTP abandonment should remove pending calls");
    let mut calls = waiters(4);
    timeout(Duration::from_secs(2), async {
        while state.pending_call_count() < 4 {
            assert!(
                calls.try_join_next().is_none(),
                "Agent leaked an abandoned wait"
            );
            sleep(Duration::from_millis(10)).await;
        }
        for (mount, url, id) in [("b", &url_b, ids[1]), ("a", &url_a, ids[0])] {
            let get = invoke(
                &client,
                url,
                token(mount),
                "jobs",
                json!({"action":"observe","targets":[{"job_id":id}]}),
            )
            .await;
            assert_eq!(
                get["result"]["structuredContent"]["jobs"][0]["status"], "running",
                "{get}"
            );
            let cancel = invoke(
                &client,
                url,
                token(mount),
                "jobs",
                json!({"action":"cancel","job_id":id}),
            )
            .await;
            assert_eq!(cancel["result"]["isError"], false, "{cancel}");
        }
        while let Some(wait) = calls.join_next().await {
            let wait = wait.unwrap();
            assert_eq!(
                wait["result"]["structuredContent"]["jobs"][0]["status"], "cancelled",
                "{wait}"
            );
            assert_eq!(wait["result"]["isError"], false);
        }
    })
    .await
    .unwrap();
    let long = run(json!({"program":"sleep","args":["30"],"wait_ms":0})).await;
    assert_eq!(long["result"]["structuredContent"]["phase"], "accepted");
    assert!(state.revoke_device(&snap.devices[0].id).await.unwrap());
    let exit = timeout(Duration::from_secs(2), agent)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(exit, AgentExit::Revoked(_)));
}
