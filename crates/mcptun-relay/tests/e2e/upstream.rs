use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::{Json, Router, routing::post};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use image::{ImageFormat, Rgb, RgbImage};
use mcptun_agent::{AgentConfig, load_mounts, run_agent};
use serde_json::{Value, json};
use tokio::time::{sleep, timeout};

use super::runtime::invoke;
use super::support::{TempDir, local_client, mcp_url, start_relay, tool_text, wait_status};

fn facts(response: &Value) -> &Value {
    &response["result"]["structuredContent"]
}

#[tokio::test]
async fn stdio_services_are_lazy_filtered_scoped_and_cancellable() {
    let dir = TempDir::new("mcp-stdio");
    let root = dir.0.join("work");
    fs::create_dir(&root).unwrap();
    let script = dir.0.join("server.sh");
    fs::write(&script, include_str!("support/mcp.sh")).unwrap();
    let config = dir.0.join("mcp.toml");
    fs::write(
        &config,
        format!(
            r#"
        [profiles.servers]
        capabilities=[]
        mcp=["common","fresh"]
        [profiles.plans]
        capabilities=["read","exec","net"]
        mcp=["common"]
        [mcp.common]
        command="sh"
        args=[{script:?}]
        lifecycle="shared"
        tools=["echo"]
        [mcp.fresh]
        command="sh"
        args=[{script:?}]
        lifecycle="session"
        tools=["*"]
        [mounts.a]
        path={root:?}
        profile="servers"
        [mounts.b]
        path={root:?}
        profile="servers"
        [mounts.plan]
        path={root:?}
        profile="plans"
    "#
        ),
    )
    .unwrap();
    let (state, base, admin) = start_relay("mcp-stdio", None).await;
    let http = local_client();
    let agent = tokio::spawn(run_agent(AgentConfig {
        relay_url: base.clone(),
        pair_token: Some(state.mint_pair_token().await.unwrap().pair_token),
        device_token: None,
        device_name: "client".into(),
        workspaces: load_mounts(&config, &[]).unwrap(),
    }));
    let snap = wait_status(&http, &admin, "mcp-stdio", |s| s.total_workspaces == 3).await;
    let url = mcp_url(&base, "a");
    let token = super::support::rotate_token(&state, "a").await;
    let token = token.as_str();
    let rpc = |args| invoke(&http, &url, token, "mcp", args);
    let jobs = |args| invoke(&http, &url, token, "jobs", args);
    let list = rpc(json!({"action":"list"})).await;
    assert_eq!(facts(&list)["servers"][0]["ready"], false, "{list}");
    let denied = rpc(json!({"action":"call","server":"common","tool":"hidden"})).await;
    assert_eq!(facts(&denied)["error_code"], "permission_denied");
    assert!(!root.join("starts").exists());
    let browse = json!({"action":"search","server":"common","query":"round"});
    let (one, two) = tokio::join!(rpc(browse.clone()), rpc(browse.clone()));
    for page in [one, two] {
        assert_eq!(facts(&page)["tools"][0]["tool"], "echo", "{page}");
        assert!(!page.to_string().contains("hidden"));
    }
    assert_eq!(
        fs::read_to_string(root.join("starts"))
            .unwrap()
            .lines()
            .count(),
        1
    );
    let desc = rpc(json!({"action":"describe","server":"common","tool":"echo"})).await;
    assert_eq!(facts(&desc)["tool"]["inputSchema"]["type"], "object");
    let input = json!({"action":"call","server":"common","tool":"echo","arguments":{"action":"one"},"request_key":"once"});
    let (one, two) = tokio::join!(rpc(input.clone()), rpc(input));
    assert_eq!(facts(&one)["status"], "ok", "{one}");
    assert_eq!(facts(&one)["job_id"], facts(&two)["job_id"]);
    assert_eq!(facts(&two)["result"]["round"], 1);
    assert_eq!(fs::read_to_string(root.join("calls")).unwrap(), "one\n");
    let job = jobs(json!({"action":"get","targets":[{"job_id":facts(&one)["job_id"]}]})).await;
    assert_eq!(facts(&job)["jobs"][0]["result"]["round"], 1);
    let media = rpc(
        json!({"action":"call","server":"common","tool":"echo","arguments":{"action":"media"}}),
    )
    .await;
    let media_id = &facts(&media)["job_id"];
    let batch = jobs(json!({"action":"get","targets":[
        {"job_id":media_id}, {"job_id":facts(&one)["job_id"]}
    ]}))
    .await;
    assert_eq!(facts(&batch)["jobs"][0]["job_id"], *media_id);
    assert!(facts(&batch)["jobs"][0].get("result").is_none());
    assert_eq!(facts(&batch)["jobs"][1]["result"]["round"], 1);
    let blocks = &batch["result"]["content"];
    assert!(
        blocks[1]["text"]
            .as_str()
            .unwrap()
            .contains(media_id.as_str().unwrap())
    );
    assert_eq!(blocks[2]["data"], "AQID");
    let step = json!({"kind":"tool","tool":"mcp","arguments":{"action":"call","server":"common","tool":"echo","arguments":{"action":"media"}}});
    let mut plan = json!({"action":"start","request_key":"media-job","steps":[step]});
    assert_eq!(
        facts(&jobs(plan.clone()).await)["error_code"],
        "permission_denied"
    );
    let plan_url = mcp_url(&base, "plan");
    let plan_token = super::support::rotate_token(&state, "plan").await;
    let plan_token = plan_token.as_str();
    let submit = |args| invoke(&http, &plan_url, plan_token, "jobs", args);
    let first = submit(plan.clone()).await;
    let job = &facts(&first)["job_id"];
    assert!(job.is_string(), "{first}");
    plan["steps"][0]["arguments"]["wait_ms"] = json!(0);
    assert_eq!(facts(&submit(plan).await)["job_id"], *job);
    let snapshot = submit(json!({"action":"wait","targets":[{"job_id":job}]})).await;
    let meta = &facts(&snapshot)["jobs"][0]["step_artifacts"]["0"][0];
    assert_eq!(meta["length"], 3, "{snapshot}");
    assert!(tool_text(&snapshot).contains(meta["artifact_id"].as_str().unwrap()));
    let read = json!({"action":"read_artifact","artifact_id":meta["artifact_id"]});
    assert_eq!(
        facts(&jobs(read.clone()).await)["error_code"],
        "invalid_input"
    );
    assert_eq!(submit(read).await["result"]["content"][1]["text"], "AQID");
    let open = || rpc(json!({"action":"open","server":"fresh"}));
    let a = open().await;
    let b = open().await;
    let sid = &facts(&a)["session_id"];
    let other = &facts(&b)["session_id"];
    assert!(sid.is_string() && sid != other);
    let run = |session: &Value, action: &str| json!({"action":"call","server":"fresh","tool":"echo","session_id":session,"arguments":{"action":action}});
    for (session, expected) in [(sid, 1), (sid, 2), (other, 1)] {
        let result = rpc(run(session, "next")).await;
        assert_eq!(facts(&result)["result"]["round"], expected, "{result}");
    }
    let cross = invoke(
        &http,
        &mcp_url(&base, "b"),
        &super::support::rotate_token(&state, "b").await,
        "mcp",
        run(sid, "next"),
    )
    .await;
    assert_eq!(facts(&cross)["error_code"], "conflict");
    let failed = rpc(run(other, "fail")).await;
    assert_eq!(facts(&failed)["status"], "failed");
    assert!(tool_text(&failed).contains("rejected"));
    let lost = rpc(run(other, "disconnect")).await;
    assert_eq!(facts(&lost)["status"], "unknown");
    assert_eq!(
        facts(&rpc(run(other, "next")).await)["error_code"],
        "conflict"
    );
    let mut hold = run(sid, "hold");
    hold["wait_ms"] = json!(0);
    let running = rpc(hold).await;
    let active = &facts(&running)["job_id"];
    timeout(Duration::from_secs(4), async {
        while !fs::read_to_string(root.join("calls"))
            .unwrap()
            .contains("hold")
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let close = rpc(json!({"action":"close","session_id":sid})).await;
    assert_eq!(facts(&close)["error_code"], "busy");
    jobs(json!({"action":"cancel","job_id":active})).await;
    let ended = jobs(json!({"action":"wait","targets":[{"job_id":active}],"wait_ms":4000})).await;
    assert_eq!(facts(&ended)["jobs"][0]["status"], "cancelled", "{ended}");
    fs::write(root.join("changed"), "").unwrap();
    assert_eq!(facts(&rpc(browse).await)["tools"], json!([]));
    let removed = rpc(json!({"action":"call","server":"common","tool":"echo"})).await;
    assert_eq!(facts(&removed)["status"], "failed");
    let wildcard = rpc(json!({"action":"search","server":"fresh","limit":1})).await;
    assert_eq!(facts(&wildcard)["next_offset"], 1);
    let wildcard = rpc(json!({"action":"search","server":"fresh","offset":1})).await;
    assert_eq!(facts(&wildcard)["tools"][0]["tool"], "new");
    assert!(state.revoke_device(&snap.devices[0].id).await.unwrap());
    timeout(Duration::from_secs(4), agent)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn http_session_negotiates_json_and_sse_and_retains_background_images() {
    let mut n = 7u32;
    let image = RgbImage::from_fn(640, 480, |_, _| {
        n = n.wrapping_mul(1664525).wrapping_add(1013904223);
        Rgb([(n >> 8) as u8, (n >> 16) as u8, (n >> 24) as u8])
    });
    let mut png = std::io::Cursor::new(Vec::new());
    image.write_to(&mut png, ImageFormat::Png).unwrap();
    let png = png.into_inner();
    let shot = Arc::new(STANDARD.encode(&png));
    assert!(shot.len() > 1024 * 1024);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let closed = Arc::new(AtomicUsize::new(0));
    let deleted = closed.clone();
    let app = Router::new().route("/mcp", post(move |headers: HeaderMap, Json(msg):Json<Value>| {
        let data = shot.clone();
        async move {
        assert_eq!(headers["authorization"], "Bearer local-fixture");
        let id = &msg["id"];
        let response = |result:Value| Json(json!({"jsonrpc":"2.0","id":id,"result":result}));
        if msg["method"] == "initialize" {
            return ([("mcp-session-id","private-upstream-session")],response(json!({
                "protocolVersion":"2025-06-18","capabilities":{"tools":{}}
            }))).into_response();
        }
        assert_eq!(headers["mcp-session-id"],"private-upstream-session");
        assert_eq!(headers["mcp-protocol-version"],"2025-06-18");
        match msg["method"].as_str().unwrap() {
            "notifications/initialized" | "notifications/cancelled" => StatusCode::ACCEPTED.into_response(),
            "tools/list" => response(json!({"tools":[{"name":"shot","inputSchema":{"type":"object"}}]})).into_response(),
            "tools/call" => {
                if msg["params"]["arguments"]["hold"] == true { sleep(Duration::from_secs(10)).await; }
                let data = data.as_str();
                let value = response(json!({"content":[{"type":"text","text":"screen"},{"type":"image","mimeType":"image/png","data":data}]})).0;
                ([("content-type","text/event-stream")],format!(": hello\r\n\r\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}}\r\n\r\ndata: {value}\r\n\r\n")).into_response()
            }
            _ => panic!("unexpected request")
        }
    }}).delete(move |headers:HeaderMap| async move {
        assert_eq!(headers["mcp-session-id"],"private-upstream-session");
        deleted.fetch_add(1,Ordering::SeqCst);
        StatusCode::NO_CONTENT
    })).route("/stateless", post(|Json(msg):Json<Value>|async move {
        Json(json!({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}}))
    }));
    let upstream = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let dir = TempDir::new("mcp-http");
    let root = dir.0.join("work");
    fs::create_dir(&root).unwrap();
    let cfg = dir.0.join("mcp.toml");
    let key = dir.0.join("key");
    fs::write(&key, "local-fixture").unwrap();
    fs::write(
        &cfg,
        format!(
            r#"
        [profiles.p]
        mcp=["browser","stateless"]
        [mcp.stateless]
        lifecycle="session"
        tools=["*"]
        url="http://{addr}/stateless"
        [mcp.browser]
        lifecycle="session"
        tools=["shot"]
        url="http://{addr}/mcp"
        bearer={{file={key:?}}}
        [mounts.a]
        path={root:?}
        profile="p"
    "#
        ),
    )
    .unwrap();
    let (state, base, admin) = start_relay("mcp-http", None).await;
    let client = local_client();
    let agent = tokio::spawn(run_agent(AgentConfig {
        relay_url: base.clone(),
        pair_token: Some(state.mint_pair_token().await.unwrap().pair_token),
        device_token: None,
        device_name: "http".into(),
        workspaces: load_mounts(&cfg, &[]).unwrap(),
    }));
    let snap = wait_status(&client, &admin, "mcp-http", |s| s.total_workspaces == 1).await;
    let url = mcp_url(&base, "a");
    let token = super::support::rotate_token(&state, "a").await;
    let token = token.as_str();
    let rpc = |name, args| invoke(&client, &url, token, name, args);
    let invalid = rpc("mcp", json!({"action":"open","server":"stateless"})).await;
    assert_eq!(facts(&invalid)["error_code"], "invalid_input");
    assert!(tool_text(&invalid).contains("shared lifecycle"));
    assert_eq!(facts(&rpc("list_dirs", json!({})).await)["status"], "ok");
    let open = rpc("mcp", json!({"action":"open","server":"browser"})).await;
    assert!(!open.to_string().contains("private-upstream"));
    let sid = &facts(&open)["session_id"];
    let accepted = rpc(
        "mcp",
        json!({"action":"call","server":"browser","session_id":sid,"tool":"shot","wait_ms":0}),
    )
    .await;
    let get = rpc(
        "jobs",
        json!({"action":"wait","targets":[{"job_id":facts(&accepted)["job_id"]}],"wait_ms":5000}),
    )
    .await;
    let meta = &facts(&get)["jobs"][0]["artifacts"][0];
    assert_eq!(meta["length"], png.len(), "{get}");
    assert!(tool_text(&get).contains("screen"));
    let read = rpc(
        "jobs",
        json!({"action":"read_artifact","artifact_id":meta["artifact_id"],"offset":png.len()-3000}),
    )
    .await;
    assert_eq!(
        STANDARD
            .decode(read["result"]["content"][1]["text"].as_str().unwrap())
            .unwrap(),
        png[png.len() - 3000..]
    );
    let thumb = rpc(
        "jobs",
        json!({"action":"read_artifact","artifact_id":meta["artifact_id"],"thumbnail":true}),
    )
    .await;
    let bytes = STANDARD
        .decode(thumb["result"]["content"][1]["data"].as_str().unwrap())
        .unwrap();
    assert!(image::load_from_memory(&bytes).unwrap().width() < 640);
    let close = rpc("mcp", json!({"action":"close","session_id":sid})).await;
    assert_eq!(facts(&close)["closed"], true, "{close}");
    assert_eq!(closed.load(Ordering::SeqCst), 1);
    let second = rpc("mcp", json!({"action":"open","server":"browser"})).await;
    let sid = &facts(&second)["session_id"];
    let timed = rpc("mcp",json!({"action":"call","server":"browser","session_id":sid,"tool":"shot","arguments":{"hold":true},"timeout_ms":500})).await;
    assert_eq!(facts(&timed)["status"], "unknown", "{timed}");
    assert_eq!(closed.load(Ordering::SeqCst), 2);
    let stale = rpc(
        "mcp",
        json!({"action":"call","server":"browser","session_id":sid,"tool":"shot"}),
    )
    .await;
    assert_eq!(facts(&stale)["error_code"], "conflict");
    assert!(state.revoke_device(&snap.devices[0].id).await.unwrap());
    agent.await.unwrap().unwrap();
    upstream.abort();
}
