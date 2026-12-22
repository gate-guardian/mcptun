use serde_json::{Value, json};

use super::support::{call_tool, list_tools, mcp_post, mcp_url, mounted_relay};

#[tokio::test]
async fn workspace_requires_its_bearer() {
    let rig = mounted_relay().await;
    let tools_list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    let no_auth = mcp_post(
        &rig.client,
        &mcp_url(&rig.public_base, "ro"),
        None,
        tools_list.clone(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(no_auth.status(), 401);
    let wrong_auth = mcp_post(
        &rig.client,
        &mcp_url(&rig.public_base, "ro"),
        Some("mcp_wrong"),
        tools_list.clone(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(wrong_auth.status(), 401);
    let url = mcp_url(&rig.public_base, "ro");
    for request in [rig.client.get(&url), rig.client.delete(&url)] {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), 401);
        assert!(response.headers().contains_key("www-authenticate"));
    }
    let response = rig
        .client
        .delete(&url)
        .bearer_auth(&rig.ro_token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);
}

#[tokio::test]
async fn negotiates_supported_versions_and_rejects_invalid_headers() {
    let rig = mounted_relay().await;
    let tools_list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    let init_resp = mcp_post(
        &rig.client,
        &mcp_url(&rig.public_base, "ro"),
        Some(&rig.ro_token),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        }),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(init_resp.status(), 200);
    assert!(init_resp.headers().contains_key("mcp-session-id"));
    assert_eq!(
        init_resp
            .headers()
            .get("mcp-protocol-version")
            .and_then(|v| v.to_str().ok()),
        Some("2025-11-25")
    );
    let init_json: Value = init_resp.json().await.unwrap();
    assert_eq!(init_json["result"]["protocolVersion"], "2025-11-25");

    let unsupported_init = mcp_post(
        &rig.client,
        &mcp_url(&rig.public_base, "ro"),
        Some(&rig.ro_token),
        json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "initialize",
            "params": { "protocolVersion": "2026-07-28" }
        }),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(unsupported_init.status(), 200);
    assert_eq!(
        unsupported_init
            .headers()
            .get("mcp-protocol-version")
            .and_then(|v| v.to_str().ok()),
        Some("2025-11-25")
    );
    let unsupported_json: Value = unsupported_init.json().await.unwrap();
    assert_eq!(unsupported_json["result"]["protocolVersion"], "2025-11-25");
    assert_ne!(unsupported_json["result"]["protocolVersion"], "2026-07-28");

    // Post-initialize requests validate MCP-Protocol-Version strictly: 2025-11-25 -> 200; 2026-07-28 / invalid -> 400.
    let valid_ver_list = mcp_post(
        &rig.client,
        &mcp_url(&rig.public_base, "ro"),
        Some(&rig.ro_token),
        tools_list.clone(),
    )
    .header("mcp-protocol-version", "2025-11-25")
    .send()
    .await
    .unwrap();
    assert_eq!(valid_ver_list.status(), 200);

    for (req_id, method, params, bad_ver) in [
        (101, "tools/list", json!(null), "2026-07-28"),
        (
            102,
            "tools/call",
            json!({ "name": "find_files", "arguments": {} }),
            "2026-07-28",
        ),
        (
            103,
            "tools/call",
            json!({ "name": "find_files", "arguments": {} }),
            "invalid",
        ),
    ] {
        let mut body = json!({ "jsonrpc": "2.0", "id": req_id, "method": method });
        if !params.is_null() {
            body["params"] = params;
        }
        let bad_resp = mcp_post(
            &rig.client,
            &mcp_url(&rig.public_base, "ro"),
            Some(&rig.ro_token),
            body,
        )
        .header("mcp-protocol-version", bad_ver)
        .send()
        .await
        .unwrap();
        assert_eq!(
            bad_resp.status(),
            400,
            "expected HTTP 400 for {method} with MCP-Protocol-Version: {bad_ver}"
        );
        assert!(bad_resp.headers().get("mcp-protocol-version").is_none());
        let err_json: Value = bad_resp.json().await.unwrap();
        assert_eq!(err_json["error"]["code"], -32600);
    }
}

#[tokio::test]
async fn catalog_reflects_permissions_and_supports_gzip() {
    let rig = mounted_relay().await;
    let tools_list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    let ro_tools_gzip = mcp_post(
        &rig.client,
        &mcp_url(&rig.public_base, "ro"),
        Some(&rig.ro_token),
        tools_list.clone(),
    )
    .header("accept-encoding", "gzip")
    .send()
    .await
    .unwrap();
    assert_eq!(
        ro_tools_gzip
            .headers()
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let ro_tools_gz_bytes = ro_tools_gzip.bytes().await.unwrap();
    assert!(ro_tools_gz_bytes.starts_with(&[0x1f, 0x8b]));

    let ro_tools_raw_resp = mcp_post(
        &rig.client,
        &mcp_url(&rig.public_base, "ro"),
        Some(&rig.ro_token),
        tools_list.clone(),
    )
    .send()
    .await
    .unwrap();
    let ro_tools_raw_bytes = ro_tools_raw_resp.bytes().await.unwrap();
    assert!(ro_tools_gz_bytes.len() < ro_tools_raw_bytes.len());
    let ro_tools: Value = serde_json::from_slice(&ro_tools_raw_bytes).unwrap();
    let ro_names: Vec<&str> = ro_tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(ro_names.contains(&"find_files"));
    assert!(ro_names.contains(&"read_files"));
    assert!(!ro_names.contains(&"change_files"));
    assert!(!ro_names.contains(&"run_command"));
    assert!(!ro_names.contains(&"jobs"));
    assert!(ro_names.contains(&"read_artifact"));

    let artifact = ro_tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "read_artifact")
        .unwrap();
    assert_eq!(artifact["inputSchema"]["required"], json!(["artifact_id"]));
    assert_eq!(
        artifact["inputSchema"]["properties"]["max_bytes"]["maximum"],
        524288
    );
    let rw_names = list_tools(&rig.client, &rig.public_base, "rw", &rig.rw_token).await;
    assert!(rw_names.iter().any(|n| n == "change_files"));
    assert!(rw_names.iter().any(|n| n == "worktrees"));
    assert!(!rw_names.iter().any(|n| n == "run_command"));
    for (name, args) in [
        ("project_context", json!({})),
        ("git", json!({"action":"status"})),
        ("checks", json!({"action":"discover"})),
    ] {
        assert!(!ro_names.contains(&name));
        assert!(!rw_names.iter().any(|n| n == name));
        let reply = call_tool(
            &rig.client,
            &rig.public_base,
            "rw",
            &rig.rw_token,
            name,
            args,
        )
        .await;
        assert_eq!(reply["error"]["code"], -32602, "{reply}");
    }
}

#[tokio::test]
async fn catalog_rejection_and_tool_errors_are_distinct() {
    let rig = mounted_relay().await;
    let trav_res = call_tool(
        &rig.client,
        &rig.public_base,
        "ro",
        &rig.ro_token,
        "read_files",
        json!({ "files": [{ "path": "../../etc/passwd" }] }),
    )
    .await;
    assert_eq!(trav_res["result"]["isError"], true);
    // The catalog rejects unpublished tools. The engine checks individual jobs actions.
    let rw_exec_denied = call_tool(
        &rig.client,
        &rig.public_base,
        "rw",
        &rig.rw_token,
        "run_command",
        json!({  "program": "cat", "args": ["app.rs"] }),
    )
    .await;
    assert_eq!(rw_exec_denied["error"]["code"], -32602);

    let rw_start_denied = call_tool(
        &rig.client,
        &rig.public_base,
        "rw",
        &rig.rw_token,
        "jobs",
        json!({ "action": "start", "steps": [{"kind":"exec","program":"true"}] }),
    )
    .await;
    assert_eq!(rw_start_denied["result"]["isError"], true);
}
