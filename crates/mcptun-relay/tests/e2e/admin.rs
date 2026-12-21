use serde_json::{Value, json};

use super::support::{local_client, mcp_post, mcp_url, mounted_relay, start_relay};

#[tokio::test]
async fn public_and_admin_endpoints_are_separate() {
    let (_, public_base, admin_base) = start_relay("test-admin-secret", None).await;
    let client = local_client();
    // Public plane hides /api/admin/* and serves minimal /
    let pub_root = client.get(format!("{public_base}/")).send().await.unwrap();
    assert_eq!(pub_root.status(), 200);
    let pub_admin = client
        .get(format!("{public_base}/api/admin/status"))
        .bearer_auth("test-admin-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(pub_admin.status(), 404);

    // Admin plane rejects proxied/Cloudflare headers even with valid token
    let proxied_admin = client
        .get(format!("{admin_base}/api/admin/status"))
        .bearer_auth("test-admin-secret")
        .header("CF-Ray", "8abc123456-SJC")
        .send()
        .await
        .unwrap();
    assert_eq!(proxied_admin.status(), 403);

    let dashboard = client.get(&admin_base).send().await.unwrap();
    assert_eq!(dashboard.status(), 200);
    assert!(
        !dashboard
            .headers()
            .contains_key("access-control-allow-origin")
    );
    assert!(
        !dashboard
            .text()
            .await
            .unwrap()
            .contains("test-admin-secret")
    );
    let status = format!("{admin_base}/api/admin/status");
    for request in [
        client.get(&status),
        client
            .get(&status)
            .header("x-mcptun-admin", "test-admin-secret"),
    ] {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), 401);
        assert_eq!(response.headers()["www-authenticate"], "Bearer");
    }
    for (origin, expected) in [(&admin_base, 200), (&public_base, 403)] {
        let response = client
            .get(&status)
            .header("origin", origin)
            .bearer_auth("test-admin-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
}

#[tokio::test]
async fn status_is_lightweight_and_probe_returns_only_the_catalog_and_summary() {
    let rig = mounted_relay().await;
    let status_raw: Value = rig
        .client
        .get(format!("{}/api/admin/status", rig.admin_base))
        .bearer_auth("test-admin-secret")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws0 = &status_raw["workspaces"][0];
    assert!(ws0["tool_count"].as_u64().unwrap() > 0);
    assert!(ws0.get("tools").is_none());
    assert!(ws0.get("tool_names").is_none());

    let admin_probe = rig
        .client
        .post(format!("{}/api/admin/test-mcp/ro", rig.admin_base))
        .bearer_auth("test-admin-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(admin_probe.status(), 200);
    let probe_text = admin_probe.text().await.unwrap();
    let probe_json: Value = serde_json::from_str(&probe_text).unwrap();
    assert_eq!(probe_json["probe"]["ok"], true);
    assert!(!probe_json["probe"]["sandbox"].as_str().unwrap().is_empty());
    assert!(probe_json["probe"]["rtt_ms"].is_u64());
    assert!(probe_json["tools"].is_array());
    assert!(!probe_text.contains("readme.md"));
    assert!(!probe_text.contains("app.rs"));
    assert!(!probe_text.contains(&rig.ro_dir.0.display().to_string()));
}

#[tokio::test]
async fn rotation_invalidates_the_previous_workspace_token() {
    let rig = mounted_relay().await;
    let tools_list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    let rot_json: Value = rig
        .client
        .post(format!(
            "{}/api/admin/workspaces/ro/rotate-token",
            rig.admin_base
        ))
        .bearer_auth("test-admin-secret")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let new_ro_token = rot_json["mcp_token"].as_str().unwrap().to_string();
    assert_ne!(new_ro_token, rig.ro_token);

    let old_tok_call = mcp_post(
        &rig.client,
        &mcp_url(&rig.public_base, "ro"),
        Some(&rig.ro_token),
        tools_list.clone(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(old_tok_call.status(), 401);
    let new_tok_call = mcp_post(
        &rig.client,
        &mcp_url(&rig.public_base, "ro"),
        Some(&new_ro_token),
        tools_list.clone(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(new_tok_call.status(), 200);
}
