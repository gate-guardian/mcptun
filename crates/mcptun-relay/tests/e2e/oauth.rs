use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::support::oauth::{
    OAuthClient, REDIRECT, VERIFIER, extract_csrf_from_html, oauth_approve, oauth_consent_html,
    oauth_token_request, redirect_params,
};
use super::support::{MountedRelay, admin_status, mcp_post, mcp_url, mounted_relay};

async fn oauth_relay() -> MountedRelay {
    let relay = mounted_relay().await;
    relay.state.set_public_url(relay.public_base.clone()).await;
    relay
}

#[tokio::test]
async fn unknown_scopes_are_rejected_before_consent_or_exchange() {
    let relay = oauth_relay().await;
    let oauth = OAuthClient::register(&relay.client, &relay.public_base).await;
    let resp = relay
        .client
        .get(format!("{}/oauth/authorize", relay.public_base))
        .query(&[
            ("response_type", "code"),
            ("client_id", &oauth.id),
            ("redirect_uri", REDIRECT),
            ("scope", "mcp:tools other"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["error"],
        "invalid_scope"
    );
    let resp = oauth_token_request(
        &relay.client,
        &relay.public_base,
        &[("grant_type", "refresh_token"), ("scope", "other")],
    )
    .await;
    assert_eq!(
        resp.json::<Value>().await.unwrap()["error"],
        "invalid_scope"
    );
}

#[tokio::test]
async fn discovery_links_the_workspace_to_its_authorization_server() {
    let relay = oauth_relay().await;
    let client = &relay.client;
    let public_base = &relay.public_base;
    // Unauthenticated /d/ro/mcp returns 401 with WWW-Authenticate resource_metadata
    let challenge_resp = mcp_post(
        client,
        &mcp_url(public_base, "ro"),
        None,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(challenge_resp.status(), 401);
    let www_auth = challenge_resp
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(www_auth.contains("resource_metadata="));
    assert!(www_auth.contains("/.well-known/oauth-protected-resource/d/ro/mcp"));

    // Fetch RFC 9728 PRM and RFC 8414 AS metadata (CIMD flag supported)
    let prm: Value = client
        .get(format!(
            "{public_base}/.well-known/oauth-protected-resource/d/ro/mcp"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prm["resource"], format!("{public_base}/d/ro/mcp"));
    assert_eq!(prm["authorization_servers"][0], public_base.as_str());

    let as_meta: Value = client
        .get(format!(
            "{public_base}/.well-known/oauth-authorization-server"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(as_meta["client_id_metadata_document_supported"], true);
    assert_eq!(as_meta["code_challenge_methods_supported"][0], "S256");
}

#[tokio::test]
async fn consent_preserves_state_and_rejects_invalid_proof() {
    let relay = oauth_relay().await;
    let client = &relay.client;
    let public_base = &relay.public_base;
    let oauth = OAuthClient::register(client, public_base).await;
    let csrf1 = oauth
        .consent(&[
            ("state", "xyz123"),
            ("resource", &mcp_url(public_base, "ro")),
        ])
        .await;
    let bad_pass = oauth_approve(client, public_base, &csrf1, "wrong-pass", "ro").await;
    assert_eq!(bad_pass.status(), 401);
    let csrf2 = extract_csrf_from_html(&bad_pass.text().await.unwrap());

    let ok_auth = oauth_approve(client, public_base, &csrf2, "test-admin-secret", "ro").await;
    assert_eq!(ok_auth.status(), 302);
    let loc_params = redirect_params(&ok_auth);
    assert_eq!(loc_params["state"], "xyz123");
    assert_eq!(loc_params["iss"], public_base.as_str());
    let code = loc_params["code"].clone();
    assert!(!code.is_empty());

    let bad_pkce = oauth
        .exchange(
            &code,
            "wrong-verifier-with-at-least-43-characters-long-0000",
        )
        .await;
    assert_eq!(bad_pkce.status(), 400);
    assert_eq!(oauth.exchange(&code, VERIFIER).await.status(), 400);
}

#[tokio::test]
async fn grant_scope_survives_refresh_and_ends_at_revocation() {
    let relay = oauth_relay().await;
    let client = &relay.client;
    let public_base = &relay.public_base;
    let oauth = OAuthClient::register(client, public_base).await;
    let admin_base = &relay.admin_base;
    let code = oauth.code("test-admin-secret", "ro", &[]).await;
    let tok_resp = oauth.exchange(&code, VERIFIER).await;
    assert_eq!(tok_resp.status(), 200);
    let tok_json: Value = tok_resp.json().await.unwrap();
    let access_token = tok_json["access_token"].as_str().unwrap().to_string();
    let refresh_token = tok_json["refresh_token"].as_str().unwrap().to_string();
    let replay_code = oauth.exchange(&code, VERIFIER).await;
    assert_eq!(replay_code.status(), 400);

    // Access token works on /d/ro/mcp, rejected with 403 on /d/rw/mcp
    let tools_list = json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/list" });
    let ro_call = mcp_post(
        client,
        &mcp_url(public_base, "ro"),
        Some(&access_token),
        tools_list.clone(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(ro_call.status(), 200);
    let rw_cross = mcp_post(
        client,
        &mcp_url(public_base, "rw"),
        Some(&access_token),
        tools_list.clone(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(rw_cross.status(), 403);

    // Refresh token rotation invalidates old refresh token and yields new access token
    let refresh_resp = oauth.refresh(&refresh_token).await;
    assert_eq!(refresh_resp.status(), 200);
    let refreshed: Value = refresh_resp.json().await.unwrap();
    let access2 = refreshed["access_token"].as_str().unwrap().to_string();
    let old_rt_reuse = oauth.refresh(&refresh_token).await;
    assert_eq!(old_rt_reuse.status(), 400);

    // Admin revokes grant -> immediate 401 on /d/ro/mcp
    let snap = admin_status(client, admin_base, "test-admin-secret").await;
    let grant_id = snap.oauth_grants[0].id.clone();
    let rev_grant = client
        .post(format!(
            "{admin_base}/api/admin/oauth/grants/{grant_id}/revoke"
        ))
        .bearer_auth("test-admin-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(rev_grant.status(), 200);

    let after_rev = mcp_post(
        client,
        &mcp_url(public_base, "ro"),
        Some(&access2),
        tools_list.clone(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(after_rev.status(), 401);
}

#[tokio::test]
async fn static_and_public_clients_have_distinct_pkce_requirements() {
    let relay = oauth_relay().await;
    let client = &relay.client;
    let public_base = &relay.public_base;
    let oauth = OAuthClient::register(client, public_base).await;

    let admin_base = &relay.admin_base;
    let redirect_uri = REDIRECT;
    let verifier = VERIFIER;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    // Static client creation + HTTP Basic Auth token exchange
    let static_client: Value = client
        .post(format!("{admin_base}/api/admin/oauth/clients"))
        .bearer_auth("test-admin-secret")
        .json(&json!({
            "client_name": "Gemini Static",
            "redirect_uri": redirect_uri
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sc_id = static_client["client_id"].as_str().unwrap();
    let sc_sec = static_client["client_secret"].as_str().unwrap();

    let sc_html = oauth_consent_html(
        client,
        public_base,
        &[
            ("response_type", "code"),
            ("client_id", sc_id),
            ("redirect_uri", redirect_uri),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ],
    )
    .await;
    let sc_csrf = extract_csrf_from_html(&sc_html);
    let sc_auth = oauth_approve(client, public_base, &sc_csrf, "test-admin-secret", "rw").await;
    let sc_code = redirect_params(&sc_auth)["code"].clone();

    let sc_tok = client
        .post(format!("{public_base}/oauth/token"))
        .basic_auth(sc_id, Some(sc_sec))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", sc_code.as_str()),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(sc_tok.status(), 200);

    // Confidential static client works without PKCE, while public DCR client without PKCE is rejected
    let public_no_pkce = client
        .get(format!("{public_base}/oauth/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", oauth.id.as_str()),
            ("redirect_uri", redirect_uri),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(public_no_pkce.status(), 400);

    let conf_no_pkce_html = oauth_consent_html(
        client,
        public_base,
        &[
            ("response_type", "code"),
            ("client_id", sc_id),
            ("redirect_uri", redirect_uri),
        ],
    )
    .await;
    let conf_csrf = extract_csrf_from_html(&conf_no_pkce_html);
    let conf_auth = oauth_approve(client, public_base, &conf_csrf, "test-admin-secret", "rw").await;
    assert_eq!(conf_auth.status(), 302);
    let conf_code = redirect_params(&conf_auth)["code"].clone();
    let conf_tok = oauth_token_request(
        client,
        public_base,
        &[
            ("grant_type", "authorization_code"),
            ("code", conf_code.as_str()),
            ("redirect_uri", redirect_uri),
            ("client_id", sc_id),
            ("client_secret", sc_sec),
        ],
    )
    .await;
    assert_eq!(conf_tok.status(), 200);
}
