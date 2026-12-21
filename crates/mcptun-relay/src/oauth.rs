use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use crate::state::{
    OAuthApprovalOutcome, OAuthClientRecord, OAuthPendingAuth, RelayState, TOOLS_SCOPE,
    constant_time_eq_bytes,
};

const CONSENT_TEMPLATE: &str = include_str!("consent.html");
const MAX_CIMD_BYTES: usize = 32 * 1024;

#[derive(Debug, Deserialize)]
pub struct DcrRequest {
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CimdDocument {
    client_id: String,
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    #[serde(default)]
    pub response_type: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub redirect_uri: String,
    #[serde(default)]
    pub code_challenge: String,
    #[serde(default)]
    pub code_challenge_method: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub resource: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeForm {
    pub csrf_token: String,
    pub action: String,
    #[serde(default)]
    pub passcode: String,
    #[serde(default)]
    pub workspace_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct TokenParams {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    resource: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    #[serde(default)]
    pub token: String,
}

pub async fn protected_resource_root(State(state): State<Arc<RelayState>>) -> Json<Value> {
    let base = state.public_base_url().await;
    Json(json!({
        "resource": format!("{base}/"),
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [TOOLS_SCOPE],
    }))
}

pub async fn protected_resource_workspace(
    Path(workspace_id): Path<String>,
    State(state): State<Arc<RelayState>>,
) -> Json<Value> {
    let base = state.public_base_url().await;
    Json(json!({
        "resource": format!("{base}/d/{workspace_id}/mcp"),
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [TOOLS_SCOPE],
    }))
}

pub async fn authorization_server_metadata(State(state): State<Arc<RelayState>>) -> Json<Value> {
    let base = state.public_base_url().await;
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "registration_endpoint": format!("{base}/oauth/register"),
        "revocation_endpoint": format!("{base}/oauth/revoke"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "scopes_supported": [TOOLS_SCOPE],
        "client_id_metadata_document_supported": true,
        "authorization_response_iss_parameter_supported": true,
    }))
}

pub async fn register_client(
    State(state): State<Arc<RelayState>>,
    Json(req): Json<DcrRequest>,
) -> Response {
    if req.redirect_uris.is_empty() {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "redirect_uris must contain at least one URI",
        );
    }
    for uri in &req.redirect_uris {
        if let Err(reason) = validate_redirect_uri(uri) {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", &reason);
        }
    }

    let auth_method = match req.token_endpoint_auth_method.as_deref() {
        None | Some("none") => "none".to_string(),
        Some("client_secret_post") => "client_secret_post".to_string(),
        Some("client_secret_basic") => "client_secret_basic".to_string(),
        Some(other) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                &format!("unsupported token_endpoint_auth_method '{other}'"),
            );
        }
    };

    let name = req
        .client_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "MCP Client".to_string());

    let (rec, secret) = match state
        .register_dcr_client(name, req.redirect_uris, auth_method.clone())
        .await
    {
        Ok(v) => v,
        Err(msg) => return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "server_error", &msg),
    };

    let mut payload = json!({
        "client_id": rec.client_id,
        "client_name": rec.client_name,
        "redirect_uris": rec.redirect_uris,
        "token_endpoint_auth_method": rec.auth_method,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "client_id_issued_at": rec.created_at.timestamp(),
    });
    if let Some(sec) = secret
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("client_secret".into(), Value::String(sec));
        obj.insert("client_secret_expires_at".into(), json!(0));
    }

    (StatusCode::CREATED, Json(payload)).into_response()
}

fn invalid_scope(scope: Option<&str>) -> Option<Response> {
    (!matches!(scope.map(str::trim), None | Some(TOOLS_SCOPE))).then(|| {
        oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "only mcp:tools is supported",
        )
    })
}

pub async fn authorize_get(
    State(state): State<Arc<RelayState>>,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    if q.response_type != "code" {
        return audited_oauth_error(
            &state,
            "oauth.authorize",
            StatusCode::BAD_REQUEST,
            "unsupported_response_type",
            "response_type must be 'code'",
        );
    }
    if q.client_id.trim().is_empty() || q.redirect_uri.trim().is_empty() {
        return audited_oauth_error(
            &state,
            "oauth.authorize",
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "client_id and redirect_uri are required",
        );
    }

    if let Some(response) = invalid_scope(q.scope.as_deref()) {
        return response;
    }
    let client = match resolve_client(&state, q.client_id.trim()).await {
        Ok(c) => c,
        Err(msg) => {
            return audited_oauth_error(
                &state,
                "oauth.authorize",
                StatusCode::BAD_REQUEST,
                "invalid_client",
                &msg,
            );
        }
    };

    if !client
        .redirect_uris
        .iter()
        .any(|u| u == q.redirect_uri.trim())
    {
        return audited_oauth_error(
            &state,
            "oauth.authorize",
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri does not match registered client",
        );
    }

    let is_confidential = client.client_secret_hash.is_some();
    let code_challenge = if !q.code_challenge.trim().is_empty() {
        if q.code_challenge_method.as_deref() != Some("S256") {
            return audited_oauth_error(
                &state,
                "oauth.authorize",
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "code_challenge_method must be 'S256'",
            );
        }
        Some(q.code_challenge.trim().to_string())
    } else if !is_confidential {
        return audited_oauth_error(
            &state,
            "oauth.authorize",
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "PKCE code_challenge is required for public clients (OAuth 2.1)",
        );
    } else {
        None
    };

    let requested_ws = q
        .resource
        .as_deref()
        .and_then(extract_workspace_from_resource);

    let Some(pending) = state
        .create_pending_auth(
            client,
            q.redirect_uri.trim().to_string(),
            code_challenge,
            q.state,
            q.resource,
            requested_ws,
        )
        .await
    else {
        return oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "too many pending approvals; retry later",
        );
    };
    state.record_audit(
        "oauth",
        pending.requested_workspace_id.as_deref().unwrap_or("-"),
        "oauth.authorize",
        "ok",
        0,
        Some(format!(
            "client={} pkce={}",
            pending.client_id,
            pending.code_challenge.is_some()
        )),
    );
    let html = render_consent_html(&pending, None);
    (StatusCode::OK, Html(html)).into_response()
}

pub async fn authorize_post(
    State(state): State<Arc<RelayState>>,
    axum::Form(form): axum::Form<AuthorizeForm>,
) -> Response {
    let csrf = form.csrf_token.trim();
    let iss = state.public_base_url().await;

    if form.action == "deny" {
        let Some(pending) = state.take_pending_auth(csrf).await else {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "authorization session expired or already submitted; restart from your MCP client",
            );
        };
        state.record_audit(
            "admin",
            pending.requested_workspace_id.as_deref().unwrap_or("-"),
            "oauth.deny",
            "denied",
            0,
            Some(format!("client={}", pending.client_name)),
        );
        let dest = append_query_params(
            &pending.redirect_uri,
            &[
                ("error", "access_denied"),
                ("iss", &iss),
                ("state", pending.state.as_deref().unwrap_or("")),
            ],
            pending.state.is_some(),
        );
        return redirect_found(&dest);
    }

    if !constant_time_eq_bytes(
        form.passcode.trim().as_bytes(),
        state.config.admin_token.as_bytes(),
    ) {
        let Some(refreshed) = state.retry_pending_auth(csrf).await else {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "authorization session expired or already submitted; restart from your MCP client",
            );
        };
        let html = render_consent_html(
            &refreshed,
            Some("Invalid approval passcode. Check the Relay admin token."),
        );
        return (StatusCode::UNAUTHORIZED, Html(html)).into_response();
    }

    match state
        .approve_pending_auth(csrf, form.workspace_id.as_deref())
        .await
    {
        OAuthApprovalOutcome::Expired => oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "authorization session expired or already submitted; restart from your MCP client",
        ),
        OAuthApprovalOutcome::SnapshotChanged { pending, reason } => {
            let html = render_consent_html(&pending, Some(&reason));
            (StatusCode::CONFLICT, Html(html)).into_response()
        }
        OAuthApprovalOutcome::Approved { pending, code } => {
            let dest = append_query_params(
                &pending.redirect_uri,
                &[
                    ("code", &code),
                    ("iss", &iss),
                    ("state", pending.state.as_deref().unwrap_or("")),
                ],
                pending.state.is_some(),
            );
            redirect_found(&dest)
        }
    }
}

pub async fn token_endpoint(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let params: TokenParams = if headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("application/json"))
    {
        match serde_json::from_slice(&body) {
            Ok(p) => p,
            Err(e) => {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    &format!("invalid JSON body: {e}"),
                );
            }
        }
    } else {
        parse_form_token_params(&body)
    };

    if let Some(response) = invalid_scope(params.scope.as_deref()) {
        return response;
    }
    let (basic_id, basic_secret) = extract_basic_auth(&headers);
    let client_id = params.client_id.or(basic_id);
    let client_secret = params.client_secret.or(basic_secret);

    let res = match params.grant_type.as_str() {
        "authorization_code" => {
            let Some(code) = params.code.as_deref() else {
                return audited_oauth_error(
                    &state,
                    "oauth.token",
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing code",
                );
            };
            let Some(cid) = client_id.as_deref() else {
                return audited_oauth_error(
                    &state,
                    "oauth.token",
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing client_id",
                );
            };
            let Some(redirect_uri) = params.redirect_uri.as_deref() else {
                return audited_oauth_error(
                    &state,
                    "oauth.token",
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing redirect_uri",
                );
            };
            state
                .exchange_auth_code(
                    code,
                    cid,
                    client_secret.as_deref(),
                    redirect_uri,
                    params.code_verifier.as_deref(),
                    params.resource.as_deref(),
                )
                .await
        }
        "refresh_token" => {
            let Some(rt) = params.refresh_token.as_deref() else {
                return audited_oauth_error(
                    &state,
                    "oauth.token",
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing refresh_token",
                );
            };
            state
                .exchange_refresh_token(rt, client_id.as_deref(), client_secret.as_deref())
                .await
        }
        other => {
            return audited_oauth_error(
                &state,
                "oauth.token",
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                &format!("unsupported grant_type '{other}'"),
            );
        }
    };

    match res {
        Ok(pair) => {
            let mut resp = (
                StatusCode::OK,
                Json(json!({
                    "access_token": pair.access_token,
                    "token_type": "Bearer",
                    "expires_in": pair.expires_in,
                    "refresh_token": pair.refresh_token,
                    "scope": pair.scope,
                })),
            )
                .into_response();
            resp.headers_mut()
                .insert("cache-control", HeaderValue::from_static("no-store"));
            resp.headers_mut()
                .insert("pragma", HeaderValue::from_static("no-cache"));
            resp
        }
        Err(err) => {
            let status = match err.error {
                "invalid_client" => StatusCode::UNAUTHORIZED,
                "server_error" => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::BAD_REQUEST,
            };
            audited_oauth_error(&state, "oauth.token", status, err.error, &err.description)
        }
    }
}

pub async fn revoke_endpoint(
    State(state): State<Arc<RelayState>>,
    axum::Form(form): axum::Form<RevokeForm>,
) -> StatusCode {
    if !form.token.trim().is_empty() && state.revoke_oauth_token(&form.token).await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    StatusCode::OK
}

async fn resolve_client(state: &RelayState, client_id: &str) -> Result<OAuthClientRecord, String> {
    if let Some(existing) = state.get_oauth_client(client_id).await {
        return Ok(existing);
    }
    if client_id.starts_with("https://") {
        let doc = fetch_cimd_document(client_id).await?;
        return state
            .upsert_cimd_client(
                doc.client_id,
                doc.client_name.unwrap_or_else(|| client_id.to_string()),
                doc.redirect_uris,
            )
            .await;
    }
    Err(format!("unknown OAuth client_id '{client_id}'"))
}

async fn fetch_cimd_document(client_id: &str) -> Result<CimdDocument, String> {
    tokio::time::timeout(Duration::from_secs(5), fetch_metadata(client_id))
        .await
        .map_err(|_| "CIMD metadata request timed out".to_string())?
}

async fn fetch_metadata(client_id: &str) -> Result<CimdDocument, String> {
    let url = Url::parse(client_id).map_err(|e| format!("invalid CIMD client_id URL: {e}"))?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.path() == "/"
    {
        return Err("CIMD requires an HTTPS document URL without credentials or fragment".into());
    }
    let host = url
        .domain()
        .ok_or_else(|| "CIMD requires a public DNS hostname".to_string())?;
    if !host.contains('.')
        || host.ends_with('.')
        || [".localhost", ".local", ".internal"]
            .iter()
            .any(|s| host.ends_with(s))
    {
        return Err("CIMD URL host is not publicly routable".into());
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let resolved: Vec<_> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("CIMD DNS lookup failed: {e}"))?
        .collect();
    if resolved.is_empty() || !resolved.iter().all(|addr| is_public_ip(addr.ip())) {
        return Err("CIMD requires publicly routable addresses".into());
    }

    let client = reqwest::Client::builder()
        .no_proxy()
        .resolve_to_addrs(host, &resolved)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;

    let resp = client
        .get(url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| format!("failed to fetch CIMD metadata: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("CIMD endpoint returned HTTP {}", resp.status()));
    }
    read_cimd_document(resp, client_id).await
}

async fn read_cimd_document(
    mut resp: reqwest::Response,
    client_id: &str,
) -> Result<CimdDocument, String> {
    let mut bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("failed reading CIMD body: {e}"))?
    {
        if chunk.len() > MAX_CIMD_BYTES - bytes.len() {
            return Err("CIMD metadata document exceeds 32 KiB limit".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    let doc: CimdDocument =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid CIMD JSON metadata: {e}"))?;
    if doc.client_id != client_id {
        return Err("CIMD document client_id does not match requested client_id".into());
    }
    if doc.redirect_uris.is_empty() {
        return Err("CIMD document contains no redirect_uris".into());
    }
    for uri in &doc.redirect_uris {
        validate_redirect_uri(uri)?;
    }
    Ok(doc)
}

fn is_public_ip(ip: IpAddr) -> bool {
    // Limit metadata fetches to global unicast. IP literals are rejected by URL policy.
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_documentation()
                && !matches!(
                    v4.octets(),
                    [0 | 127 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [192, 0, 0, _]
                        | [192, 88, 99, _]
                        | [198, 18..=19, ..]
                )
        }
        IpAddr::V6(v6) => {
            matches!(v6.segments()[0], 0x2000..=0x3fff)
                && !matches!(
                    v6.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

fn validate_redirect_uri(raw: &str) -> Result<(), String> {
    let url = Url::parse(raw).map_err(|e| format!("invalid redirect_uri '{raw}': {e}"))?;
    if url.fragment().is_some() {
        return Err("redirect_uri must not contain a fragment".into());
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            let host = url.host_str().unwrap_or("");
            if host == "127.0.0.1" || host == "localhost" || host == "[::1]" || host == "::1" {
                Ok(())
            } else {
                Err(format!(
                    "http redirect_uri is only allowed for loopback hosts: '{raw}'"
                ))
            }
        }
        other => Err(format!("unsupported redirect_uri scheme '{other}'")),
    }
}

fn extract_workspace_from_resource(resource: &str) -> Option<String> {
    let parsed = Url::parse(resource.trim()).ok()?;
    let mut segs = parsed.path_segments()?;
    if segs.next() == Some("d") {
        let ws = segs.next()?;
        if !ws.is_empty() && segs.next() == Some("mcp") {
            return Some(ws.to_string());
        }
    }
    None
}

fn append_query_params(base_uri: &str, params: &[(&str, &str)], include_state: bool) -> String {
    if let Ok(mut url) = Url::parse(base_uri) {
        {
            let mut pairs = url.query_pairs_mut();
            for &(k, v) in params {
                if k == "state" && !include_state {
                    continue;
                }
                pairs.append_pair(k, v);
            }
        }
        return url.to_string();
    }
    base_uri.to_string()
}

fn extract_basic_auth(headers: &HeaderMap) -> (Option<String>, Option<String>) {
    let Some(raw) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return (None, None);
    };
    let Some(b64) = raw
        .strip_prefix("Basic ")
        .or_else(|| raw.strip_prefix("basic "))
    else {
        return (None, None);
    };
    let Ok(decoded) = STANDARD.decode(b64.trim()) else {
        return (None, None);
    };
    let Ok(text) = String::from_utf8(decoded) else {
        return (None, None);
    };
    let Some((id, secret)) = text.split_once(':') else {
        return (None, None);
    };
    (
        Some(percent_decode_form(id)),
        Some(percent_decode_form(secret)),
    )
}

fn percent_decode_form(s: &str) -> String {
    url::form_urlencoded::parse(s.as_bytes())
        .map(|(k, _)| k.into_owned())
        .next()
        .unwrap_or_else(|| s.to_string())
}

fn render_consent_html(pending: &OAuthPendingAuth, error: Option<&str>) -> String {
    let workspaces = &pending.workspace_snapshots;
    let mut ws_html = String::new();
    if workspaces.is_empty() {
        ws_html.push_str(
            "<div class=\"hint\">No workspaces connected yet. Run <code>mcptun join</code> on your machine first.</div>",
        );
    } else {
        let mut any_checked = false;
        for ws in workspaces {
            let checked = if pending.requested_workspace_id.as_deref() == Some(ws.mount_id.as_str())
            {
                any_checked = true;
                " checked"
            } else {
                ""
            };
            let mode = ws.capabilities.mode_label();
            let online = if ws.online { "online" } else { "offline" };
            ws_html.push_str(&format!(
                "<label class=\"ws-item\"><input type=\"radio\" name=\"workspace_id\" value=\"{}\"{checked} /> <span>{} ({online})<br>Built-ins: {mode}",
                escape_html(&ws.mount_id),
                escape_html(&format!("{} [{}]", ws.name, ws.mount_id)),
            ));
            for (name, service) in &ws.extensions.mcp {
                let tools = if service.tools.contains("*") {
                    "all current and future tools (*)".into()
                } else {
                    service.tools.iter().cloned().collect::<Vec<_>>().join(", ")
                };
                ws_html.push_str(&format!(
                    "<br>MCP {}: {}",
                    escape_html(name),
                    escape_html(&tools)
                ));
            }
            for (name, preset) in &ws.extensions.agents {
                let modes = preset
                    .workspaces
                    .iter()
                    .map(|m| m.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                ws_html.push_str(&format!(
                    "<br>Agent {}: {}",
                    escape_html(name),
                    escape_html(&modes)
                ));
            }
            if !ws.extensions.is_empty() {
                ws_html.push_str("<br><strong>Extensions may write files or use the network independently of built-in permissions.</strong>");
            }
            ws_html.push_str("</span></label>");
        }
        let all_checked = if !any_checked && pending.requested_workspace_id.is_none() {
            " checked"
        } else {
            ""
        };
        if workspaces.len() > 1 {
            ws_html.push_str(&format!(
                "<label class=\"ws-item\"><input type=\"radio\" name=\"workspace_id\" value=\"__all__\"{all_checked} /> <span>All mounted workspaces</span></label>"
            ));
        } else if !any_checked {
            // Single workspace default checked
            ws_html = ws_html.replacen("type=\"radio\"", "type=\"radio\" checked", 1);
        }
    }

    let (err_display, err_text) = match error {
        Some(msg) => ("block", escape_html(msg)),
        None => ("none", String::new()),
    };

    CONSENT_TEMPLATE
        .replace("__ERROR_DISPLAY__", err_display)
        .replace("__ERROR_TEXT__", &err_text)
        .replace("__CLIENT_NAME__", &escape_html(&pending.client_name))
        .replace("__CLIENT_SOURCE__", &escape_html(&pending.client_source))
        .replace("__CLIENT_ID__", &escape_html(&pending.client_id))
        .replace("__REDIRECT_URI__", &escape_html(&pending.redirect_uri))
        .replace("__SCOPE__", TOOLS_SCOPE)
        .replace("__CSRF_TOKEN__", &escape_html(&pending.csrf_token))
        .replace("__WORKSPACES_HTML__", &ws_html)
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn parse_form_token_params(body: &[u8]) -> TokenParams {
    let mut out = TokenParams::default();
    for (k, v) in url::form_urlencoded::parse(body) {
        match k.as_ref() {
            "grant_type" => out.grant_type = v.into_owned(),
            "code" => out.code = Some(v.into_owned()),
            "redirect_uri" => out.redirect_uri = Some(v.into_owned()),
            "client_id" => out.client_id = Some(v.into_owned()),
            "client_secret" => out.client_secret = Some(v.into_owned()),
            "code_verifier" => out.code_verifier = Some(v.into_owned()),
            "refresh_token" => out.refresh_token = Some(v.into_owned()),
            "scope" => out.scope = Some(v.into_owned()),
            "resource" => out.resource = Some(v.into_owned()),
            _ => {}
        }
    }
    out
}

fn redirect_found(dest: &str) -> Response {
    let mut resp = StatusCode::FOUND.into_response();
    if let Ok(val) = HeaderValue::from_str(dest) {
        resp.headers_mut().insert(header::LOCATION, val);
    }
    resp
}

fn audited_oauth_error(
    state: &RelayState,
    op: &str,
    status: StatusCode,
    error: &str,
    description: &str,
) -> Response {
    state.record_audit(
        "oauth",
        "-",
        op,
        "error",
        0,
        Some(format!("{error}: {description}")),
    );
    oauth_error(status, error, description)
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    (
        status,
        Json(json!({
            "error": error,
            "error_description": description,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cimd_byte_limit_allows_exact_fit_and_rejects_one_extra_byte() {
        const CLIENT: &str = "https://client.example/metadata";
        let doc =
            json!({"client_id": CLIENT, "redirect_uris": ["https://client.example/callback"]})
                .to_string();
        for extra in [0, 1] {
            let mut body = doc.as_bytes().to_vec();
            body.resize(MAX_CIMD_BYTES + extra, b' ');
            let response = axum::http::Response::new(body);
            let result = read_cimd_document(response.into(), CLIENT).await;
            if extra == 0 {
                assert_eq!(result.unwrap().client_id, CLIENT);
            } else {
                assert!(result.is_err_and(|err| err.contains("32 KiB")));
            }
        }
    }
}
