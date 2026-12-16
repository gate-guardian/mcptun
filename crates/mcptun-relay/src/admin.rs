use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse};
use mcptun_protocol::ProbeResult;
use serde::Deserialize;
use serde_json::json;

use crate::state::RelayState;

const DASHBOARD_TEMPLATE: &str = include_str!("dashboard.html");

pub async fn public_root() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "service": "mcptun" }))
}

pub async fn dashboard_html(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(resp) = reject_if_proxied(&headers) {
        return resp;
    }
    // Only pre-fill the admin token into HTML when Admin plane is listening locally on loopback.
    let token_literal = if state.config.is_admin_loopback() {
        serde_json::to_string(&state.config.admin_token).unwrap_or_else(|_| "\"\"".into())
    } else {
        "\"\"".to_string()
    };
    let rendered = DASHBOARD_TEMPLATE.replace("__MCPTUN_BOOTSTRAP_TOKEN__", &token_literal);
    Html(rendered).into_response()
}

pub async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "service": "mcptun-relay" }))
}

pub async fn admin_status(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(resp) = reject_if_proxied(&headers) {
        return resp;
    }
    if let Err(resp) = check_admin(&state, &headers) {
        return resp;
    }
    let snapshot = state.status_snapshot().await;
    (StatusCode::OK, Json(snapshot)).into_response()
}

pub async fn admin_mint_pair(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(resp) = reject_if_proxied(&headers) {
        return resp;
    }
    if let Err(resp) = check_admin(&state, &headers) {
        return resp;
    }
    let minted = state.mint_pair_token().await;
    (StatusCode::OK, Json(minted)).into_response()
}

pub async fn admin_revoke_device(
    Path(device_id): Path<String>,
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(resp) = reject_if_proxied(&headers) {
        return resp;
    }
    if let Err(resp) = check_admin(&state, &headers) {
        return resp;
    }
    if state.revoke_device(&device_id).await {
        (
            StatusCode::OK,
            Json(json!({ "revoked": true, "device_id": device_id })),
        )
            .into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("device '{device_id}' not found") })),
        )
            .into_response()
    }
}

pub async fn admin_test_mcp(
    Path(workspace_id): Path<String>,
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(resp) = reject_if_proxied(&headers) {
        return resp;
    }
    if let Err(resp) = check_admin(&state, &headers) {
        return resp;
    }

    match state.probe_workspace_for_admin(&workspace_id).await {
        Ok(out) => match out.result {
            ProbeResult::Ok { sandbox } => (
                StatusCode::OK,
                Json(json!({
                    "workspace_id": workspace_id,
                    "capabilities": out.capabilities,
                    "tools": &*out.tools,
                    "probe": {
                        "ok": true,
                        "sandbox": sandbox,
                        "rtt_ms": out.rtt_ms,
                    },
                })),
            )
                .into_response(),
            ProbeResult::Err { message } => (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "workspace_id": workspace_id,
                    "capabilities": out.capabilities,
                    "tools": &*out.tools,
                    "probe": {
                        "ok": false,
                        "error": message,
                        "rtt_ms": out.rtt_ms,
                    },
                })),
            )
                .into_response(),
        },
        Err((code, msg)) => {
            let status = StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY);
            (status, Json(json!({ "error": msg }))).into_response()
        }
    }
}

pub async fn admin_rotate_mcp_token(
    Path(workspace_id): Path<String>,
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(resp) = reject_if_proxied(&headers) {
        return resp;
    }
    if let Err(resp) = check_admin(&state, &headers) {
        return resp;
    }
    match state.rotate_workspace_mcp_token(&workspace_id).await {
        Some(new_tok) => (
            StatusCode::OK,
            Json(json!({
                "workspace_id": workspace_id,
                "mcp_token": new_tok,
            })),
        )
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("workspace '{workspace_id}' not found") })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateStaticOAuthClientReq {
    pub client_name: String,
    pub redirect_uri: String,
}

pub async fn admin_create_oauth_client(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Json(req): Json<CreateStaticOAuthClientReq>,
) -> impl IntoResponse {
    if let Err(resp) = reject_if_proxied(&headers) {
        return resp;
    }
    if let Err(resp) = check_admin(&state, &headers) {
        return resp;
    }
    let name = req.client_name.trim();
    let redirect = req.redirect_uri.trim();
    if name.is_empty() || redirect.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "client_name and redirect_uri are required" })),
        )
            .into_response();
    }
    let created = state
        .create_static_oauth_client(name.to_string(), redirect.to_string())
        .await;
    (StatusCode::CREATED, Json(created)).into_response()
}

pub async fn admin_revoke_oauth_grant(
    Path(grant_id): Path<String>,
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(resp) = reject_if_proxied(&headers) {
        return resp;
    }
    if let Err(resp) = check_admin(&state, &headers) {
        return resp;
    }
    if state.revoke_oauth_grant(&grant_id).await {
        (
            StatusCode::OK,
            Json(json!({ "revoked": true, "grant_id": grant_id })),
        )
            .into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("grant '{grant_id}' not found") })),
        )
            .into_response()
    }
}

fn reject_if_proxied(headers: &HeaderMap) -> Result<(), axum::response::Response> {
    const PROXY_HEADERS: &[&str] = &["cf-ray", "cf-connecting-ip", "x-forwarded-for", "forwarded"];
    for name in PROXY_HEADERS {
        if headers.contains_key(*name) {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "admin plane refuses proxied/tunnel traffic"
                })),
            )
                .into_response());
        }
    }
    Ok(())
}

fn check_admin(state: &RelayState, headers: &HeaderMap) -> Result<(), axum::response::Response> {
    let bearer = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(str::trim);
    let header_tok = headers
        .get("x-mcptun-admin")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);

    let provided = bearer.or(header_tok);
    if provided.is_some_and(|t| constant_time_eq(t.as_bytes(), state.config.admin_token.as_bytes()))
    {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized: provide valid admin token" })),
        )
            .into_response())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
