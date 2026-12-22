use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use mcptun_protocol::ProbeResult;
use serde::Deserialize;
use serde_json::json;

use crate::state::{RelayState, StorageError, constant_time_eq_bytes};

impl IntoResponse for StorageError {
    fn into_response(self) -> Response {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":self.to_string()})),
        )
            .into_response()
    }
}

const DASHBOARD_TEMPLATE: &str = include_str!("dashboard.html");

pub async fn public_root() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "service": "mcptun" }))
}

pub async fn dashboard_html() -> Html<&'static str> {
    Html(DASHBOARD_TEMPLATE)
}

pub async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "service": "mcptun-relay" }))
}

pub async fn admin_status(State(state): State<Arc<RelayState>>) -> impl IntoResponse {
    let snapshot = state.status_snapshot().await;
    (StatusCode::OK, Json(snapshot)).into_response()
}

pub async fn network_decision(
    State(state): State<Arc<RelayState>>,
    Path((mount, id)): Path<(String, String)>,
    Json(decision): Json<mcptun_protocol::NetworkDecision>,
) -> StatusCode {
    match state.decide_network(&mount, &id, decision).await {
        Some(true) => StatusCode::NO_CONTENT,
        Some(false) => StatusCode::CONFLICT,
        None => StatusCode::SERVICE_UNAVAILABLE,
    }
}

pub async fn admin_mint_pair(
    State(state): State<Arc<RelayState>>,
) -> Result<Response, StorageError> {
    let minted = state.mint_pair_token().await?;
    Ok((StatusCode::OK, Json(minted)).into_response())
}

pub async fn admin_revoke_device(
    Path(device_id): Path<String>,
    State(state): State<Arc<RelayState>>,
) -> Result<Response, StorageError> {
    Ok(if state.revoke_device(&device_id).await? {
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
    })
}

pub async fn admin_test_mcp(
    Path(workspace_id): Path<String>,
    State(state): State<Arc<RelayState>>,
) -> impl IntoResponse {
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
) -> Result<Response, StorageError> {
    Ok(
        match state.rotate_workspace_mcp_token(&workspace_id).await? {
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
        },
    )
}

#[derive(Debug, Deserialize)]
pub struct CreateStaticOAuthClientReq {
    pub client_name: String,
    pub redirect_uri: String,
}

pub async fn admin_create_oauth_client(
    State(state): State<Arc<RelayState>>,
    Json(req): Json<CreateStaticOAuthClientReq>,
) -> impl IntoResponse {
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
    match created {
        Ok(client) => (StatusCode::CREATED, Json(client)).into_response(),
        Err(error) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":error})),
        )
            .into_response(),
    }
}

pub async fn admin_revoke_oauth_grant(
    Path(grant_id): Path<String>,
    State(state): State<Arc<RelayState>>,
) -> Result<Response, StorageError> {
    Ok(if state.revoke_oauth_grant(&grant_id).await? {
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
    })
}

pub(crate) async fn direct_only(
    State(state): State<Arc<RelayState>>,
    req: Request,
    next: Next,
) -> Response {
    let headers = req.headers();
    const PROXY_HEADERS: &[&str] = &["cf-ray", "cf-connecting-ip", "x-forwarded-for", "forwarded"];
    if PROXY_HEADERS.iter().any(|name| headers.contains_key(*name))
        || !mcptun_mcp::listener_origin_allowed(headers, state.config.admin_listen)
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "admin plane requires direct same-origin access"})),
        )
            .into_response();
    }
    next.run(req).await
}

pub(crate) async fn authorize(
    State(state): State<Arc<RelayState>>,
    req: Request,
    next: Next,
) -> Response {
    if mcptun_mcp::extract_bearer(req.headers())
        .is_some_and(|t| constant_time_eq_bytes(t.as_bytes(), state.config.admin_token.as_bytes()))
    {
        next.run(req).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            [(axum::http::header::WWW_AUTHENTICATE, "Bearer")],
            Json(json!({ "error": "provide a valid admin Bearer token" })),
        )
            .into_response()
    }
}
