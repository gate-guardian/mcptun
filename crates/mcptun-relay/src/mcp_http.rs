use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use mcptun_mcp::{JsonRpcResponse, McpRejection, extract_bearer, handle_mcp_jsonrpc};

use crate::state::RelayState;

pub(crate) async fn validate_origin(
    State(state): State<Arc<RelayState>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if req.headers().contains_key("origin") {
        let Ok(base) = url::Url::parse(&state.public_base_url().await) else {
            return StatusCode::FORBIDDEN.into_response();
        };
        if !matches!(base.scheme(), "http" | "https")
            || !mcptun_mcp::origin_allowed(req.headers(), &base.origin().ascii_serialization())
        {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    next.run(req).await
}

pub async fn relay_mcp_post(
    Path(workspace_id): Path<String>,
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let bearer = extract_bearer(&headers);
    let ctx = match state.get_workspace_for_mcp(&workspace_id, bearer).await {
        Ok(v) => v,
        Err(rej) => {
            let status = StatusCode::from_u16(rej.status_code).unwrap_or(StatusCode::BAD_REQUEST);
            let mut resp = (
                status,
                axum::Json(JsonRpcResponse::err(
                    None,
                    -32001,
                    rej.message.clone(),
                    None,
                )),
            )
                .into_response();
            apply_bearer_challenge(&state, &mut resp, &workspace_id, &rej).await;
            return resp;
        }
    };

    let outcome = handle_mcp_jsonrpc(&headers, &body, &ctx.tools, |tool, args| {
        let state = Arc::clone(&state);
        let ctx = ctx.clone();
        Box::pin(async move {
            state
                .invoke_workspace_tool_on_context(&ctx, &tool, args)
                .await
        })
    })
    .await;

    if let Some(McpRejection::UnknownTool { tool }) = outcome.rejection {
        state.record_audit(
            "mcp",
            &ctx.mount_id,
            &tool,
            "denied",
            0,
            Some("tool not in workspace catalog".into()),
        );
    }

    outcome.response
}

pub async fn relay_mcp_get_ws(
    Path(workspace_id): Path<String>,
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
) -> Response {
    let bearer = extract_bearer(&headers);
    if let Err(rej) = state.get_workspace_for_mcp(&workspace_id, bearer).await {
        let status = StatusCode::from_u16(rej.status_code).unwrap_or(StatusCode::BAD_REQUEST);
        let mut resp = (status, rej.message.clone()).into_response();
        apply_bearer_challenge(&state, &mut resp, &workspace_id, &rej).await;
        return resp;
    }
    mcptun_mcp::mcp_get_disallowed().await.into_response()
}

async fn apply_bearer_challenge(
    state: &RelayState,
    resp: &mut Response,
    workspace_id: &str,
    rej: &crate::state::McpAuthRejection,
) {
    if !rej.challenge_bearer {
        return;
    }
    let base = state.public_base_url().await;
    let prm = format!("{base}/.well-known/oauth-protected-resource/d/{workspace_id}/mcp");
    let challenge = if rej.insufficient_scope {
        format!(
            "Bearer error=\"insufficient_scope\", resource_metadata=\"{prm}\", scope=\"mcp:tools\""
        )
    } else {
        format!("Bearer resource_metadata=\"{prm}\", scope=\"mcp:tools\"")
    };
    if let Ok(val) = HeaderValue::from_str(&challenge) {
        resp.headers_mut().insert("www-authenticate", val);
    }
}
