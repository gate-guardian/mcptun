use std::sync::Arc;

use axum::Extension;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use mcptun_mcp::{JsonRpcResponse, McpRejection, extract_bearer, handle_mcp_jsonrpc};

use crate::state::{AuthorizedWorkspaceContext, RelayState};

pub(crate) async fn authorize(
    Path(workspace_id): Path<String>,
    State(state): State<Arc<RelayState>>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if req.headers().contains_key("origin") {
        let Ok(base) = url::Url::parse(&state.config.base_url()) else {
            return StatusCode::FORBIDDEN.into_response();
        };
        if !matches!(base.scheme(), "http" | "https")
            || !mcptun_mcp::origin_allowed(req.headers(), &base.origin().ascii_serialization())
        {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    let bearer = extract_bearer(req.headers());
    let ctx = match state.get_workspace_for_mcp(&workspace_id, bearer).await {
        Ok(v) => v,
        Err(rej) => {
            let status = StatusCode::from_u16(rej.status_code).unwrap_or(StatusCode::BAD_REQUEST);
            let mut resp = if req.method() == axum::http::Method::POST {
                (
                    status,
                    axum::Json(JsonRpcResponse::err(
                        None,
                        -32001,
                        rej.message.clone(),
                        None,
                    )),
                )
                    .into_response()
            } else {
                (status, rej.message.clone()).into_response()
            };
            apply_bearer_challenge(&state, &mut resp, &workspace_id, &rej);
            return resp;
        }
    };

    req.extensions_mut().insert(Arc::new(ctx));
    next.run(req).await
}

pub(crate) async fn relay_mcp_post(
    Extension(ctx): Extension<Arc<AuthorizedWorkspaceContext>>,
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let invoke = &state;
    let context = &ctx;
    let outcome = handle_mcp_jsonrpc(&headers, &body, &ctx.tools, |tool, args| async move {
        invoke
            .invoke_workspace_tool_on_context(context, &tool, args)
            .await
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

fn apply_bearer_challenge(
    state: &RelayState,
    resp: &mut Response,
    workspace_id: &str,
    rej: &crate::state::McpAuthRejection,
) {
    if !rej.challenge_bearer {
        return;
    }
    let base = state.config.base_url();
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
