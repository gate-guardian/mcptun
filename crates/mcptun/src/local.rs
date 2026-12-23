use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use mcptun_engine::Mount;
use mcptun_mcp::{
    extract_bearer, handle_mcp_jsonrpc, listener_origin_allowed, mcp_delete, mcp_get_disallowed,
};
use mcptun_relay::constant_time_eq_bytes;
use serde_json::json;
use tokio::net::TcpListener;
use tower_http::compression::CompressionLayer;
use tower_http::trace::TraceLayer;

/// Serve a local `Mount` over Streamable HTTP MCP on a loopback listener.
pub async fn serve_local_up(
    listener: TcpListener,
    engine: Arc<Mount>,
    token: String,
) -> anyhow::Result<()> {
    let app = build_local_up_router(Arc::clone(&engine), listener.local_addr()?, token)
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http());
    let stop = Arc::clone(&engine);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            crate::shutdown_signal().await;
            stop.stop();
        })
        .await?;
    engine.drain().await;
    Ok(())
}

struct LocalAccess {
    listen: SocketAddr,
    token: String,
}

async fn authorize(State(access): State<Arc<LocalAccess>>, req: Request, next: Next) -> Response {
    if !listener_origin_allowed(req.headers(), access.listen) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !extract_bearer(req.headers())
        .is_some_and(|t| constant_time_eq_bytes(t.as_bytes(), access.token.as_bytes()))
    {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response();
    }
    next.run(req).await
}

fn build_local_up_router(engine: Arc<Mount>, listen: SocketAddr, token: String) -> Router {
    let access = Arc::new(LocalAccess { listen, token });
    let tools = mcptun_mcp::prepare_catalog(engine.tools());
    Router::new()
        .route(
            "/healthz",
            get(|| async { axum::Json(json!({"status": "ok"})) }),
        )
        .route(
            "/mcp",
            post(local_mcp_post)
                .get(mcp_get_disallowed)
                .delete(mcp_delete)
                .layer(middleware::from_fn_with_state(access, authorize)),
        )
        .with_state((engine, tools))
}

async fn local_mcp_post(
    State((engine, tools)): State<(Arc<Mount>, Arc<[mcptun_protocol::ToolDefinition]>)>,
    headers: HeaderMap,
    body: String,
) -> Response {
    handle_mcp_jsonrpc(&headers, &body, &tools, |tool, args| async move {
        Ok(engine.call(&tool, args).await)
    })
    .await
    .response
}

#[cfg(test)]
mod tests;
