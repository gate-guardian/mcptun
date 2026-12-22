mod admin;
mod mcp_http;
mod oauth;
mod state;
mod ws_hub;

use std::sync::Arc;

use axum::Router;
use axum::middleware;
use axum::routing::{get, post};
use tokio::net::TcpListener;
use tower_http::compression::CompressionLayer;
use tower_http::decompression::RequestDecompressionLayer;
use tower_http::trace::TraceLayer;

pub use state::{
    MintedPairToken, RelayConfig, RelayState, StatusSnapshot, constant_time_eq_bytes,
    random_hex_token,
};

/// Public/tunnel-facing router: exposes `/`, `/healthz`, `/agent/ws`, `/d/{workspace_id}/mcp`,
/// and OAuth 2.1 discovery/authorization endpoints. Admin Dashboard and `/api/admin/*` are excluded.
fn build_public_router(state: Arc<RelayState>) -> Router {
    Router::new()
        .route("/", get(admin::public_root))
        .route("/healthz", get(admin::healthz))
        .route("/agent/ws", get(ws_hub::agent_ws_handler))
        .route(
            "/d/{workspace_id}/mcp",
            post(mcp_http::relay_mcp_post)
                .get(mcptun_mcp::mcp_get_disallowed)
                .delete(mcptun_mcp::mcp_delete)
                .layer(middleware::from_fn_with_state(
                    Arc::clone(&state),
                    mcp_http::authorize,
                )),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth::protected_resource_root),
        )
        .route(
            "/.well-known/oauth-protected-resource/d/{workspace_id}/mcp",
            get(oauth::protected_resource_workspace),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth::authorization_server_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server/d/{workspace_id}/mcp",
            get(oauth::authorization_server_metadata),
        )
        .route(
            "/.well-known/openid-configuration",
            get(oauth::authorization_server_metadata),
        )
        .route("/oauth/register", post(oauth::register_client))
        .route(
            "/oauth/authorize",
            get(oauth::authorize_get).post(oauth::authorize_post),
        )
        .route("/oauth/token", post(oauth::token_endpoint))
        .route("/oauth/revoke", post(oauth::revoke_endpoint))
        .with_state(state)
        .layer(CompressionLayer::new())
        .layer(RequestDecompressionLayer::new())
        .layer(TraceLayer::new_for_http())
}

/// Loopback admin router: exposes the Web Dashboard and `/api/admin/*` management APIs.
fn build_admin_router(state: Arc<RelayState>) -> Router {
    Router::new()
        .route("/api/admin/status", get(admin::admin_status))
        .route(
            "/api/admin/network/{mount}/{id}",
            post(admin::network_decision),
        )
        .route("/api/admin/pair", post(admin::admin_mint_pair))
        .route(
            "/api/admin/devices/{device_id}/revoke",
            post(admin::admin_revoke_device),
        )
        .route(
            "/api/admin/test-mcp/{workspace_id}",
            post(admin::admin_test_mcp),
        )
        .route(
            "/api/admin/workspaces/{workspace_id}/rotate-token",
            post(admin::admin_rotate_mcp_token),
        )
        .route(
            "/api/admin/oauth/clients",
            post(admin::admin_create_oauth_client),
        )
        .route(
            "/api/admin/oauth/grants/{grant_id}/revoke",
            post(admin::admin_revoke_oauth_grant),
        )
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            admin::authorize,
        ))
        .route("/", get(admin::dashboard_html))
        .route("/healthz", get(admin::healthz))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            admin::direct_only,
        ))
        .with_state(state)
        .layer(TraceLayer::new_for_http())
}

pub async fn serve_relay(
    public_listener: TcpListener,
    admin_listener: TcpListener,
    state: Arc<RelayState>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        admin_listener.local_addr()?.ip().is_loopback(),
        "admin listener must use a loopback address"
    );
    let public_app = build_public_router(Arc::clone(&state));
    let admin_app = build_admin_router(state);
    tokio::try_join!(
        async {
            axum::serve(public_listener, public_app)
                .await
                .map_err(anyhow::Error::from)
        },
        async {
            axum::serve(admin_listener, admin_app)
                .await
                .map_err(anyhow::Error::from)
        },
    )?;
    Ok(())
}
