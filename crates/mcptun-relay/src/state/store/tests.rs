use std::path::Path;
use std::sync::Arc;

use chrono::Utc;
use mcptun_protocol::{Capabilities, PROTOCOL_VERSION, RelayMessage, WorkspaceRegistration};
use rusqlite::Connection;
use tokio::sync::{mpsc, oneshot};

use crate::state::{AuthError, AuthenticatedAgent, OAuthApprovalOutcome, RelayConfig, RelayState};

fn config() -> RelayConfig {
    crate::state::test_state().config.clone()
}

fn open(path: &Path) -> Arc<RelayState> {
    RelayState::open(config(), path).unwrap()
}

fn sql(state: &RelayState, statement: &str) {
    state
        .store
        .0
        .as_ref()
        .unwrap()
        .lock()
        .unwrap()
        .execute_batch(statement)
        .unwrap();
}

async fn register(
    state: &RelayState,
    pair: Option<String>,
    device: Option<String>,
    root: &str,
) -> (
    Result<AuthenticatedAgent, AuthError>,
    oneshot::Receiver<RelayMessage>,
) {
    let (tx, _) = mpsc::channel(1);
    let (shutdown, rx) = oneshot::channel();
    let reg = WorkspaceRegistration {
        agent_workspace_id: "mount".into(),
        scope_id: format!("scope_{root}"),
        admission: Default::default(),
        name: "mount".into(),
        root_label: "/project".into(),
        root_fingerprint: root.into(),
        capabilities: Capabilities::read_only(),
        extensions: Default::default(),
        tools: vec![],
    };
    let result = state
        .authenticate_agent(crate::state::AgentAuthRequest {
            protocol_version: PROTOCOL_VERSION,
            agent_version: "1".into(),
            device_name: "dev".into(),
            pair_token: pair,
            device_token: device,
            workspaces: vec![reg],
            tx,
            shutdown_tx: shutdown,
        })
        .await;
    (result, rx)
}

fn credentials(auth: &AuthenticatedAgent) -> (String, String) {
    let RelayMessage::Welcome {
        device_token: Some(token),
        workspaces,
        ..
    } = serde_json::from_str(&auth.welcome_frame).unwrap()
    else {
        panic!("missing device credential")
    };
    (token, workspaces[0].mcp_token.clone().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn registration_and_revocation_commit_before_publishing_or_disconnect() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("relay.db");
    let state = open(&path);
    let pair = state.mint_pair_token().await.unwrap().pair_token;
    sql(
        &state,
        "CREATE TEMP TRIGGER fail BEFORE INSERT ON records WHEN NEW.kind='mount'
         BEGIN SELECT RAISE(ABORT, 'simulated failure'); END;",
    );
    assert!(
        register(&state, Some(pair.clone()), None, "a")
            .await
            .0
            .is_err()
    );
    assert_eq!(state.status_snapshot().await.total_devices, 0);
    drop(state);
    let state = open(&path);
    let (auth, mut shutdown) = register(&state, Some(pair.clone()), None, "a").await;
    let auth = auth.ok().unwrap();
    let (device, bearer) = credentials(&auth);
    sql(
        &state,
        "CREATE TEMP TRIGGER fail BEFORE INSERT ON records WHEN NEW.kind IN ('mount','revoked')
         BEGIN SELECT RAISE(ABORT, 'simulated failure'); END;",
    );
    assert!(
        register(&state, None, Some(device.clone()), "b")
            .await
            .0
            .is_err()
    );
    assert!(state.rotate_workspace_mcp_token("mount").await.is_err());
    assert!(state.revoke_device(&auth.device_id).await.is_err());
    assert!(matches!(
        shutdown.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    let ctx = state
        .get_workspace_for_mcp("mount", Some(&bearer))
        .await
        .unwrap();
    assert_eq!(ctx.conn_id, Some(auth.conn_id));
    assert_eq!(ctx.scope_id, "scope_a");
    drop(state);

    let state = open(&path);
    assert!(register(&state, Some(pair), None, "b").await.0.is_err());
    assert_eq!(state.status_snapshot().await.online_devices, 0);
    let ctx = state
        .get_workspace_for_mcp("mount", Some(&bearer))
        .await
        .unwrap();
    assert!(ctx.conn_id.is_none());
    assert_eq!(ctx.scope_id, "scope_a");
    assert!(state.revoke_device(&auth.device_id).await.unwrap());
    drop(state);
    let state = open(&path);
    assert!(matches!(
        register(&state, None, Some(device), "a").await.0,
        Err(AuthError::Revoked)
    ));
    assert_eq!(
        state
            .get_workspace_for_mcp("mount", Some(&bearer))
            .await
            .unwrap_err()
            .status_code,
        403
    );
}

#[tokio::test]
async fn failed_grant_write_rolls_back_the_mount_and_token_rotation() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("relay.db");
    let state = open(&path);
    let pair = state.mint_pair_token().await.unwrap().pair_token;
    let (auth, _) = register(&state, Some(pair), None, "a").await;
    let auth = auth.ok().unwrap();
    let (device, bearer) = credentials(&auth);
    let redirect = "https://app.example/callback";
    let client = state
        .create_static_oauth_client("app".into(), redirect.into())
        .await
        .unwrap();
    let record = state.get_oauth_client(&client.client_id).await.unwrap();
    let pending = state
        .create_pending_auth(record, redirect.into(), None, None, None, None)
        .await
        .unwrap();
    let OAuthApprovalOutcome::Approved { code, .. } = state
        .approve_pending_auth(&pending.csrf_token, Some("mount"))
        .await
    else {
        panic!()
    };
    let tokens = state
        .exchange_auth_code(
            &code,
            &client.client_id,
            Some(&client.client_secret),
            redirect,
            None,
            None,
        )
        .await
        .unwrap();
    sql(
        &state,
        "CREATE TEMP TRIGGER fail BEFORE INSERT ON records WHEN NEW.kind='grant'
         BEGIN SELECT RAISE(ABORT, 'simulated failure'); END;",
    );
    assert!(register(&state, None, Some(device), "b").await.0.is_err());
    assert!(state.revoke_device(&auth.device_id).await.is_err());
    assert!(
        state
            .revoke_oauth_token(&tokens.access_token)
            .await
            .is_err()
    );
    assert_eq!(
        state
            .exchange_refresh_token(&tokens.refresh_token, None, Some(&client.client_secret))
            .await
            .unwrap_err()
            .error,
        "server_error"
    );
    for current in [&bearer, &tokens.access_token] {
        let ctx = state
            .get_workspace_for_mcp("mount", Some(current))
            .await
            .unwrap();
        assert_eq!(ctx.conn_id, Some(auth.conn_id));
        assert_eq!(ctx.scope_id, "scope_a");
    }
    drop(state);
    let state = open(&path);
    for current in [&bearer, &tokens.access_token] {
        let ctx = state
            .get_workspace_for_mcp("mount", Some(current))
            .await
            .unwrap();
        assert!(ctx.conn_id.is_none());
        assert_eq!(ctx.scope_id, "scope_a");
    }
    let fresh = state
        .exchange_refresh_token(&tokens.refresh_token, None, Some(&client.client_secret))
        .await
        .unwrap();
    state
        .revoke_oauth_token(&fresh.refresh_token)
        .await
        .unwrap();
    drop(state);
    let state = open(&path);
    assert!(
        state
            .get_workspace_for_mcp("mount", Some(&fresh.access_token))
            .await
            .is_err()
    );
    assert!(
        state
            .exchange_refresh_token(&fresh.refresh_token, None, Some(&client.client_secret))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn oauth_deadlines_are_absolute_and_one_time_secrets_never_reopen() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("relay.db");
    let state = open(&path);
    let pair = state.mint_pair_token().await.unwrap().pair_token;
    let (auth, _) = register(&state, Some(pair.clone()), None, "a").await;
    let (device, bearer) = credentials(&auth.ok().unwrap());
    let redirect = "https://client.example/return";
    let client = state
        .create_static_oauth_client("app".into(), redirect.into())
        .await
        .unwrap();
    let record = state.get_oauth_client(&client.client_id).await.unwrap();
    let pending =
        || state.create_pending_auth(record.clone(), redirect.into(), None, None, None, None);
    let approved = pending().await.unwrap();
    let OAuthApprovalOutcome::Approved { code, .. } = state
        .approve_pending_auth(&approved.csrf_token, Some("mount"))
        .await
    else {
        panic!()
    };
    let csrf = pending().await.unwrap().csrf_token;
    let tokens = state
        .exchange_auth_code(
            &code,
            &client.client_id,
            Some(&client.client_secret),
            redirect,
            None,
            None,
        )
        .await
        .unwrap();
    let mut grant = state
        .oauth
        .read()
        .await
        .oauth_grants
        .values()
        .next()
        .unwrap()
        .clone();
    grant.access_expires_at = Utc::now() - std::time::Duration::from_secs(1);
    grant.refresh_expires_at = grant.access_expires_at;
    state
        .store
        .commit(|rows| rows.put("grant", &grant.id, &grant))
        .unwrap();
    let snapshot = serde_json::to_string(&state.status_snapshot().await).unwrap();
    drop(state);
    let db = std::fs::read(&path).unwrap();
    for secret in [
        &pair,
        &device,
        &bearer,
        &client.client_secret,
        &tokens.access_token,
        &tokens.refresh_token,
        &csrf,
        &code,
    ] {
        assert!(
            !db.windows(secret.len())
                .any(|bytes| bytes == secret.as_bytes())
        );
        assert!(!snapshot.contains(secret));
    }
    let state = open(&path);
    assert!(state.take_pending_auth(&csrf).await.is_none());
    assert!(state.get_oauth_client(&client.client_id).await.is_some());
    assert!(
        state
            .get_workspace_for_mcp("mount", Some(&tokens.access_token))
            .await
            .is_err()
    );
    assert!(
        state
            .exchange_refresh_token(
                &tokens.refresh_token,
                Some(&client.client_id),
                Some(&client.client_secret)
            )
            .await
            .is_err()
    );
    assert!(
        state
            .get_workspace_for_mcp("mount", Some(&bearer))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn corrupt_or_incompatible_state_is_never_reinitialized() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("relay.db");
    let state = open(&path);
    assert!(RelayState::open(config(), &path).is_err());
    state.mint_pair_token().await.unwrap();
    drop(state);
    let db = Connection::open(&path).unwrap();
    db.execute_batch("PRAGMA user_version=99;").unwrap();
    assert!(RelayState::open(config(), &path).is_err());
    db.execute_batch("PRAGMA user_version=1; UPDATE records SET data='{}' WHERE kind='pair';")
        .unwrap();
    drop(db);
    let before = std::fs::read(&path).unwrap();
    assert!(RelayState::open(config(), &path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    std::fs::write(&path, b"").unwrap();
    assert!(RelayState::open(config(), &path).is_err());
    assert_eq!(path.metadata().unwrap().len(), 0);
}

#[test]
fn anonymous_database_is_rejected_without_modifying_records() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("relay.sqlite3");
    drop(open(&path));
    let db = Connection::open(&path).unwrap();
    super::Rows(&db)
        .put("config", "require_mcp_auth", &false)
        .unwrap();
    drop(db);
    let before = std::fs::read(&path).unwrap();
    let error = RelayState::open(config(), &path).err().unwrap();
    assert!(error.to_string().contains("new MCPTUN_HOME"));
    assert_eq!(before, std::fs::read(path).unwrap());
}

#[tokio::test]
async fn reject_non_loopback_admin_listener_even_with_local_config() {
    let public = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    assert!(
        crate::serve_relay(public, admin, RelayState::new(config()))
            .await
            .unwrap_err()
            .to_string()
            .contains("loopback")
    );
}
