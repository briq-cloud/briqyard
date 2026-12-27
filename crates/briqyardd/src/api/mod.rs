//! The HTTP API over the machine manager.

use crate::events::Filter;
use crate::machine::{detached, LogAt, MError, Manager, Until, LOG_DEFAULT_LIMIT};
use axum::body::Body;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{Path, Query, RawQuery, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use briqyard_api as api;
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;

mod auth;
mod backups;
mod endpoints;
mod errors;
mod exec;
pub mod execution;
mod files;
mod images;
mod lineages;
mod machines;
mod namespaces;
mod observe;
mod stopped_move_writer;
#[cfg(test)]
mod tests;
mod warm;

use auth::*;
use backups::*;
use endpoints::*;
use errors::*;
use exec::*;
use images::*;
use lineages::*;
use machines::*;
use namespaces::*;
use observe::*;
use warm::*;

pub struct AppState {
    pub mgr: Manager,
    pub token: String,
    /// A token of its own for `/metrics`, so a scraper never holds the API's.
    pub metrics_token: String,
    /// The listener is on loopback: `/metrics` and the OpenAPI document need no token.
    pub loopback: bool,
    pub openapi: &'static str,
    /// The SHA-256 of the API's certificate; empty on plain HTTP (ADR 0020).
    pub tls_fingerprint: String,
}

/// The most a request may ask for. Past these a value is a mistake, not a wish, and the
/// daemon adds margins to timeouts that must not overflow.
const MAX_STOP_SEC: u64 = 600;
const MAX_EXEC_MS: u64 = 3_600_000;
const MAX_WAIT_SEC: u64 = 600;

/// A stop's grace, from the request's seconds; 0 is the manager's default.
fn stop_timeout(asked_sec: u64) -> Duration {
    Duration::from_secs(asked_sec.min(MAX_STOP_SEC))
}

/// An exec's timeout, in ms; 0 is the manager's default.
fn exec_timeout_ms(asked: u64) -> u64 {
    asked.min(MAX_EXEC_MS)
}

/// How long `/wait` blocks: a minute unless asked.
fn wait_timeout(asked_sec: Option<u64>) -> Duration {
    Duration::from_secs(asked_sec.unwrap_or(60).clamp(1, MAX_WAIT_SEC))
}

/// Which token a path needs: none for liveness; none for `/metrics` and the OpenAPI document
/// on a loopback listener; for `/metrics`, the metrics token or the API's (the fleet relays a
/// host's with the API token it holds, ADR 0054); else the API's.
#[derive(Debug, PartialEq)]
enum Bearer {
    None,
    Api,
    MetricsOrApi,
}

fn bearer_for(path: &str, loopback: bool) -> Bearer {
    match path {
        "/healthz" => Bearer::None,
        "/metrics" | "/v1/openapi.yaml" if loopback => Bearer::None,
        "/metrics" => Bearer::MetricsOrApi,
        _ => Bearer::Api,
    }
}

type S = State<Arc<AppState>>;

/// The listener of the API or of its execution channel on `addr`, held under `name` across
/// hand-overs, non-blocking, its connections sending each write as it is made (`TCP_NODELAY`,
/// which Linux copies from the listening socket). Without it the first answer of a new TLS
/// connection waits for the ACK of the session tickets sent just before it: a whole round trip
/// to a distant fleet (ADR 0208).
pub fn listen(
    listeners: &api::listeners::Listeners,
    name: &str,
    addr: std::net::SocketAddr,
) -> std::io::Result<std::net::TcpListener> {
    let listener = listeners.tcp(name, addr)?;
    listener.set_nonblocking(true)?;
    nix::sys::socket::setsockopt(&listener, nix::sys::socket::sockopt::TcpNoDelay, &true)?;
    Ok(listener)
}

#[cfg(test)]
#[test]
fn a_connection_accepted_on_an_api_listener_sends_at_once() {
    let addr = "127.0.0.1:0".parse().unwrap();
    let listener = listen(&api::listeners::Listeners::from_env(), "api", addr).unwrap();
    listener.set_nonblocking(false).unwrap();
    let _caller = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    assert!(listener.accept().unwrap().0.nodelay().unwrap());
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok\n" }))
        .nest(api::move_writer::HOST_PREFIX, stopped_move_writer::routes())
        .route(
            api::move_reader::SETTLE_PEER_LOSS_PATH,
            post(settle_move_peer_loss),
        )
        .route(
            api::move_reader::CONFIRM_UNRESERVED_ABORT_PATH,
            post(confirm_unreserved_abort),
        )
        .route(
            api::move_reader::CONFIRM_PRIVATE_SUBNET_ABORT_PATH,
            post(confirm_private_subnet_abort),
        )
        .route(
            api::move_reader::CONFIRM_PRIVATE_TCP_ABORT_PATH,
            post(confirm_private_tcp_abort),
        )
        .route(
            api::move_reader::INVENTORY_PATH,
            get(stopped_move_inventory),
        )
        .route("/v1/openapi.yaml", get(openapi))
        .route("/metrics", get(metrics))
        .route("/v1/status", get(status))
        .route(
            "/v1/maintenance/warm-catalog",
            get(warm_catalog_eligibility),
        )
        .route("/v1/machines", get(list_machines).post(create_machine))
        .route("/v1/lineages", get(list_lineages))
        .route("/v1/lineages/:id", get(get_lineage).delete(delete_lineage))
        .route("/v1/sandbox-requests/lookup", post(sandbox_request_lookup))
        .route(
            "/v1/machines/:id",
            get(get_machine)
                .patch(update_machine)
                .delete(destroy_machine),
        )
        .route("/v1/machines/:id/stopped-update", post(stopped_update))
        .route(
            "/v1/machines/:id/stopped-update/:nonce",
            get(stopped_update_receipt),
        )
        .route("/v1/machines/:id/start", post(start_machine))
        .route("/v1/machines/:id/wake", post(wake_machine))
        .route("/v1/machines/:id/stop", post(stop_machine))
        .route("/v1/machines/:id/restart", post(restart_machine))
        .route("/v1/machines/:id/move", post(move_machine))
        .route("/v1/machines/:id/touch", post(touch_machine))
        .route("/v1/machines/:id/wait", post(wait_machine))
        .route("/v1/machines/:id/exec", get(exec_session).post(exec))
        .route("/v1/machines/:id/exec/stream/v1", get(exec_stream_v1))
        .route("/v1/machines/:id/files", get(get_file).put(put_file))
        .route(
            "/v1/machines/:id/files/capabilities",
            get(files::capabilities),
        )
        .route(
            "/v1/machines/:id/files/content",
            get(files::get).put(files::put),
        )
        .route("/v1/machines/:id/logs", get(logs))
        .route("/v1/machines/:id/stats", get(stats))
        .route(
            "/v1/machines/:id/backups",
            get(list_backups).post(make_backup),
        )
        .route(
            "/v1/machines/:id/backups/:backup",
            axum::routing::delete(delete_backup),
        )
        .route("/v1/backups", get(all_backups))
        .route("/v1/namespaces/:namespace/warm-pools", get(warm_pools))
        .route("/v1/namespaces/:namespace/warm-catalog", get(warm_catalog))
        .route(
            "/v1/namespaces/:namespace/warm-catalog/:id",
            put(put_warm_catalog),
        )
        .route(
            "/v1/namespaces/:namespace/warm-pools/:name",
            put(put_warm_pool).delete(delete_warm_pool),
        )
        .route(
            "/v1/namespaces/:namespace/warm-pools/:name/claims",
            post(claim_warm_pool),
        )
        .route("/v1/machines/:id/snapshots", get(snapshots).post(snapshot))
        .route(
            "/v1/machines/:id/snapshots/:snap/sandbox-recipe",
            get(sealed_sandbox_recipe),
        )
        .route(
            "/v1/machines/:id/snapshots/:snap",
            axum::routing::delete(delete_snapshot),
        )
        .route(
            "/v1/machines/:id/snapshots/:snap/restore",
            post(restore_snapshot),
        )
        .route("/v1/machines/:id/endpoints", post(create_endpoint))
        .route("/v1/endpoints", get(list_endpoints))
        .route(
            "/v1/endpoints/:id",
            get(get_endpoint).delete(delete_endpoint),
        )
        .route("/v1/images", get(list_images))
        .route("/v1/images/:key", axum::routing::delete(delete_image))
        .route("/v1/usage", get(usage))
        .route("/v1/top", get(top))
        .route("/v1/events", get(events))
        .route("/v1/egress-signals", get(egress_signals))
        .merge(namespace_routes("/v1/namespaces"))
        // The former name (ADR 0055), answered until the control plane has moved.
        .merge(namespace_routes("/v1/tenants"))
        .layer(middleware::from_fn_with_state(state.clone(), auth_and_log))
        .with_state(state)
}

async fn settle_move_peer_loss(
    State(st): S,
    Json(claim): Json<api::move_reader::SettlePeerLoss>,
) -> Result<Json<api::move_reader::HostMove>, AppError> {
    if st.token.is_empty() {
        return Err(MError::Unsupported(
            "stopped-move settlement requires daemon authentication".into(),
        )
        .into());
    }
    Ok(Json(st.mgr.settle_move_peer_loss(claim).await?))
}

async fn confirm_unreserved_abort(
    State(st): S,
    Json(claim): Json<api::move_reader::ConfirmUnreservedAbort>,
) -> Result<Json<api::move_reader::UnreservedAbortReceipt>, AppError> {
    if st.token.is_empty() {
        return Err(MError::Unsupported(
            "stopped-move settlement requires daemon authentication".into(),
        )
        .into());
    }
    Ok(Json(st.mgr.confirm_unreserved_abort(claim).await?))
}

async fn confirm_private_subnet_abort(
    State(st): S,
    Json(claim): Json<api::move_reader::ConfirmPrivateSubnetAbort>,
) -> Result<Json<api::move_reader::PrivateSubnetAbortReceipt>, AppError> {
    if st.token.is_empty() {
        return Err(MError::Unsupported(
            "stopped-move settlement requires daemon authentication".into(),
        )
        .into());
    }
    Ok(Json(st.mgr.confirm_private_subnet_abort(claim).await?))
}

async fn confirm_private_tcp_abort(
    State(st): S,
    ingress: Option<axum::Extension<crate::ingress::Ingress>>,
    Json(claim): Json<api::move_reader::ConfirmPrivateTcpAbort>,
) -> Result<Json<api::move_reader::PrivateTcpAbortReceipt>, AppError> {
    if st.token.is_empty() {
        return Err(MError::Unsupported(
            "stopped-move settlement requires daemon authentication".into(),
        )
        .into());
    }
    let axum::Extension(ingress) = ingress.ok_or(MError::MoveUnresolved)?;
    Ok(Json(
        st.mgr.confirm_private_tcp_abort(&ingress, claim).await?,
    ))
}

async fn stopped_move_inventory(State(st): S) -> Result<impl IntoResponse, AppError> {
    if st.token.is_empty() {
        return Err(MError::Unsupported(
            "stopped-move inventory requires daemon authentication".into(),
        )
        .into());
    }
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(st.mgr.stopped_move_inventory().await?),
    ))
}

/// The routes of a namespace, under `prefix`.
fn namespace_routes(prefix: &str) -> Router<Arc<AppState>> {
    Router::new()
        .route(prefix, get(list_namespaces))
        .route(
            &format!("{prefix}/:id"),
            get(get_namespace).delete(delete_namespace),
        )
        .route(
            &format!("{prefix}/:id/gateway"),
            put(set_gateway).delete(delete_gateway),
        )
        .route(
            &format!("{prefix}/:id/gateway/at/:generation"),
            put(set_gateway_at),
        )
        .route(
            &format!("{prefix}/:id/gateway/policy-status"),
            post(gateway_policy_status),
        )
        .route(
            &format!("{prefix}/:id/quota"),
            get(get_quota).put(set_quota),
        )
        .route(
            &format!("{prefix}/:id/quota/at/:version"),
            put(set_quota_at),
        )
}
