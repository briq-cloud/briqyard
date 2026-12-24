//! Regional authority HTTP boundary on a dedicated opt-in authenticated TLS listener.
use crate::{
    execution_host::HostTransport,
    execution_install::{CommittedIdle, DelegationControl, Installer, Outcome, SignedDelegation},
    execution_operation::{Control, Coordinator, ExecOutcome, PreparedExecution},
};
use axum::{
    body::{to_bytes, Body},
    extract::{Path, State},
    http::{header, HeaderMap, Request, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use briqyard_api::execution::{
    admission::{HostRegistration, JournalReader, JournalView, OwnershipControl, Role},
    channel::{Invalidate, Revoke},
    Clock, Source, Trust, VerificationKey, MAX_BODY_BYTES,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{sync::Arc, time::Instant};

pub(crate) mod priority;
pub(crate) mod protected;
pub(crate) mod renewal;

#[cfg(test)]
use briqyard_api::execution::clock::QualifiedClock;
use briqyard_api::execution::{clock::ClockSource, provision};

pub(super) struct Credentials {
    pub installer: String,
    pub gateway: String,
    pub administrator: provision::Digest,
    pub host_administrator: provision::Digest,
}

pub(super) struct TrustConfig {
    pub keys: Vec<VerificationKey>,
    pub central_issuer: String,
    pub authority_issuer: String,
    pub audience: String,
}
impl TrustConfig {
    fn borrowed(&self) -> Trust<'_> {
        Trust {
            keys: &self.keys,
            central_issuer: &self.central_issuer,
            authority_issuer: &self.authority_issuer,
            audience: &self.audience,
        }
    }
}

/// The issuer behind the write lock. Releasing the guard publishes what the action
/// committed, so a read sees the state before the action or after it, never between.
struct Issuer(priority::Prioritised<briqyard_api::execution::DurableIssuer>);
impl Issuer {
    fn new(issuer: briqyard_api::execution::DurableIssuer) -> Self {
        Self(priority::Prioritised::new(issuer, None))
    }
    /// exec steps go ahead of grant steps, a grant step waiting at
    /// most `defer`. `None` is the plain FIFO lock.
    fn with_exec_priority(
        issuer: briqyard_api::execution::DurableIssuer,
        defer: Option<std::time::Duration>,
    ) -> Self {
        Self(priority::Prioritised::new(issuer, defer))
    }
    async fn lock(&self) -> Held<'_> {
        self.lock_as(priority::Class::Normal).await
    }
    async fn lock_as(&self, class: priority::Class) -> Held<'_> {
        let (admission, deferral) = self.0.admit(class).await;
        crate::execution_timing::deferred(deferral);
        let mut queued = crate::execution_timing::queue();
        let locked = self.0.lock(admission).await;
        let acquired = queued.acquired();
        Held {
            commits: locked.guard.commit_stats(),
            locked,
            acquired,
        }
    }
}
struct Held<'a> {
    locked: priority::Locked<'a, 'a, briqyard_api::execution::DurableIssuer>,
    acquired: Instant,
    commits: briqyard_api::execution::admission::CommitStats,
}
impl std::ops::Deref for Held<'_> {
    type Target = briqyard_api::execution::DurableIssuer;
    fn deref(&self) -> &Self::Target {
        &self.locked.guard
    }
}
impl std::ops::DerefMut for Held<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.locked.guard
    }
}
impl Drop for Held<'_> {
    /// Runs before the inner guard releases the lock, on success, refusal and early return.
    fn drop(&mut self) {
        self.locked.guard.publish();
        if let Some(percent) = self.locked.guard.capacity_warning() {
            tracing::warn!(target: "execution_journal", diagnostic = "execution_journal", percent, "execution journal near capacity after retirement");
        }
        crate::execution_timing::unlocked(
            self.acquired.elapsed(),
            self.locked.guard.commit_stats().since(self.commits),
        );
    }
}

pub(super) struct Service {
    /// Every durable write, one at a time. Reads that need no write go through
    /// `reader`, which never waits for this lock.
    issuer: Issuer,
    reader: JournalReader,
    authority: String,
    authority_epoch: String,
    host: HostTransport,
    host_id: String,
    credentials: Credentials,
    trust: TrustConfig,
    clock: Arc<dyn ClockSource>,
    continuation: Option<Arc<dyn renewal::ContinuationProvider>>,
    renewable: bool,
    live: Arc<LiveOperations>,
}

#[derive(Default)]
struct LiveOperations(std::sync::Mutex<std::collections::BTreeSet<String>>);
struct LiveOperation {
    registry: Arc<LiveOperations>,
    id: String,
}
impl Drop for LiveOperation {
    fn drop(&mut self) {
        self.registry.0.lock().unwrap().remove(&self.id);
    }
}
impl LiveOperations {
    fn enter(self: &Arc<Self>, id: &str) -> Result<LiveOperation, StatusCode> {
        let mut live = self.0.lock().unwrap();
        if live.len() >= 16_384 || !live.insert(id.into()) {
            return Err(StatusCode::CONFLICT);
        }
        Ok(LiveOperation {
            registry: self.clone(),
            id: id.into(),
        })
    }
    fn contains(&self, id: &str) -> bool {
        self.0.lock().unwrap().contains(id)
    }
}

fn valid_credentials(c: &Credentials) -> bool {
    let (installer, gateway) = (
        provision::digest(&c.installer),
        provision::digest(&c.gateway),
    );
    ![&c.installer, &c.gateway]
        .iter()
        .any(|v| v.is_empty() || v.bytes().any(|b| !b.is_ascii_graphic()))
        && c.installer != c.gateway
        && !provision::same(&installer, &c.administrator)
        && !provision::same(&gateway, &c.administrator)
        && !provision::same(&installer, &c.host_administrator)
        && !provision::same(&gateway, &c.host_administrator)
}

/// One service owns the exclusive issuer journal for its entire lifetime.
/// Construction never opens or rotates a journal per request.
pub(super) fn router(
    issuer: briqyard_api::execution::DurableIssuer,
    host: HostTransport,
    host_id: String,
    credentials: Credentials,
    administrator: provision::Digest,
    trust: TrustConfig,
    clock: Arc<dyn ClockSource>,
) -> Result<Router, &'static str> {
    router_with_continuation(
        issuer,
        host,
        host_id,
        credentials,
        administrator,
        trust,
        clock,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn router_with_continuation(
    issuer: briqyard_api::execution::DurableIssuer,
    host: HostTransport,
    host_id: String,
    credentials: Credentials,
    administrator: provision::Digest,
    trust: TrustConfig,
    clock: Arc<dyn ClockSource>,
    continuation: Option<Arc<dyn renewal::ContinuationProvider>>,
) -> Result<Router, &'static str> {
    service(
        issuer,
        host,
        host_id,
        credentials,
        administrator,
        trust,
        clock,
        continuation,
    )
    .map(routes)
}

/// The routes of a service. The service stays with whoever keeps a handle to it, which can
/// `close` its journal when the process stops.
pub(super) fn routes(state: Arc<Service>) -> Router {
    Router::new()
        .route("/internal/authority/v1/:action", post(handle))
        .with_state(state)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn service(
    issuer: briqyard_api::execution::DurableIssuer,
    host: HostTransport,
    host_id: String,
    credentials: Credentials,
    administrator: provision::Digest,
    trust: TrustConfig,
    clock: Arc<dyn ClockSource>,
    continuation: Option<Arc<dyn renewal::ContinuationProvider>>,
) -> Result<Arc<Service>, &'static str> {
    // Only explicitly provisioned callbacks negotiate renewable operation authority.
    let renewable = continuation.is_some();
    // The authority name and epoch are fixed when the journal opens.
    let reader = issuer.reader();
    if reader.view().is_guarded_authority() {
        return Err("guarded authority cannot mount ordinary routes");
    }
    let Role::Authority(authority) = reader.view().role().clone() else {
        return Err("invalid authority configuration");
    };
    let authority_epoch = issuer.instance().to_owned();
    if host_id.is_empty()
        || host_id != host.host_id()
        || !provision::same(&credentials.host_administrator, host.administrator_digest())
        || !provision::same(&credentials.administrator, &administrator)
        || !valid_credentials(&credentials)
        || trust.keys.is_empty()
        || trust.central_issuer.is_empty()
        || trust.authority_issuer.is_empty()
        || trust.audience.is_empty()
    {
        return Err("invalid authority configuration");
    }
    let defer = priority::defer_from_env();
    if let Some(defer) = defer {
        tracing::info!(target: "execution_journal", diagnostic = "execution_priority", defer_ms = defer.as_millis() as u64, "prototype: exec steps go ahead of grant steps on the issuer lock");
    }
    let state = Arc::new(Service {
        issuer: Issuer::with_exec_priority(issuer, defer),
        reader,
        authority,
        authority_epoch,
        host,
        host_id,
        credentials,
        trust,
        clock,
        continuation,
        renewable,
        live: Arc::new(LiveOperations::default()),
    });
    Ok(state)
}

impl Service {
    /// Stops the issuer's journal for good, once the issuer lock is free (ADR 0175). Every
    /// request after it fails closed.
    pub(super) async fn close(&self) -> Result<(), briqyard_api::execution::admission::Error> {
        self.issuer.0.lock().await.close()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Id {
    id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    id: String,
    record: HostRegistration,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Discovery {
    id: String,
    registration: String,
    control: OwnershipControl,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ownership {
    id: String,
    discovery: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Protection {
    id: String,
    ownership: String,
    committed: CommittedIdleDto,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommittedIdleDto {
    admission: String,
    expires_at_ms: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delegation {
    id: String,
    registration: String,
    control: DelegationControlDto,
    signed: SignedDelegationDto,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DelegationControlDto {
    id: String,
    version: u64,
    principal: String,
    ownership: String,
    protection: String,
    source: Source,
    policy_revision: String,
    projection: briqyard_api::execution::admission::Projection,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedDelegationDto {
    grant: String,
    allocations: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invalidation {
    id: String,
    host_instance: String,
    request: Invalidate,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revocation {
    id: String,
    host_instance: String,
    request: Revoke,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Execution {
    id: String,
    delegation_intent: String,
    grant: String,
    projection_digest: String,
    request: briqyard_api::ExecRequest,
}
#[derive(Serialize)]
struct Reply<T: Serialize> {
    state: &'static str,
    evidence: Option<T>,
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, StatusCode> {
    serde_json::from_slice(body).map_err(|_| StatusCode::BAD_REQUEST)
}
fn clock(source: &dyn ClockSource) -> Result<Clock, StatusCode> {
    let evidence = source.qualified().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if evidence.valid_until <= Instant::now()
        || evidence.interval.now == 0
        || evidence.interval.uncertainty > 5
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    Ok(evidence.interval)
}
fn authorized(headers: &HeaderMap, token: &str) -> bool {
    let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(presented) = value.strip_prefix("Bearer ") else {
        return false;
    };
    // Fixed-time byte comparison for equal-length credentials.
    let left = presented.as_bytes();
    let right = token.as_bytes();
    let mut different = left.len() ^ right.len();
    for i in 0..left.len().max(right.len()) {
        different |=
            usize::from(left.get(i).copied().unwrap_or(0) ^ right.get(i).copied().unwrap_or(0));
    }
    different == 0
}

/// What this binary's authority does, for an installer that must not send work an older
/// binary would only keep. An older binary answers `404` for the action.
/// `invalidate_retires_v1`: a confirmed Invalidate retires the installation's ownership and
/// discovery intents (ADR 0178). The same binary answers `invalidate_retiring`, the `invalidate`
/// action under a name an older binary does not route (`404` before it journals anything), so a
/// sender that must not reach an older binary dispatches through it.
const CAPABILITIES: [&str; 1] = ["invalidate_retires_v1"];

async fn handle(
    State(service): State<Arc<Service>>,
    Path(action): Path<String>,
    headers: HeaderMap,
    request: Request<Body>,
) -> Response {
    let installer_role = matches!(
        action.as_str(),
        "identity"
            | "capabilities"
            | "authorization_clock"
            | "register"
            | "discover"
            | "ownership"
            | "protect"
            | "delegation"
            | "invalidate"
            | "invalidate_retiring"
            | "revoke"
            | "installation_status"
            | "operation_active"
            | "operation_protect"
            | "operation_continue"
    );
    let gateway_role = matches!(
        action.as_str(),
        "exec" | "projection" | "projection_lookup" | "operation_status" | "observe"
    );
    if !installer_role && !gateway_role {
        return StatusCode::NOT_FOUND.into_response();
    }
    let token = if installer_role {
        &service.credentials.installer
    } else {
        &service.credentials.gateway
    };
    if !authorized(&headers, token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        != Some("application/json")
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let body = match to_bytes(request.into_body(), MAX_BODY_BYTES).await {
        Ok(body) => body,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };
    let work = run(&service, action.as_str(), &body);
    let response = tokio::time::timeout(std::time::Duration::from_secs(300), async {
        match crate::execution_timing::operation(&action) {
            Some(op) => crate::execution_timing::measure(op, work).await,
            None => work.await,
        }
    })
    .await;
    match response {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(code)) => code.into_response(),
        Err(_) => StatusCode::GATEWAY_TIMEOUT.into_response(),
    }
}

fn value<T: Serialize>(v: T) -> Result<serde_json::Value, StatusCode> {
    serde_json::to_value(v).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}
fn install_error(error: crate::execution_install::InstallError) -> StatusCode {
    if matches!(
        error,
        crate::execution_install::InstallError::Journal(
            briqyard_api::execution::admission::Error::Full
        )
    ) {
        tracing::error!(target: "execution_journal", diagnostic = "execution_journal", stage = "authority_installation", "execution journal full");
    }
    tracing::warn!(target: "execution_installation", diagnostic = "execution_installation", stage = "authority_installation", category = ?error, "execution installation refused");
    if matches!(
        error,
        crate::execution_install::InstallError::ClockUnavailable
    ) {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::CONFLICT
    }
}
fn operation_error(error: crate::execution_operation::Error) -> StatusCode {
    use crate::execution_operation::Error;
    match error {
        Error::Conflict => StatusCode::CONFLICT,
        Error::Binding => StatusCode::UNPROCESSABLE_ENTITY,
        Error::Journal => StatusCode::INTERNAL_SERVER_ERROR,
        Error::Unconfirmed => StatusCode::BAD_GATEWAY,
    }
}

async fn run(
    service: &Service,
    action: &str,
    body: &[u8],
) -> Result<serde_json::Value, StatusCode> {
    if matches!(
        action,
        "operation_active" | "operation_protect" | "operation_continue"
    ) {
        return renewal::run(service, action, body).await;
    }
    if action == "authorization_clock" {
        let _: Empty = parse(body)?;
        clock(service.clock.as_ref())?;
        let host: briqyard_api::execution::channel::ClockObservation = service
            .host
            .call(crate::execution_host::Route::Clock, &())
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        let authority = clock(service.clock.as_ref())?;
        if host.now == 0 || host.uncertainty > 5 {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        return value(briqyard_api::execution::channel::AuthorizationClock {
            authority: briqyard_api::execution::channel::ClockObservation {
                now: authority.now,
                uncertainty: authority.uncertainty,
            },
            host,
        });
    }
    if action == "exec" {
        return execute(service, parse(body)?).await;
    }
    if action == "capabilities" {
        let _: Empty = parse(body)?;
        return value(serde_json::json!({ "capabilities": CAPABILITIES }));
    }
    if action == "identity" {
        let _: Empty = parse(body)?;
        clock(service.clock.as_ref())?;
        // The same ownership and poison check as every other read.
        service
            .reader
            .view()
            .owned()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let host: briqyard_api::execution::channel::Instance = service
            .host
            .call(crate::execution_host::Route::Instance, &())
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        clock(service.clock.as_ref())?;
        // Identity discovery is not installation readiness or a source of trusted keys.
        return value(serde_json::json!({
            "authority": service.authority,
            "authority_epoch": service.authority_epoch,
            "host": service.host_id,
            "host_instance": host.host_instance,
        }));
    }
    if let Some(reply) = read_only(service, action, body)? {
        return Ok(reply);
    }
    let mut issuer = service
        .issuer
        .lock_as(match action {
            "discover" | "ownership" | "protect" | "delegation" => priority::Class::Grant,
            _ => priority::Class::Normal,
        })
        .await;
    let host_id = &service.host_id;
    let mut installer = Installer {
        journal: issuer.installation_journal(),
        host: &service.host,
        host_id,
    };
    match action {
        "register" => {
            let dto: Registration = parse(body)?;
            let state = installer
                .register(&dto.id, dto.record, || {
                    clock(service.clock.as_ref())
                        .map_err(|_| crate::execution_install::InstallError::ClockUnavailable)
                })
                .await
                .map_err(install_error)?;
            installation_reply(installer.journal, "registration", &dto.id, state)
        }
        "discover" => {
            let dto: Discovery = parse(body)?;
            let state = installer
                .discover(&dto.id, &dto.registration, dto.control, || {
                    clock(service.clock.as_ref())
                        .map_err(|_| crate::execution_install::InstallError::ClockUnavailable)
                })
                .await
                .map_err(install_error)?;
            installation_reply(installer.journal, "discovery", &dto.id, state)
        }
        "ownership" => {
            let dto: Ownership = parse(body)?;
            let state = installer
                .ownership(&dto.id, &dto.discovery, || {
                    clock(service.clock.as_ref())
                        .map_err(|_| crate::execution_install::InstallError::ClockUnavailable)
                })
                .await
                .map_err(install_error)?;
            installation_reply(installer.journal, "ownership", &dto.id, state)
        }
        "protect" => {
            let dto: Protection = parse(body)?;
            let state = installer
                .protect(
                    &dto.id,
                    &dto.ownership,
                    CommittedIdle {
                        admission: dto.committed.admission,
                        expires_at_ms: dto.committed.expires_at_ms,
                    },
                    || {
                        clock(service.clock.as_ref())
                            .map_err(|_| crate::execution_install::InstallError::ClockUnavailable)
                    },
                )
                .await
                .map_err(install_error)?;
            installation_reply(installer.journal, "protection", &dto.id, state)
        }
        "delegation" => {
            let dto: Delegation = parse(body)?;
            let state = installer
                .delegation(
                    &dto.id,
                    &dto.registration,
                    DelegationControl {
                        id: dto.control.id,
                        version: dto.control.version,
                        principal: dto.control.principal,
                        ownership: dto.control.ownership,
                        protection: dto.control.protection,
                        source: dto.control.source,
                        projection: dto.control.projection,
                        policy_revision: dto.control.policy_revision,
                    },
                    SignedDelegation {
                        grant: dto.signed.grant,
                        allocations: dto.signed.allocations,
                    },
                    &service.trust.borrowed(),
                    || {
                        clock(service.clock.as_ref())
                            .map_err(|_| crate::execution_install::InstallError::ClockUnavailable)
                    },
                )
                .await
                .map_err(install_error)?;
            installation_reply(installer.journal, "delegation", &dto.id, state)
        }
        "invalidate" | "invalidate_retiring" => {
            let dto: Invalidation = parse(body)?;
            let c = installer.journal.revocation_order();
            let state = installer
                .invalidate(&dto.id, &dto.host_instance, dto.request, c)
                .await
                .map_err(install_error)?;
            installation_reply(installer.journal, "invalidate", &dto.id, state)
        }
        "revoke" => {
            let dto: Revocation = parse(body)?;
            let c = installer.journal.revocation_order();
            let state = installer
                .revoke(&dto.id, &dto.host_instance, dto.request, c)
                .await
                .map_err(install_error)?;
            installation_reply(installer.journal, "revoke", &dto.id, state)
        }
        "observe" => {
            let dto: Id = parse(body)?;
            let mut coordinator = Coordinator {
                issuer: &mut issuer,
                host: &service.host,
                host_id,
                renewable: service.renewable,
            };
            let status = coordinator
                .observe(&dto.id, clock(service.clock.as_ref())?)
                .await
                .map_err(operation_error)?;
            operation_reply(Some(status))
        }
        _ => Err(StatusCode::NOT_FOUND),
    }
}

fn operation_reply(
    status: Option<crate::execution_operation::Status>,
) -> Result<serde_json::Value, StatusCode> {
    value(Reply {
        state: if status.is_some() { "known" } else { "unknown" },
        evidence: status.map(|s| serde_json::json!({"phase":s.phase,"unconfirmed":s.unconfirmed})),
    })
}

/// Actions that only read the journal, from the latest committed state. They never
/// wait for a write in flight: each is ordered before every action that has not
/// released the issuer lock, and sees every action that has. `exec` releases it between
/// its phases, so each phase is visible when it ends. `None` for any other action.
fn read_only(
    service: &Service,
    action: &str,
    body: &[u8],
) -> Result<Option<serde_json::Value>, StatusCode> {
    let view = service.reader.view();
    let reply = match action {
        "installation_status" => {
            let dto: InstallationStatus = parse(body)?;
            clock(service.clock.as_ref())?;
            installation_reply(&view, &dto.kind, &dto.id, Outcome::Pending)?
        }
        "projection_lookup" => {
            let dto: ProjectionLookup = parse(body)?;
            value(
                view.lookup_projection(&dto.delegation, &dto.grant, clock(service.clock.as_ref())?)
                    .map_err(|_| StatusCode::CONFLICT)?,
            )?
        }
        "projection" => {
            let dto: ProjectionRead = parse(body)?;
            value(
                view.presented_projection(
                    &dto.delegation_intent,
                    &dto.grant,
                    clock(service.clock.as_ref())?,
                )
                .map_err(|_| StatusCode::CONFLICT)?,
            )?
        }
        "operation_status" => {
            let dto: Id = parse(body)?;
            operation_reply(
                crate::execution_operation::operation_status(&view, &dto.id)
                    .map_err(operation_error)?,
            )?
        }
        _ => return Ok(None),
    };
    Ok(Some(reply))
}

async fn execute(service: &Service, dto: Execution) -> Result<serde_json::Value, StatusCode> {
    let mut issuer = service.issuer.lock_as(priority::Class::Exec).await;
    let prepared = Coordinator {
        issuer: &mut issuer,
        host: &service.host,
        host_id: &service.host_id,
        renewable: service.renewable,
    }
    .prepare_dispatch(
        Control {
            id: dto.id,
            delegation_intent: dto.delegation_intent,
            grant: dto.grant,
            projection_digest: dto.projection_digest,
            request: dto.request,
        },
        &service.trust.borrowed(),
        || {
            clock(service.clock.as_ref())
                .map_err(|_| crate::execution_operation::Error::Unconfirmed)
        },
    )
    .await
    .map_err(operation_error)?;
    let outcome = match prepared {
        PreparedExecution::Existing(status) => ExecOutcome::Existing(status),
        PreparedExecution::Dispatch(pending) => {
            // The durable dispatch intent is one-shot. Cancellation or loss of this
            // owner can only leave unknown evidence; no code reconstructs this RPC.
            let _owner = service.live.enter(&pending.dispatch.admission)?;
            drop(issuer);
            crate::execution_timing::segment("exec_dispatch");
            let result = if pending.dispatch.bundle.permit.is_empty() {
                return Err(StatusCode::CONFLICT);
            } else if pending.renewable()
                && pending.dispatch.request.timeout_ms
                    > pending
                        .initial_expiry()
                        .saturating_sub(clock(service.clock.as_ref())?.now.saturating_add(5))
                        .saturating_mul(1000)
            {
                let dispatch = service
                    .host
                    .call(crate::execution_host::Route::Dispatch, &pending.dispatch);
                tokio::pin!(dispatch);
                let driver = renewal::drive(
                    service,
                    &pending.dispatch.admission,
                    pending.initial_expiry(),
                );
                tokio::pin!(driver);
                tokio::select! {
                    result = &mut dispatch => result,
                    _ = &mut driver => dispatch.await,
                }
            } else {
                service
                    .host
                    .call(crate::execution_host::Route::Dispatch, &pending.dispatch)
                    .await
            };
            crate::execution_timing::segment("exec_finish");
            issuer = service.issuer.lock_as(priority::Class::Exec).await;
            Coordinator {
                issuer: &mut issuer,
                host: &service.host,
                host_id: &service.host_id,
                renewable: service.renewable,
            }
            .finish_dispatch(pending, result, || {
                clock(service.clock.as_ref())
                    .map_err(|_| crate::execution_operation::Error::Unconfirmed)
            })
            .map_err(operation_error)?
        }
    };
    match outcome {
        ExecOutcome::Completed { status, result } => value(serde_json::json!({"state":"completed",
            "status":{"phase":status.phase,"unconfirmed":status.unconfirmed},"result":result})),
        ExecOutcome::Existing(status) => value(serde_json::json!({"state":"existing",
            "status":{"phase":status.phase,"unconfirmed":status.unconfirmed}})),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallationStatus {
    kind: String,
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectionRead {
    delegation_intent: String,
    grant: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectionLookup {
    delegation: String,
    grant: String,
}

fn installation_reply(
    journal: &JournalView,
    kind: &str,
    id: &str,
    _outcome: Outcome,
) -> Result<serde_json::Value, StatusCode> {
    // Return only host acknowledgements, never signed credentials or authority keys.
    let (ready, evidence) = match kind {
        "registration" | "ownership" | "invalidate" | "revoke" => {
            let found = journal
                .authority_intent(id)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            let Some(intent) = found else {
                return value(Reply::<serde_json::Value> {
                    state: "unknown",
                    evidence: None,
                });
            };
            let matches_kind = matches!(
                (kind, &intent.payload),
                (
                    "registration",
                    briqyard_api::execution::admission::AuthorityPayload::Registration(_)
                ) | (
                    "ownership",
                    briqyard_api::execution::admission::AuthorityPayload::Ownership(_)
                ) | (
                    "invalidate",
                    briqyard_api::execution::admission::AuthorityPayload::Invalidate { .. }
                ) | (
                    "revoke",
                    briqyard_api::execution::admission::AuthorityPayload::Revoke { .. }
                )
            );
            if !matches_kind {
                return Err(StatusCode::BAD_REQUEST);
            }
            let evidence = if matches!(kind, "invalidate" | "revoke") {
                if intent.instance_confirmed {
                    Some(serde_json::json!({"host_instance":intent.host_instance}))
                } else {
                    None
                }
            } else {
                intent
                    .acknowledgement
                    .as_ref()
                    .map(|ack| serde_json::to_value(ack).unwrap())
            };
            (
                journal
                    .authority_intent_ready(id)
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
                evidence,
            )
        }
        "discovery" => {
            let found = journal
                .discovery_intent(id)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            let Some(intent) = found else {
                return value(Reply::<serde_json::Value> {
                    state: "unknown",
                    evidence: None,
                });
            };
            (
                journal
                    .discovery_intent_ready(id)
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
                intent
                    .receipt
                    .as_ref()
                    .map(|r| serde_json::to_value(r).unwrap()),
            )
        }
        "protection" => {
            let found = journal
                .protection_intent(id)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            let Some(intent) = found else {
                return value(Reply::<serde_json::Value> {
                    state: "unknown",
                    evidence: None,
                });
            };
            (
                journal
                    .protection_intent_ready(id)
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
                intent
                    .acknowledgement
                    .as_ref()
                    .map(|r| serde_json::to_value(r).unwrap()),
            )
        }
        "delegation" => {
            let found = journal
                .delegation_intent(id)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            let Some(intent) = found else {
                return value(Reply::<serde_json::Value> {
                    state: "unknown",
                    evidence: None,
                });
            };
            (
                journal
                    .delegation_intent_ready(id)
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
                intent.acknowledgement.as_ref().map(|r| {
                    serde_json::json!({"acknowledgement":r,"projection":intent.projection,
                        "intent":id,"authority_epoch":intent.authority_epoch,
                        "policy_revision":intent.policy_revision,"registration":intent.registration,
                        "ownership":intent.ownership,"protection":intent.protection})
                }),
            )
        }
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    value(Reply {
        state: if ready { "ready" } else { "pending" },
        evidence,
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod native;
