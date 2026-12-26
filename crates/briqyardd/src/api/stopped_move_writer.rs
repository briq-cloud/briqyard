use super::*;
use crate::machine::{SourceManifest, SourceOffer};
use briqyard_api::move_reader::{FleetMove, HostMove, MoveIdentity};
use briqyard_api::move_writer::{
    DestinationBoot, DiskProof, DiskRole, Intent, Participant, TargetReady, STREAM_KEY_HEADER,
};
use futures::StreamExt;
use tokio_util::io::{ReaderStream, StreamReader};

pub(super) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/capability", get(capability))
        .route("/offer", post(offer))
        .route("/reserve", post(reserve))
        .route("/hold", post(hold))
        .route("/snapshot", post(snapshot))
        .route("/bind", post(bind))
        .route("/send", post(send))
        .route("/receive/:machine/:operation/:role", put(receive))
        .route("/ready", post(ready))
        .route("/commit-source", post(commit_source))
        .route("/abort-source", post(abort_source))
        .route("/abort-target", post(abort_target))
        .route("/publish", post(publish))
        .route("/start-destination", post(start_destination))
        .route("/retire-source", post(retire_source))
}

async fn capability(State(st): S) -> Result<Json<serde_json::Value>, AppError> {
    require_pinned(&st, None)?;
    if st.mgr.recovery_fault().is_some() || !st.mgr.stopped_move_writer_armed()? {
        return Err(MError::MoveUnresolved.into());
    }
    Ok(Json(
        serde_json::json!({ "host_id": st.mgr.host_id(), "writer": 1 }),
    ))
}

fn require_pinned(st: &AppState, participant: Option<&Participant>) -> Result<(), AppError> {
    let Some(pin) = api::tls::parse_fingerprint(&st.tls_fingerprint).ok() else {
        return Err(MError::MoveUnresolved.into());
    };
    if st.token.is_empty()
        || participant.is_some_and(|member| {
            member.daemon != st.mgr.host_id()
                || api::tls::parse_fingerprint(&member.registration.tls_fingerprint)
                    .ok()
                    .as_ref()
                    != Some(&pin)
        })
    {
        return Err(MError::MoveUnresolved.into());
    }
    Ok(())
}

async fn offer(State(st): S, Json(id): Json<MoveIdentity>) -> Result<Json<SourceOffer>, AppError> {
    require_pinned(&st, None)?;
    Ok(Json(st.mgr.stopped_move_source_offer(&id).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reserve {
    intent: Intent,
    offer: SourceOffer,
}

async fn reserve(State(st): S, Json(req): Json<Reserve>) -> Result<Json<HostMove>, AppError> {
    require_pinned(&st, Some(&req.intent.target))?;
    Ok(Json(
        st.mgr
            .reserve_stopped_move_target(req.intent, req.offer)
            .await?,
    ))
}

async fn hold(State(st): S, Json(intent): Json<Intent>) -> Result<Json<HostMove>, AppError> {
    require_pinned(&st, Some(&intent.source))?;
    Ok(Json(st.mgr.hold_stopped_move_source(&intent).await?))
}

async fn snapshot(
    State(st): S,
    Json(intent): Json<Intent>,
) -> Result<Json<SourceManifest>, AppError> {
    require_pinned(&st, Some(&intent.source))?;
    Ok(Json(st.mgr.snapshot_stopped_move_source(&intent).await?))
}

async fn bind(State(st): S, Json(manifest): Json<SourceManifest>) -> Result<StatusCode, AppError> {
    require_pinned(&st, Some(&manifest.intent.target))?;
    st.mgr.bind_stopped_move_target_input(manifest).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendDisk {
    intent: Intent,
    proof: DiskProof,
}

async fn send(State(st): S, Json(req): Json<SendDisk>) -> Result<Response, AppError> {
    require_pinned(&st, Some(&req.intent.source))?;
    let (reader, writer) = tokio::io::duplex(256 * 1024);
    let task = tokio::spawn(async move {
        st.mgr
            .send_stopped_move_disk(req.intent, req.proof, writer)
            .await
    });
    let terminal = futures::stream::once(async move {
        match task.await {
            Ok(Ok(_)) => None,
            _ => Some(Err(std::io::Error::other(
                "stopped-move source stream did not settle",
            ))),
        }
    })
    .filter_map(futures::future::ready);
    let body = Body::from_stream(ReaderStream::new(reader).chain(terminal));
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], body).into_response())
}

async fn receive(
    State(st): S,
    Path((machine, operation, role)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Result<StatusCode, AppError> {
    require_pinned(&st, None)?;
    let role = DiskRole::from_name(&role).ok_or(MError::MoveUnresolved)?;
    let key = headers
        .get(STREAM_KEY_HEADER)
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(MError::MoveUnresolved)?
        .to_owned();
    let reader =
        StreamReader::new(body.into_data_stream().map(|chunk| {
            chunk.map_err(|_| std::io::Error::other("stopped-move upload interrupted"))
        }));
    st.mgr
        .accept_stopped_move_disk(&machine, &operation, role, key, reader)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn ready(State(st): S, Json(intent): Json<Intent>) -> Result<Json<TargetReady>, AppError> {
    require_pinned(&st, Some(&intent.target))?;
    Ok(Json(st.mgr.stopped_move_target_ready(&intent).await?))
}

async fn commit_source(
    State(st): S,
    Json(req): Json<TargetReady>,
) -> Result<Json<HostMove>, AppError> {
    require_pinned(&st, Some(&req.intent.source))?;
    Ok(Json(st.mgr.commit_stopped_move_source(req).await?))
}

async fn abort_source(
    State(st): S,
    Json(intent): Json<Intent>,
) -> Result<Json<HostMove>, AppError> {
    require_pinned(&st, Some(&intent.source))?;
    let m = st.mgr.clone();
    Ok(Json(
        detached(async move { m.abort_stopped_move_source(&intent).await }).await?,
    ))
}

async fn abort_target(
    State(st): S,
    Json(intent): Json<Intent>,
) -> Result<Json<HostMove>, AppError> {
    require_pinned(&st, Some(&intent.target))?;
    Ok(Json(st.mgr.abort_stopped_move_target(intent).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Publish {
    ready: TargetReady,
    source: HostMove,
    route: FleetMove,
}

async fn publish(
    State(st): S,
    ingress: Option<axum::Extension<crate::ingress::Ingress>>,
    Json(req): Json<Publish>,
) -> Result<Json<HostMove>, AppError> {
    require_pinned(&st, Some(&req.ready.intent.target))?;
    Ok(Json(
        st.mgr
            .publish_stopped_move_target(req.ready, req.source, req.route, ingress.map(|i| i.0))
            .await?,
    ))
}

async fn start_destination(
    State(st): S,
    Json(intent): Json<Intent>,
) -> Result<Json<DestinationBoot>, AppError> {
    require_pinned(&st, Some(&intent.target))?;
    Ok(Json(st.mgr.boot_stopped_move_destination(intent).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Retire {
    ready: TargetReady,
    published: HostMove,
}

async fn retire_source(State(st): S, Json(req): Json<Retire>) -> Result<Json<HostMove>, AppError> {
    require_pinned(&st, Some(&req.ready.intent.source))?;
    Ok(Json(
        st.mgr
            .retire_stopped_move_source(req.ready, req.published)
            .await?,
    ))
}
