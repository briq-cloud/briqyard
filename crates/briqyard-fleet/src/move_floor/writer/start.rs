use super::*;
use crate::{err, Link, Refusal};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use briqyard_api as api;
use briqyard_api::move_writer::{
    DestinationBoot, DestinationBootOutcome, DiskProof, TargetReady, HOST_PREFIX,
    START_CLAIM_HEADER, START_OUTCOME_HEADER, STREAM_KEY_HEADER,
};
use serde::{Deserialize, Serialize};

const MAX_RPC: usize = 2 << 20;
const TRANSFER_BOUND: std::time::Duration = std::time::Duration::from_secs(20 * 60 + 30);

#[derive(Deserialize)]
struct SourceManifestHead {
    intent: Intent,
    source_key_id: String,
    disks: Vec<DiskProof>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Advance {
    Commit(Box<TargetReady>),
    Abort(Box<Intent>),
}

pub(crate) async fn maybe_start(
    st: &std::sync::Arc<AppState>,
    machine: &str,
    headers: &HeaderMap,
) -> std::result::Result<Option<Response>, Refusal> {
    let Some(claim) = headers.get(START_CLAIM_HEADER) else {
        return Ok(None);
    };
    let claim = claim
        .to_str()
        .ok()
        .filter(|claim| api::valid_id(claim))
        .ok_or_else(|| {
            err(
                StatusCode::BAD_REQUEST,
                "invalid",
                "invalid relocation start claim",
            )
        })?;
    if !api::valid_id(machine) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid",
            "invalid machine id",
        ));
    }
    if !st.cfg.stopped_move_writer
        && st.cfg.stopped_move_floor_epoch.is_none()
        && st.reg.lock().unwrap().fenced_moves.get(machine).is_none()
    {
        return Ok(None);
    }
    let version = headers
        .get(header::IF_MATCH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim_matches('"').parse::<u64>().ok())
        .filter(|version| *version != 0);
    let caller_digest = digest(&("relocation-v1", machine, claim)).map_err(unresolved)?;
    let machine = machine.to_owned();
    let st = st.clone();
    tokio::spawn(async move {
        let _turn = match st.stopped_move_turn.try_lock() {
            Ok(turn) => turn,
            Err(_) if st.reg.lock().unwrap().fenced_moves.get(&machine).is_some() => {
                st.stopped_move_turn.lock().await
            }
            Err(_) => anyhow::bail!("another stopped move is in progress"),
        };
        run(&st, &machine, version, caller_digest).await
    })
    .await
    .map_err(|error| unresolved(error.into()))?
    .map_err(unresolved)
}

fn unresolved(error: anyhow::Error) -> Refusal {
    tracing::warn!(error = %error, "stopped-move start remains unresolved");
    err(
        StatusCode::SERVICE_UNAVAILABLE,
        "move_unresolved",
        "stopped move has not settled",
    )
}

async fn run(
    st: &AppState,
    machine: &str,
    version: Option<u64>,
    caller_digest: String,
) -> Result<Option<Response>> {
    let (existing, decision) = {
        let reg = st.reg.lock().unwrap();
        (
            reg.fenced_moves.get(machine).cloned(),
            reg.stopped_move_decisions.get(machine).cloned(),
        )
    };
    let Some(epoch) = st.cfg.stopped_move_floor_epoch.as_deref() else {
        anyhow::ensure!(existing.is_none(), "stopped-move epoch is not configured");
        return Ok(None);
    };
    let backup = st
        .backup
        .as_ref()
        .context("stopped moves require registry backup")?;
    let store = backup.floor_store();
    let claim_path = format!("fleet/stopped-move-writer-claims/{epoch}/{machine}.json");
    let claim: Option<Intent> = read_object(store, &claim_path).await?;
    let intent = if let Some(intent) = claim {
        anyhow::ensure!(
            intent.identity.machine == machine
                && existing
                    .as_ref()
                    .is_none_or(|entry| entry.identity == intent.identity),
            "stopped move does not match its original claim"
        );
        if intent.caller_digest != caller_digest {
            if existing.as_ref().is_some_and(|entry| {
                matches!(entry.phase, FleetPhase::Published | FleetPhase::Aborted)
            }) && decision.as_ref().is_some_and(NormalDecision::verified)
            {
                return Ok(None);
            }
            anyhow::bail!("stopped move belongs to another start claim");
        }
        intent
    } else {
        if existing
            .as_ref()
            .is_some_and(|entry| matches!(entry.phase, FleetPhase::Published | FleetPhase::Aborted))
        {
            return Ok(None);
        }
        anyhow::ensure!(existing.is_none(), "missing original stopped-move claim");
        if !st.cfg.stopped_move_writer {
            return Ok(None);
        }
        let Some(version) = version else {
            return Ok(None);
        };
        let Some((intent, offer)) = new_intent(st, epoch, machine, version, caller_digest).await?
        else {
            return Ok(None);
        };
        save_object(store, &offer_path(&intent)?, &offer).await?;
        intent
    };
    if existing.is_none()
        || (existing
            .as_ref()
            .is_some_and(|entry| entry.phase == FleetPhase::Preparing)
            && decision.is_none()
            && st.verify_stopped_move_claim(&intent).await.is_err())
    {
        st.prepare_stopped_move_intent(&intent).await?;
    }
    st.verify_stopped_move_claim(&intent).await?;
    let mut phase = st
        .reg
        .lock()
        .unwrap()
        .fenced_moves
        .get(machine)
        .map(|entry| entry.phase)
        .context("stopped move disappeared")?;
    if phase == FleetPhase::Lost {
        return Ok(Some(
            err(
                StatusCode::GONE,
                "move_lost",
                "stopped machine was lost with its host",
            )
            .into_response(),
        ));
    }
    if let Some(decision) = decision.as_ref().filter(|decision| !decision.verified()) {
        let [source, target] = decision.host_receipts();
        phase = st.settle_stopped_move(&intent, source, target).await?.phase;
    }
    if phase == FleetPhase::Aborted {
        return Ok(Some(aborted()));
    }
    let base = job_path(&intent);
    let advance_path = format!("{base}/advance.json");
    let advance: Option<Advance> = read_object(store, &advance_path).await?;
    let ready = match advance {
        Some(Advance::Commit(ready)) => {
            anyhow::ensure!(
                ready.intent == intent,
                "target-ready receipt names another stopped move"
            );
            Some(*ready)
        }
        Some(Advance::Abort(abort)) => {
            anyhow::ensure!(
                *abort == intent && phase == FleetPhase::Preparing,
                "abort disagrees with stopped-move commit evidence"
            );
            let hosts = participants(&st.reg.lock().unwrap(), &intent)?;
            abort_precommit(st, &hosts, &intent).await?;
            return Ok(Some(aborted()));
        }
        None => None,
    };
    if phase == FleetPhase::Published {
        let (source, target, published) = {
            let reg = st.reg.lock().unwrap();
            let decision = reg
                .stopped_move_decisions
                .get(machine)
                .filter(|decision| decision.verified())
                .context("stopped move not verified")?;
            let [_, published] = decision.host_receipts();
            (
                member(&reg, &intent.identity.source, &intent.source),
                member(&reg, &intent.identity.target, &intent.target)?,
                published,
            )
        };
        let ready = ready.context("published stopped move has no target-ready receipt")?;
        if let Ok(source) = source {
            retire(st, &source, &ready, &published).await;
        }
        return start_destination(st, &target, &intent).await.map(Some);
    }
    let hosts = participants(&st.reg.lock().unwrap(), &intent)?;
    let [source, target] = &hosts;
    observe(st, &hosts, &intent).await?;
    let ready = if let Some(ready) = ready {
        ready
    } else {
        anyhow::ensure!(
            phase == FleetPhase::Preparing,
            "routed stopped move has no target-ready receipt"
        );
        let offer: serde_json::Value = read_object(store, &offer_path(&intent)?)
            .await?
            .context("missing original stopped-move offer")?;
        let Some(staged) = admit_participant(
            st,
            target,
            "/reserve",
            &serde_json::json!({ "intent": intent, "offer": offer }),
        )
        .await?
        else {
            save_object(
                store,
                &advance_path,
                &Advance::Abort(Box::new(intent.clone())),
            )
            .await?;
            abort_precommit(st, &hosts, &intent).await?;
            return Ok(Some(aborted()));
        };
        validate_receipt(&intent, &staged, &intent.target, HostPhase::TargetStaged)?;
        let Some(held) = admit_participant(st, source, "/hold", &intent).await? else {
            save_object(
                store,
                &advance_path,
                &Advance::Abort(Box::new(intent.clone())),
            )
            .await?;
            abort_precommit(st, &hosts, &intent).await?;
            return Ok(Some(aborted()));
        };
        validate_receipt(&intent, &held, &intent.source, HostPhase::SourceHeld)?;
        let manifest: serde_json::Value = post(st, source, "/snapshot", &intent).await?;
        let head: SourceManifestHead = serde_json::from_value(manifest.clone())?;
        anyhow::ensure!(
            head.intent == intent && matches!(head.disks.len(), 1..=2),
            "invalid stopped-move manifest"
        );
        empty_post(st, target, "/bind", &manifest).await?;
        for proof in &head.disks {
            stream_disk(st, &hosts, &intent, &head.source_key_id, proof).await?;
        }
        let ready: TargetReady = post(st, target, "/ready", &intent).await?;
        anyhow::ensure!(
            ready.intent == intent && Some(ready.stage_parent_guid) == staged.cleanup_parent_guid,
            "target-ready receipt does not match the reserved parent"
        );
        save_object(
            store,
            &advance_path,
            &Advance::Commit(Box::new(ready.clone())),
        )
        .await?;
        ready
    };
    anyhow::ensure!(
        ready.intent == intent,
        "target-ready receipt names another stopped move"
    );
    let fenced: HostMove = post(st, source, "/commit-source", &ready).await?;
    validate_receipt(&intent, &fenced, &intent.source, HostPhase::SourceFenced)?;
    let route = st.route_stopped_move(&intent, &fenced).await?;
    let published: HostMove = post(
        st,
        target,
        "/publish",
        &serde_json::json!({
            "ready": ready, "source": fenced, "route": route
        }),
    )
    .await?;
    validate_receipt(
        &intent,
        &published,
        &intent.target,
        HostPhase::TargetPublished,
    )?;
    st.settle_stopped_move(&intent, fenced, published.clone())
        .await?;
    retire(st, source, &ready, &published).await;
    start_destination(st, target, &intent).await.map(Some)
}

fn job_path(intent: &Intent) -> String {
    format!(
        "fleet/stopped-move-writer-jobs/{}/{}",
        intent.epoch, intent.identity.operation
    )
}

/// Named by the identity it was made for: until the claim is bound, a replay of the same
/// start may choose another target, or find the endpoints changed.
fn offer_path(intent: &Intent) -> Result<String> {
    Ok(format!(
        "{}/offer-{}.json",
        job_path(intent),
        digest(&intent.identity)?
    ))
}

fn aborted() -> Response {
    err(
        StatusCode::SERVICE_UNAVAILABLE,
        "capacity",
        "source still owns the stopped machine",
    )
    .into_response()
}

async fn abort_precommit(st: &AppState, hosts: &[HostRec; 2], intent: &Intent) -> Result<()> {
    let [source, target] = hosts;
    let target = post(st, target, "/abort-target", intent).await?;
    validate_receipt(intent, &target, &intent.target, HostPhase::TargetAborted)?;
    let source = post(st, source, "/abort-source", intent).await?;
    validate_receipt(intent, &source, &intent.source, HostPhase::SourceAborted)?;
    st.settle_stopped_move(intent, source, target).await?;
    Ok(())
}

async fn retire(st: &AppState, source: &HostRec, ready: &TargetReady, published: &HostMove) {
    if let Err(error) = post::<HostMove>(
        st,
        source,
        "/retire-source",
        &serde_json::json!({ "ready": ready, "published": published }),
    )
    .await
    {
        tracing::warn!(%error, operation = %ready.intent.identity.operation, "stopped-move source cleanup remains pending");
    }
}

async fn new_intent(
    st: &AppState,
    epoch: &str,
    machine: &str,
    version: u64,
    caller_digest: String,
) -> Result<Option<(Intent, serde_json::Value)>> {
    let (source, mut peers) = {
        let reg = st.reg.lock().unwrap();
        let Some(source) = reg.host_of_machine(machine).filter(|host| {
            host.state == "ready" && !host.region.is_empty() && !host.tls_fingerprint.is_empty()
        }) else {
            return Ok(None);
        };
        let peers = reg
            .hosts
            .values()
            .filter(|peer| {
                peer.id != source.id
                    && peer.region == source.region
                    && peer.state == "ready"
                    && !peer.tls_fingerprint.is_empty()
                    && !reg.peer_loss_pending(&peer.id)
            })
            .cloned()
            .collect::<Vec<_>>();
        (source.clone(), peers)
    };
    if peers.is_empty() {
        return Ok(None);
    }
    let primary = match capability(st, &source).await {
        Ok(primary) => primary,
        Err(_) => return Ok(None),
    };
    let response = request(
        st,
        &source,
        reqwest::Method::GET,
        &format!("/v1/machines/{machine}"),
        Link::Control,
    )?
    .timeout(RPC_BOUND)
    .send()
    .await?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let view: api::Machine = decode(response).await?;
    if view.id != machine || view.version != version || view.state != api::state::STOPPED {
        return Ok(None);
    }
    peers.sort_by_key(|peer| {
        (
            std::cmp::Reverse(peer.capacity.memory_mb.saturating_sub(peer.used.memory_mb)),
            peer.id.clone(),
        )
    });
    let mut endpoints: Vec<_> = view.endpoints.into_iter().map(|ep| ep.id).collect();
    endpoints.sort();
    for peer in peers {
        let Ok(target) = capability(st, &peer).await else {
            continue;
        };
        // A host that already has the namespace can neither take the move nor abort it.
        if !lacks_namespace(st, &peer, &view.namespace).await {
            continue;
        }
        let identity = MoveIdentity {
            operation: format!("mv_{}", &caller_digest[..32]),
            machine: machine.into(),
            namespace: view.namespace,
            stopped_version: version,
            source: source.id.clone(),
            target: peer.id,
            endpoints,
        };
        let Ok(offer) = post::<serde_json::Value>(st, &source, "/offer", &identity).await else {
            return Ok(None);
        };
        return Ok(Some((
            Intent {
                epoch: epoch.into(),
                caller_digest,
                identity,
                source: primary,
                target,
            },
            offer,
        )));
    }
    Ok(None)
}

async fn lacks_namespace(st: &AppState, host: &HostRec, namespace: &str) -> bool {
    let Ok(get) = request(
        st,
        host,
        reqwest::Method::GET,
        &format!("/v1/namespaces/{namespace}"),
        Link::Control,
    ) else {
        return false;
    };
    get.timeout(RPC_BOUND)
        .send()
        .await
        .is_ok_and(|response| response.status() == StatusCode::NOT_FOUND)
}

async fn capability(st: &AppState, host: &HostRec) -> Result<Participant> {
    let response = request(
        st,
        host,
        reqwest::Method::GET,
        &format!("{HOST_PREFIX}/capability"),
        Link::Control,
    )?
    .timeout(RPC_BOUND)
    .send()
    .await?;
    let value: serde_json::Value = decode(response).await?;
    anyhow::ensure!(
        value["writer"] == 1,
        "daemon does not support stopped-move writing"
    );
    let daemon = value["host_id"]
        .as_str()
        .filter(|value| api::valid_id(value))
        .context("missing stopped-move daemon identity")?;
    Ok(Participant {
        daemon: daemon.into(),
        url: host.url.clone(),
        registration: api::move_reader::HostLossPredecessor {
            tls_fingerprint: host.tls_fingerprint.clone(),
            enrollment_id: host.enrollment.as_ref().map(|value| value.id().to_owned()),
        },
    })
}

async fn stream_disk(
    st: &AppState,
    hosts: &[HostRec; 2],
    intent: &Intent,
    key_id: &str,
    proof: &DiskProof,
) -> Result<()> {
    let [source, target] = hosts;
    anyhow::ensure!(
        proof.stream_limit().is_some(),
        "stopped-move disk exceeds the release bound"
    );
    let key = {
        let reg = st.reg.lock().unwrap();
        recheck(&reg, hosts, intent)?;
        let key = reg
            .hosts
            .get(&source.id)
            .map(|host| host.pool_key.clone())
            .context("stopped-move source key is unavailable")?;
        anyhow::ensure!(
            api::poolkey::id(key.expose()).as_deref() == Some(key_id),
            "stopped-move key does not match the source manifest"
        );
        key
    };
    let mut grant = HeaderValue::from_str(key.expose())?;
    grant.set_sensitive(true);
    let origin = request(
        st,
        source,
        reqwest::Method::POST,
        &format!("{HOST_PREFIX}/send"),
        Link::Stream,
    )?
    .json(&serde_json::json!({ "intent": intent, "proof": proof }))
    .timeout(TRANSFER_BOUND)
    .send()
    .await?;
    anyhow::ensure!(
        origin.status().is_success(),
        "stopped-move source stream unavailable"
    );
    let destination = format!(
        "{HOST_PREFIX}/receive/{}/{}/{}",
        intent.identity.machine,
        intent.identity.operation,
        proof.role.name()
    );
    let response = request(st, target, reqwest::Method::PUT, &destination, Link::Stream)?
        .header(STREAM_KEY_HEADER, grant)
        .body(reqwest::Body::wrap_stream(origin.bytes_stream()))
        .timeout(TRANSFER_BOUND)
        .send()
        .await?;
    anyhow::ensure!(
        response.status() == StatusCode::NO_CONTENT,
        "stopped-move target did not accept the disk"
    );
    Ok(())
}

async fn start_destination(st: &AppState, target: &HostRec, intent: &Intent) -> Result<Response> {
    let response = request(
        st,
        target,
        reqwest::Method::POST,
        &format!("{HOST_PREFIX}/start-destination"),
        Link::Control,
    )?
    .json(intent)
    .timeout(TRANSFER_BOUND)
    .send()
    .await?;
    let reply: DestinationBoot = decode(response).await?;
    let machine = reply.machine;
    anyhow::ensure!(
        reply.intent == *intent
            && machine.id == intent.identity.machine
            && machine.namespace == intent.identity.namespace
            && !machine.suspended,
        "relocated cold boot does not match the original claim"
    );
    let outcome = match reply.outcome {
        DestinationBootOutcome::RelocatedColdBoot => {
            anyhow::ensure!(
                machine.state == api::state::RUNNING && machine.started_at.is_some(),
                "relocated cold boot has no matching run"
            );
            "relocated_cold_boot"
        }
        DestinationBootOutcome::RelocatedBootFailed => {
            anyhow::ensure!(
                matches!(
                    machine.state.as_str(),
                    api::state::STOPPED | api::state::ERROR
                ) && machine.started_at.is_none(),
                "relocated boot failure does not match the stopped destination"
            );
            "relocated_boot_failed"
        }
    };
    Ok((
        [
            (START_OUTCOME_HEADER, HeaderValue::from_static(outcome)),
            (
                "x-briqyard-host",
                HeaderValue::from_str(&intent.identity.target)?,
            ),
            (
                "x-briqyard-previous-host",
                HeaderValue::from_str(&intent.identity.source)?,
            ),
        ],
        Json(machine),
    )
        .into_response())
}

fn validate_receipt(
    intent: &Intent,
    receipt: &HostMove,
    actor: &Participant,
    phase: HostPhase,
) -> Result<()> {
    anyhow::ensure!(
        receipt.identity == intent.identity
            && receipt.daemon == actor.daemon
            && receipt.phase == phase,
        "stopped-move participant returned a mismatched receipt"
    );
    Ok(())
}

pub(super) fn request(
    _st: &AppState,
    host: &HostRec,
    method: reqwest::Method,
    path: &str,
    link: Link,
) -> Result<reqwest::RequestBuilder> {
    anyhow::ensure!(
        !host.token.is_empty()
            && !host.tls_fingerprint.is_empty()
            && host.url.starts_with("https://"),
        "stopped-move connection must be pinned HTTPS"
    );
    Ok(link
        .builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .retry(reqwest::retry::never())
        .use_preconfigured_tls(api::tls::pinned_client(&host.tls_fingerprint))
        .https_only(true)
        .build()?
        .request(method, format!("{}{path}", host.url.trim_end_matches('/')))
        .bearer_auth(&host.token))
}

async fn post<T: serde::de::DeserializeOwned>(
    st: &AppState,
    host: &HostRec,
    route: &str,
    body: &impl serde::Serialize,
) -> Result<T> {
    let response = request(
        st,
        host,
        reqwest::Method::POST,
        &format!("{HOST_PREFIX}{route}"),
        Link::Control,
    )?
    .json(body)
    .timeout(RPC_BOUND)
    .send()
    .await?;
    decode(response).await
}

async fn admit_participant(
    st: &AppState,
    host: &HostRec,
    route: &str,
    body: &impl serde::Serialize,
) -> Result<Option<HostMove>> {
    #[derive(Deserialize)]
    struct Rejection {
        code: String,
    }
    let response = request(
        st,
        host,
        reqwest::Method::POST,
        &format!("{HOST_PREFIX}{route}"),
        Link::Control,
    )?
    .json(body)
    .timeout(RPC_BOUND)
    .send()
    .await?;
    let status = response.status();
    if status.is_success() {
        return decode(response).await.map(Some);
    }
    let rejection: Rejection = decode_body(response).await?;
    if matches!(
        (status, rejection.code.as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, "capacity") | (StatusCode::CONFLICT, "conflict")
    ) {
        return Ok(None);
    }
    anyhow::bail!("stopped-move admission did not settle: {status}")
}

async fn empty_post(
    st: &AppState,
    host: &HostRec,
    route: &str,
    body: &impl serde::Serialize,
) -> Result<()> {
    let response = request(
        st,
        host,
        reqwest::Method::POST,
        &format!("{HOST_PREFIX}{route}"),
        Link::Control,
    )?
    .json(body)
    .timeout(RPC_BOUND)
    .send()
    .await?;
    anyhow::ensure!(
        response.status() == StatusCode::NO_CONTENT,
        "stopped-move participant did not accept the manifest"
    );
    Ok(())
}

async fn decode<T: serde::de::DeserializeOwned>(response: reqwest::Response) -> Result<T> {
    anyhow::ensure!(
        response.status().is_success(),
        "stopped-move participant returned {}",
        response.status()
    );
    decode_body(response).await
}

async fn decode_body<T: serde::de::DeserializeOwned>(mut response: reqwest::Response) -> Result<T> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        anyhow::ensure!(
            chunk.len() <= MAX_RPC - body.len(),
            "stopped-move participant reply exceeds its bound"
        );
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).context("invalid stopped-move participant reply")
}

async fn read_object<T: serde::de::DeserializeOwned>(
    store: &ObjectStore,
    path: &str,
) -> Result<Option<T>> {
    let bytes = tokio::time::timeout(
        STORE_BOUND,
        store.get_bytes_if_present_bounded(path, MAX_RPC),
    )
    .await??;
    bytes
        .map(|bytes| {
            serde_json::from_slice(&bytes).context("invalid durable stopped-move working record")
        })
        .transpose()
}

async fn save_object(store: &ObjectStore, path: &str, value: &impl serde::Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    anyhow::ensure!(
        bytes.len() <= MAX_RPC,
        "stopped-move working record exceeds its bound"
    );
    tokio::time::timeout(STORE_BOUND, store.create_verified_bytes(path, &bytes)).await??;
    Ok(())
}
