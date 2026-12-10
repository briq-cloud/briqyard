//! A fresh namespace on a host the fleet cannot reach (ADR 0173): the probe that reads every
//! host once a second, the vacate that takes the namespace from a host proven unreachable, and
//! the reclaim that cleans that host when it answers again.

use super::*;
use registry::{Vacatable, VacateRefusal};

/// What a namespace placed on a host it was vacated from answers: nothing puts it back.
pub(super) fn refuse_vacated(reg: &Registry, namespace: &str, host: &str) -> Result<(), Refusal> {
    match reg.vacated_on(namespace, host) {
        true => Err(err(
            StatusCode::CONFLICT,
            "vacated",
            format!("namespace {namespace} was vacated from host {host}: it is not placed there again until the host is cleaned"),
        )),
        false => Ok(()),
    }
}

/// A read of a namespace on the host it was vacated from: 410, the host is not asked.
pub(super) fn refuse_vacated_read(namespace: &str, host: &str) -> Refusal {
    err(
        StatusCode::GONE,
        "vacated",
        format!("namespace {namespace} was vacated from host {host}"),
    )
}

/// Reads every host the fleet forwards to, every `placement.probe_ms`, bounded by
/// `placement.suspect_read_ms`. A read still in flight is not started again.
pub(super) async fn run(st: Arc<AppState>) {
    let every = st.cfg.placement.probe_ms;
    if every == 0 {
        return;
    }
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(every));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        probe_hosts(&st);
    }
}

/// Starts the read of each host whose last one is over.
pub(super) fn probe_hosts(st: &Arc<AppState>) {
    let due: Vec<HostRec> = {
        let mut reg = st.reg.lock().unwrap();
        let hosts = reg.ready();
        hosts
            .into_iter()
            .filter(|h| reg.probing.insert(h.id.clone()))
            .collect()
    };
    for host in due {
        tokio::spawn(probe(st.clone(), host));
    }
}

async fn probe(st: Arc<AppState>, host: HostRec) {
    let within = std::time::Duration::from_millis(st.cfg.placement.suspect_read_ms);
    // The read of the same host in the next second is this one's.
    st.busy_reads
        .lock()
        .unwrap()
        .insert(host.id.clone(), std::time::Instant::now());
    let answered = crate::locate::refresh_within(&st, &host, within, "probe").await;
    let owed = {
        let mut reg = st.reg.lock().unwrap();
        reg.probing.remove(&host.id);
        *reg.probes
            .entry(if answered { "answered" } else { "failed" })
            .or_default() += 1;
        if !answered {
            reg.mark_suspect(&host.id, "probe");
        }
        match answered {
            true => reg.unreclaimed(&host.id),
            false => Vec::new(),
        }
    };
    for namespace in owed {
        let due = st
            .reg
            .lock()
            .unwrap()
            .may_reclaim(&namespace, RECLAIM_EVERY);
        if due {
            tokio::spawn(reclaim(st.clone(), host.clone(), namespace));
        }
    }
}

/// How long after a reclaim started another may.
const RECLAIM_EVERY: std::time::Duration = std::time::Duration::from_secs(10);
/// The most a reclaim is given.
const RECLAIM_BOUND: std::time::Duration = std::time::Duration::from_secs(120);

/// Deletes what the host holds of a namespace vacated from it: its machines, then the namespace.
/// Run once the fleet got an answer from the host itself, not a heartbeat (which can arrive
/// under a one-way cut). The tombstone stays until a report from the host omits the namespace.
async fn reclaim(st: Arc<AppState>, host: HostRec, namespace: String) {
    let done = tokio::time::timeout(RECLAIM_BOUND, clean(&st, &host, &namespace)).await;
    match done {
        Ok(Ok(())) => {
            st.reg
                .lock()
                .unwrap()
                .reclaimed(&namespace, &host.id, Utc::now());
            st.save_after_host().await;
            tracing::info!(namespace, host = host.id, "vacated namespace cleaned");
        }
        Ok(Err(why)) => {
            tracing::warn!(namespace, host = host.id, why, "clean a vacated namespace")
        }
        Err(_) => tracing::warn!(
            namespace,
            host = host.id,
            "clean a vacated namespace: timed out"
        ),
    }
}

async fn clean(st: &AppState, host: &HostRec, namespace: &str) -> Result<(), String> {
    let none = HeaderMap::new();
    let listed = forward(
        st,
        host,
        Method::GET,
        &format!("/v1/machines?namespace={namespace}"),
        &none,
        Bytes::new(),
    )
    .await;
    let (parts, data) = read(listed).await;
    if !parts.status.is_success() {
        return Err(format!("list its machines: {}", parts.status));
    }
    let machines: Vec<serde_json::Value> =
        serde_json::from_slice(&data).map_err(|e| format!("list its machines: {e}"))?;
    for id in machines.iter().filter_map(|m| m["id"].as_str()) {
        if !api::valid_id(id) {
            continue;
        }
        let path = format!("/v1/machines/{id}");
        let resp = forward(st, host, Method::DELETE, &path, &none, Bytes::new()).await;
        if !resp.status().is_success() && resp.status() != StatusCode::NOT_FOUND {
            return Err(format!("delete machine {id}: {}", resp.status()));
        }
    }
    let path = format!("/v1/namespaces/{namespace}");
    let resp = forward(st, host, Method::DELETE, &path, &none, Bytes::new()).await;
    match resp.status() {
        s if s.is_success() || s == StatusCode::NOT_FOUND => Ok(()),
        s => Err(format!("delete the namespace: {s}")),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct VacateRequest {
    host: String,
}

fn vacated_answer(host: &str) -> Response {
    Json(serde_json::json!({ "vacated": true, "host": host })).into_response()
}

fn refuse(code: &'static str, why: String) -> Refusal {
    err(StatusCode::CONFLICT, code, why)
}

/// `POST /v1/namespaces/{id}/vacate`: takes a namespace whose first create was sent to a host the
/// fleet cannot reach off that host, so it can be placed again. Nothing changes unless every
/// condition of ADR 0173 holds.
pub(super) async fn vacate_namespace(
    State(st): S,
    Path(id): Path<String>,
    Json(req): Json<VacateRequest>,
) -> Result<Response, Refusal> {
    if !api::valid_id(&id) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid",
            "namespace must be a-z, 0-9, _ or -, at most 64 characters",
        ));
    }
    let host = req.host;
    let window = st.policy.vacate_window;
    let found = {
        let reg = st.reg.lock().unwrap();
        check(&reg, &id, &host, window)?
    };
    if found == Vacatable::Done {
        return Ok(vacated_answer(&host));
    }
    let record = st
        .reg
        .lock()
        .unwrap()
        .hosts
        .get(&host)
        .cloned()
        .ok_or_else(|| refuse("not_vacatable", format!("host {host} is not known")))?;
    if !record.suspect {
        return Err(refuse(
            "host_reachable",
            format!("host {host} is not a suspect: no read of it or call to it failed lately"),
        ));
    }
    let bound = std::time::Duration::from_millis(st.cfg.placement.vacate_connect_ms);
    if let Err(why) = unreachable_by_connect(&record.url, bound).await {
        return Err(refuse("host_reachable", format!("host {host}: {why}")));
    }
    {
        let mut reg = st.reg.lock().unwrap();
        // The proof took time: the namespace and the host are checked again.
        if check(&reg, &id, &host, window)? == Vacatable::Done {
            drop(reg);
            return Ok(vacated_answer(&host));
        }
        if !reg.hosts.get(&host).is_some_and(|h| h.suspect) {
            return Err(refuse(
                "host_reachable",
                format!("host {host} answered while it was being proven unreachable"),
            ));
        }
        reg.vacate(&id, &host, Utc::now());
    }
    st.save().await.map_err(registry_error)?;
    Ok(vacated_answer(&host))
}

fn check(
    reg: &Registry,
    namespace: &str,
    host: &str,
    window: Duration,
) -> Result<Vacatable, Refusal> {
    reg.vacatable(namespace, host, Utc::now(), window)
        .map_err(|why| match why {
            VacateRefusal::NotVacatable => refuse(
                "not_vacatable",
                format!("namespace {namespace} is not a first create on host {host} that nothing else touched"),
            ),
            VacateRefusal::VacatedElsewhere => refuse(
                "vacated_elsewhere",
                format!("namespace {namespace} was vacated from another host and that host is not cleaned yet"),
            ),
        })
}

/// A new TCP connection to `url` that fails now: refused, unreachable, or no SYN-ACK within
/// `bound`. A kernel's verdict that does not depend on the host's load; a slow or unanswered
/// read is not proof (`locate::refresh`). Any other failure (a name that does not resolve, a
/// URL without a port) proves nothing.
pub(super) async fn unreachable_by_connect(
    url: &str,
    bound: std::time::Duration,
) -> Result<(), String> {
    use std::io::ErrorKind::*;
    let target = reqwest::Url::parse(url)
        .ok()
        .and_then(|u| {
            Some((
                u.host_str()?.trim_matches(['[', ']']).to_string(),
                u.port_or_known_default()?,
            ))
        })
        .ok_or_else(|| format!("{url}: no address to connect to"))?;
    match tokio::time::timeout(bound, tokio::net::TcpStream::connect(target)).await {
        Err(_) => Ok(()),
        Ok(Ok(_)) => Err("accepts a new connection".into()),
        Ok(Err(e))
            if matches!(
                e.kind(),
                ConnectionRefused
                    | HostUnreachable
                    | NetworkUnreachable
                    | TimedOut
                    | ConnectionReset
                    | ConnectionAborted
            ) =>
        {
            Ok(())
        }
        Ok(Err(e)) => Err(format!(
            "a new connection failed, which proves nothing: {e}"
        )),
    }
}

/// A machine id of a vacated namespace answers 410, never a 404 that reads as "gone for good".
pub(super) async fn gone(State(st): S, req: Request, next: axum::middleware::Next) -> Response {
    let machine = req
        .uri()
        .path()
        .strip_prefix("/v1/machines/")
        .and_then(|rest| rest.split('/').next())
        .filter(|id| !id.is_empty());
    if let Some(id) = machine {
        let vacated = st
            .reg
            .lock()
            .unwrap()
            .vacated_machine(id)
            .map(str::to_string);
        if let Some(namespace) = vacated {
            return err(
                StatusCode::GONE,
                "vacated",
                format!("machine {id} belonged to namespace {namespace}, vacated from a host the fleet could not reach"),
            )
            .into_response();
        }
    }
    next.run(req).await
}
