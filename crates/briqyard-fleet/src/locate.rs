//! Finding the host of a machine or an endpoint by id.

use super::*;

/// What the fleet indexes to a host, and where a host is asked for one by id.
#[derive(Clone, Copy)]
pub(super) enum Indexed {
    Machine,
    Endpoint,
}

impl Indexed {
    pub(super) fn path(self, id: &str) -> String {
        match self {
            Indexed::Machine => format!("/v1/machines/{id}"),
            Indexed::Endpoint => format!("/v1/endpoints/{id}"),
        }
    }

    pub(super) fn index(
        self,
        reg: &mut Registry,
    ) -> &mut std::collections::HashMap<String, String> {
        match self {
            Indexed::Machine => &mut reg.machines,
            Indexed::Endpoint => &mut reg.endpoints,
        }
    }
}

/// Finds the host of a machine or an endpoint: from the index, else by asking every host.
pub(super) async fn locate(
    st: &AppState,
    what: Indexed,
    id: &str,
) -> Result<Option<HostRec>, Refusal> {
    let hosts = {
        let mut reg = st.reg.lock().unwrap();
        if let Some(owner) = crate::move_fence::routed(&reg, what, id)? {
            return Ok(Some(owner));
        }
        let known = what.index(&mut reg).get(id).cloned();
        if let Some(h) = known.and_then(|hid| reg.hosts.get(&hid)) {
            return Ok(Some(h.clone()));
        }
        reg.ready()
    };
    // A probe, not the caller's request: none of its headers (its `If-Match` is for the call).
    for h in hosts {
        let resp = forward(
            st,
            &h,
            Method::GET,
            &what.path(id),
            &HeaderMap::new(),
            Bytes::new(),
        )
        .await;
        if resp.status() == StatusCode::SERVICE_UNAVAILABLE {
            let (_, data) = read(resp).await;
            if serde_json::from_slice::<api::ApiError>(&data)
                .is_ok_and(|e| e.code == "move_unresolved")
            {
                return Err(err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "move_unresolved",
                    "a host reports stopped move custody without a fleet owner",
                ));
            }
            continue;
        }
        if !resp.status().is_success() {
            continue;
        }
        // What a vacated namespace left on a host that came back is not learned (ADR 0173).
        let (_, data) = read(resp).await;
        let mut reg = st.reg.lock().unwrap();
        // A move may have been recorded while the host answered: its owner decides, not the answer.
        if let Some(owner) = crate::move_fence::routed(&reg, what, id)? {
            return Ok(Some(owner));
        }
        let answered: serde_json::Value = serde_json::from_slice(&data).unwrap_or_default();
        if reg.vacated_value(&h.id, &answered) {
            continue;
        }
        what.index(&mut reg).insert(id.to_string(), h.id.clone());
        return Ok(Some(h));
    }
    Ok(None)
}

/// The backups of a machine id, from whichever host answers: the store is shared, and the
/// machine may be gone from every host.
pub(super) async fn list_backups(
    State(st): S,
    Path(params): Path<Vec<(String, String)>>,
    headers: HeaderMap,
) -> Response {
    let id = params
        .iter()
        .find(|(k, _)| k == "id")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let path = format!("/v1/machines/{id}/backups");
    let hosts: Vec<HostRec> = {
        let reg = st.reg.lock().unwrap();
        if let Err(refused) = crate::move_fence::guard(&reg, &[], &[&id], &[]) {
            return refused.into_response();
        }
        match reg.host_of_machine(&id) {
            Some(h) => vec![h.clone()],
            None => reg.ready(),
        }
    };
    let mut last = err(
        StatusCode::SERVICE_UNAVAILABLE,
        "no_host",
        "no host is ready",
    )
    .into_response();
    for h in hosts {
        if h.state == "down" {
            continue;
        }
        let resp = forward(&st, &h, Method::GET, &path, &headers, Bytes::new()).await;
        if resp.status().is_success() {
            return resp;
        }
        last = resp;
    }
    last
}

/// The host that holds the backups of a machine no host has (ADR 0045): the one whose
/// `/v1/backups?machine=` lists one of it, of `namespace` when given. Every host is asked at
/// once, a down one included, so a backup left on the host a namespace moved from is found; a
/// host that does not hold it answers from memory. With no host listing it, a host that
/// could not answer fails the search with its answer, since it may be the one. A host older
/// than the `machine` filter lists all it holds: what is not the machine's is not read.
pub(super) async fn holder(
    st: &AppState,
    id: &str,
    namespace: Option<&str>,
) -> Result<Option<HostRec>, Box<Response>> {
    if !api::valid_id(id) {
        return Ok(None);
    }
    let mut path = format!("/v1/backups?machine={id}");
    if let Some(t) = namespace.filter(|t| api::valid_id(t)) {
        path.push_str(&format!("&namespace={t}"));
    }
    let hosts = st.reg.lock().unwrap().listed();
    let asked = hosts.into_iter().map(|h| {
        let path = &path;
        async move {
            let resp = forward(st, &h, Method::GET, path, &HeaderMap::new(), Bytes::new()).await;
            if !resp.status().is_success() {
                return Err(Box::new(resp));
            }
            let (_, data) = read(resp).await;
            let backups: Vec<api::Backup> =
                serde_json::from_slice(&data).map_err(|e| Box::new(unreadable(&h, e)))?;
            Ok(backups.iter().any(|b| b.machine_id == id).then_some(h))
        }
    });
    let mut failed = None;
    for answer in futures::future::join_all(asked).await {
        match answer {
            Ok(Some(h)) => return Ok(Some(h)),
            Ok(None) => {}
            Err(resp) => failed = failed.or(Some(resp)),
        }
    }
    failed.map_or(Ok(None), Err)
}

/// A host's memory and disk asked of it now, as its heartbeat would report them (ADR 0044).
/// Not answering within five seconds is nothing but a suspect: the heartbeat comes.
pub(super) async fn refresh(st: &AppState, host: &HostRec) {
    if !refresh_within(st, host, std::time::Duration::from_secs(5), "read").await {
        st.reg.lock().unwrap().mark_suspect(&host.id, "read");
    }
}

/// `refresh`, giving the host `within` to answer. Whether it did, with any status: an answer
/// clears the host's suspicion, `cause` being what is counted (ADR 0169). Not answering is for
/// the caller to judge, since a bound that is short for a far host is no proof it is gone.
pub(crate) async fn refresh_within(
    st: &AppState,
    host: &HostRec,
    within: std::time::Duration,
    cause: &'static str,
) -> bool {
    let asked = Utc::now();
    let read = read_json::<api::Status>(st, host, "/v1/status");
    let Ok(Read::Answered(status)) = tokio::time::timeout(within, read).await else {
        return false;
    };
    crate::move_fence::latch_host_custody(
        st,
        host,
        status.as_ref().and_then(|s| s.stopped_move_custody),
    )
    .await;
    let mut reg = st.reg.lock().unwrap();
    if let Some(s) = status {
        let current = reg.hosts.get_mut(&host.id).and_then(|h| {
            let reported = h.report(s.used, s.disk_free_mb, s.counted, asked);
            (reported == crate::registry::Reported::Taken).then_some(h)
        });
        if let Some(h) = current {
            h.egress_siblings_v1 = s.egress_siblings_v1;
            h.named_memory_fork_v1 = s.named_memory_fork_v1;
            h.volume_lineage_v1 = s.volume_lineage_v1;
            h.named_memory_profiles = s.named_memory_profiles;
            h.boots_at_once = s.boots_at_once;
            h.boot_queue = s.boot_queue;
            h.cpu = s.cpu;
            h.memory_policy = s.memory_policy;
        }
    }
    reg.mark_heard(&host.id, cause);
    true
}

pub(super) async fn by_machine(
    State(st): S,
    Path(params): Path<Vec<(String, String)>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Refusal> {
    let id = params
        .iter()
        .find(|(k, _)| k == "id")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let own = format!("/v1/machines/{id}");
    let relocation_start = method == Method::POST
        && uri.path() == format!("{own}/start")
        && headers.contains_key(api::move_writer::START_CLAIM_HEADER);
    if relocation_start {
        if let Some(result) = crate::move_floor::maybe_start(&st, &id, &headers).await? {
            return Ok(result);
        }
    }
    let is_delete = method == Method::DELETE && uri.path() == own;
    // A destroyed machine is its backups alone (ADR 0023): reached on the host that holds
    // them, which a moved namespace left (ADR 0045).
    let host = match locate(&st, Indexed::Machine, &id).await? {
        Some(h) => h,
        None if uri
            .path()
            .starts_with(&format!("/v1/machines/{id}/backups/")) =>
        {
            match holder(&st, &id, query_namespace(&uri).as_deref()).await {
                Ok(Some(h)) => h,
                Ok(None) => {
                    return Err(err(StatusCode::NOT_FOUND, "not_found", "machine not found"))
                }
                Err(answer) => return Ok(*answer),
            }
        }
        None if is_delete => {
            // Discovery cannot prove absence on a host that failed to answer. An explicit
            // namespace hint reaches only its registered owner, even when it is down.
            let namespace = query_namespace(&uri);
            if namespace.as_deref().is_some_and(|ns| !api::valid_id(ns)) {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    "invalid namespace hint",
                ));
            }
            let reg = st.reg.lock().unwrap();
            if let Some(ns) = namespace.as_deref() {
                crate::move_fence::guard(&reg, &[ns], &[&id], &[])?;
            }
            let host_id = namespace
                .as_deref()
                .and_then(|ns| reg.namespaces.get(ns))
                .ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "machine not found"))?;
            reg.hosts.get(host_id).cloned().ok_or_else(|| {
                err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "host_unreachable",
                    format!("namespace owner {host_id} is not registered"),
                )
            })?
        }
        None => return Err(err(StatusCode::NOT_FOUND, "not_found", "machine not found")),
    };
    let path = uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    // What the call is, by its path alone: a query (`?namespace=`) changes nothing of it.
    if method == Method::POST && uri.path() == format!("{own}/move") {
        return moves::move_machine(&st, host, &id, &headers, body).await;
    }
    if method == Method::PATCH && uri.path() == own {
        if let Ok(req) = serde_json::from_slice::<api::UpdateMachineRequest>(&body) {
            if req
                .spec
                .size
                .as_ref()
                .is_some_and(|size| size.cpu_millis.is_some())
                && st
                    .reg
                    .lock()
                    .unwrap()
                    .hosts
                    .get(&host.id)
                    .is_some_and(|h| h.capacity.cpu_millis.is_none())
            {
                return Err(err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "capacity",
                    "host must be upgraded to report and enforce CPU millis",
                ));
            }
        }
    }
    let plain_get = method == Method::GET && uri.path() == own;
    let adds_endpoint = method == Method::POST && uri.path() == format!("{own}/endpoints");
    // A logs follow (ADR 0025) is streamed through, as a watch is.
    let follows = method == Method::GET
        && uri.path() == format!("{own}/logs")
        && uri
            .query()
            .is_some_and(|q| q.split('&').any(|kv| kv == "follow=true"));
    if follows {
        return Ok(forward_watch(&st, &host, &path, &headers).await);
    }
    let mut resp = forward(&st, &host, method, &path, &headers, body).await;
    crate::move_fence::check_forwarded(&st.reg.lock().unwrap(), Indexed::Machine, &id, &host)?;
    if !resp.status().is_success() {
        return Ok(resp);
    }
    if is_delete {
        {
            let mut reg = st.reg.lock().unwrap();
            crate::move_fence::check_forwarded(&reg, Indexed::Machine, &id, &host)?;
            reg.machines.remove(&id);
        }
        st.save_after_host().await;
        // What the machine held is free now, not at the host's next heartbeat (ADR 0044).
        refresh(&st, &host).await;
    }
    if plain_get {
        let (parts, data) = read(resp).await;
        return Ok(Response::from_parts(
            parts,
            Body::from(with_host(data, &host.id)),
        ));
    }
    if adds_endpoint {
        let (parts, data) = read(resp).await;
        if let Ok(e) = serde_json::from_slice::<api::Endpoint>(&data) {
            {
                let mut reg = st.reg.lock().unwrap();
                crate::move_fence::check_forwarded(&reg, Indexed::Machine, &id, &host)?;
                reg.endpoints.insert(e.id, host.id.clone());
            }
            st.save_after_host().await;
        }
        return Ok(Response::from_parts(parts, Body::from(data)));
    }
    if relocation_start {
        resp.headers_mut().insert(
            api::move_writer::START_OUTCOME_HEADER,
            axum::http::HeaderValue::from_static("ordinary_start"),
        );
    }
    Ok(resp)
}

pub(super) async fn by_endpoint(
    State(st): S,
    Path(id): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Refusal> {
    let host = locate(&st, Indexed::Endpoint, &id).await?.ok_or_else(|| {
        err(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("endpoint {id} not found"),
        )
    })?;
    let path = uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    let is_delete = method == Method::DELETE;
    let resp = forward(&st, &host, method, &path, &headers, body).await;
    let deleted = is_delete && resp.status().is_success();
    {
        let mut reg = st.reg.lock().unwrap();
        crate::move_fence::check_forwarded(&reg, Indexed::Endpoint, &id, &host)?;
        if deleted {
            reg.endpoints.remove(&id);
        }
    }
    if deleted {
        st.save_after_host().await;
    }
    Ok(resp)
}

/// A lineage is a host resource, never indexed: the caller names its host on every call.
pub(super) async fn by_lineage(
    State(st): S,
    Path(id): Path<String>,
    method: Method,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    if !api::valid_id(&id) {
        return err(StatusCode::BAD_REQUEST, "invalid", "invalid lineage id").into_response();
    }
    let host = uri
        .query()
        .and_then(|query| query.split('&').find_map(|part| part.strip_prefix("host=")));
    let Some(host) = host.and_then(|id| st.reg.lock().unwrap().hosts.get(id).cloned()) else {
        return err(
            StatusCode::BAD_REQUEST,
            "invalid",
            "lineage calls require a known host",
        )
        .into_response();
    };
    let path = match uri.query() {
        Some(query) => format!("/v1/lineages/{id}?{query}"),
        None => format!("/v1/lineages/{id}?host={}", host.id),
    };
    forward(&st, &host, method, &path, &headers, body).await
}
