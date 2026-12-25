//! The lists answered from every host: machines, endpoints, backups, usage, top, events.

use super::*;

/// The `namespace` of a query.
pub(super) fn query_namespace(uri: &Uri) -> Option<String> {
    uri.query().and_then(namespace_param)
}

/// The `namespace` of a query string; `tenant`, its former name, is read the same.
pub(super) fn namespace_param(q: &str) -> Option<String> {
    let mut url = reqwest::Url::parse("http://localhost").expect("static URL");
    url.set_query(Some(q));
    url.query_pairs()
        .filter(|(k, _)| k == "namespace" || k == "tenant")
        .last()
        .map(|(_, v)| v.into_owned())
}

/// Whether a query opts in to a partial listing, `partial=true` (ADR 0114).
pub(super) fn partial_param(q: &str) -> bool {
    q.split('&').any(|kv| kv == "partial=true")
}

/// The header of a partial listing: the hosts that did not answer, `h_a,h_b`.
pub(super) const UNANSWERED_HOSTS: &str = "x-briqyard-unanswered-hosts";

/// Lists machines. A listing is the truth for whoever reads it (the control plane marks a
/// machine missing from it as gone), so by default it is never partial: a namespace's listing
/// asks the namespace's host alone, and a host that is down or does not answer fails the whole
/// listing. With `partial=true` a host that is down, does not answer within `LIST_TIMEOUT`,
/// answers 5xx, 401, 403 or 404 (its own token or setup) or answers unreadably is skipped and
/// named in `x-briqyard-unanswered-hosts`; any other 4xx is the caller's and fails it
/// (ADR 0114).
pub(super) async fn list_machines(State(st): S, headers: HeaderMap, uri: Uri) -> Response {
    let partial = uri.query().is_some_and(partial_param);
    let mut unanswered;
    let namespace = query_namespace(&uri);
    let hosts: Vec<HostRec> = {
        let reg = st.reg.lock().unwrap();
        match crate::move_fence::listing(&reg, namespace.as_deref(), partial) {
            Ok(held) => unanswered = held,
            Err(refused) => return refused.into_response(),
        }
        match namespace.as_deref().and_then(|t| reg.host_of_namespace(t)) {
            Some(h) => vec![h.clone()],
            None => reg
                .listed()
                .into_iter()
                .filter(|h| !reg.left_out(&h.id, namespace.as_deref()))
                .collect(),
        }
    };
    let mut all: Vec<serde_json::Value> = Vec::new();
    let path = match uri.query() {
        Some(q) => format!("/v1/machines?{q}"),
        None => "/v1/machines".into(),
    };
    for h in hosts {
        let asked = forward(&st, &h, Method::GET, &path, &headers, Bytes::new());
        let resp = if partial {
            // A host that holds the connection must not hold the listing for the forward
            // timeout: it is unanswered, like one that is down.
            match tokio::time::timeout(st.list_timeout, asked).await {
                Ok(resp) => resp,
                Err(_) => {
                    unanswered.push(h.id.clone());
                    continue;
                }
            }
        } else {
            asked.await
        };
        if partial && host_side_failure(resp.status()) {
            unanswered.push(h.id.clone());
            continue;
        }
        if !resp.status().is_success() {
            return resp;
        }
        let (_, data) = read(resp).await;
        match serde_json::from_slice::<Vec<serde_json::Value>>(&data) {
            Ok(ms) => all.extend(ms.into_iter().map(|mut m| {
                m["host"] = serde_json::Value::String(h.id.clone());
                m
            })),
            Err(_) if partial => {
                if !unanswered.contains(&h.id) {
                    unanswered.push(h.id.clone())
                }
            }
            Err(e) => return unreadable(&h, e),
        }
    }
    {
        let mut reg = st.reg.lock().unwrap();
        match crate::move_fence::listing(&reg, namespace.as_deref(), partial) {
            Ok(held) => unanswered.extend(held),
            Err(refused) => return refused.into_response(),
        }
        all.retain(|m| {
            let host = m["host"].as_str().expect("host set by fleet");
            let namespace = m["namespace"].as_str().unwrap_or("");
            let id = m["id"].as_str();
            if reg.vacated_value(host, m) || reg.hidden_report(host, namespace, id.unwrap_or("")) {
                return false;
            }
            if let Some(id) = id {
                reg.machines.insert(id.to_string(), host.to_string());
            }
            true
        });
    }
    let mut out = Json(all).into_response();
    if !unanswered.is_empty() {
        unanswered.sort_unstable();
        unanswered.dedup();
        // A 200 without the header reads as complete: when the header cannot be built (a
        // static host id is any string), fail the listing rather than send it without.
        match HeaderValue::from_str(&unanswered.join(",")) {
            Ok(v) => {
                out.headers_mut().insert(UNANSWERED_HOSTS, v);
            }
            Err(_) => {
                return err(
                    StatusCode::BAD_GATEWAY,
                    "host_unreachable",
                    "hosts did not answer and their ids cannot be named in a header",
                )
                .into_response();
            }
        }
    }
    out
}

/// Every host a listing asks, but those a namespace-scoped listing may not ask about it.
fn listed_for(st: &AppState, namespace: Option<&str>) -> Result<Vec<HostRec>, Refusal> {
    let reg = st.reg.lock().unwrap();
    crate::move_fence::listing(&reg, namespace, false)?;
    Ok(reg
        .listed()
        .into_iter()
        .filter(|h| !reg.left_out(&h.id, namespace))
        .collect())
}

/// A status that says the host is unwell or misconfigured, not that the request is wrong:
/// 5xx, or 401, 403 and 404 (host tokens and routes are per host, so one host may refuse what
/// the others accept).
fn host_side_failure(s: StatusCode) -> bool {
    s.is_server_error()
        || matches!(
            s,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
        )
}

pub(super) fn unreadable(h: &HostRec, e: serde_json::Error) -> Response {
    err(
        StatusCode::BAD_GATEWAY,
        "host_unreachable",
        format!("host {}: unreadable listing: {e}", h.id),
    )
    .into_response()
}

/// Lists endpoints, never partially, like machines; each one is indexed to its host.
pub(super) async fn list_endpoints(State(st): S, headers: HeaderMap) -> Response {
    let hosts = {
        let reg = st.reg.lock().unwrap();
        if let Err(refused) = crate::move_fence::listing(&reg, None, false) {
            return refused.into_response();
        }
        reg.listed()
    };
    let mut reports = Vec::new();
    for h in hosts {
        let resp = forward(
            &st,
            &h,
            Method::GET,
            "/v1/endpoints",
            &headers,
            Bytes::new(),
        )
        .await;
        if !resp.status().is_success() {
            return resp;
        }
        let (_, data) = read(resp).await;
        match serde_json::from_slice::<Vec<api::Endpoint>>(&data) {
            Ok(eps) => reports.push((h.id, eps)),
            Err(e) => return unreadable(&h, e),
        }
    }
    let all = {
        let mut reg = st.reg.lock().unwrap();
        if let Err(refused) = crate::move_fence::listing(&reg, None, false) {
            return refused.into_response();
        }
        let mut all = Vec::new();
        for (host, eps) in reports {
            for e in eps {
                if !reg.vacated_machine_on(&host, &e.machine_id)
                    && !reg.hidden_endpoint(&host, &e.id, &e.machine_id)
                {
                    reg.endpoints.insert(e.id.clone(), host.clone());
                    all.push(e);
                }
            }
        }
        all
    };
    Json(all).into_response()
}

/// The backups of the hosts' machines, destroyed ones' included (ADR 0023): every host's, the
/// query as it came, never partial. A namespace's too: a host it moved from still holds the
/// backups of the machines destroyed there (ADR 0045).
pub(super) async fn all_backups(State(st): S, headers: HeaderMap, uri: Uri) -> Response {
    let namespace = query_namespace(&uri);
    let hosts = match listed_for(&st, namespace.as_deref()) {
        Ok(hosts) => hosts,
        Err(refused) => return refused.into_response(),
    };
    let path = match uri.query() {
        Some(q) => format!("/v1/backups?{q}"),
        None => "/v1/backups".into(),
    };
    let mut reports = Vec::new();
    for h in hosts {
        let resp = forward(&st, &h, Method::GET, &path, &headers, Bytes::new()).await;
        if !resp.status().is_success() {
            return resp;
        }
        let (_, data) = read(resp).await;
        match serde_json::from_slice::<Vec<api::Backup>>(&data) {
            Ok(bs) => reports.push((h.id, bs)),
            Err(e) => return unreadable(&h, e),
        }
    }
    let all = {
        let reg = st.reg.lock().unwrap();
        if let Err(refused) = crate::move_fence::listing(&reg, namespace.as_deref(), false) {
            return refused.into_response();
        }
        reports
            .into_iter()
            .flat_map(|(host, backups)| {
                let reg = &*reg;
                backups
                    .into_iter()
                    .filter(move |b| !reg.withheld(&host, &b.namespace, &b.machine_id))
            })
            .collect::<Vec<_>>()
    };
    Json(all).into_response()
}

/// Usage of every host, never partial (ADR 0017): a usage report missing a host undercounts.
/// Every listed host is asked, the query as it came (the hosts check it), and
/// each bucket says which host measured it.
pub(super) async fn usage(State(st): S, headers: HeaderMap, uri: Uri) -> Response {
    let hosts = {
        let reg = st.reg.lock().unwrap();
        let namespace = query_namespace(&uri);
        reg.listed()
            .into_iter()
            .filter(|h| !reg.left_out(&h.id, namespace.as_deref()))
            .collect::<Vec<_>>()
    };
    let path = match uri.query() {
        Some(q) => format!("/v1/usage?{q}"),
        None => "/v1/usage".into(),
    };
    let mut all: Vec<api::UsageBucket> = Vec::new();
    for h in hosts {
        let resp = forward(&st, &h, Method::GET, &path, &headers, Bytes::new()).await;
        if !resp.status().is_success() {
            return resp;
        }
        let (_, data) = read(resp).await;
        match serde_json::from_slice::<Vec<api::UsageBucket>>(&data) {
            Ok(bs) => {
                let reg = st.reg.lock().unwrap();
                all.extend(
                    bs.into_iter()
                        .filter(|b| !reg.vacated_item(&h.id, &b.namespace, &b.machine_id))
                        .map(|b| api::UsageBucket {
                            host: h.id.clone(),
                            ..b
                        }),
                )
            }
            Err(e) => return unreadable(&h, e),
        }
    }
    Json(all).into_response()
}

/// The running machines' use (ADR 0021), asked as machines are listed: a namespace's of its
/// host, else of every host, never partial, each machine with its host.
pub(super) async fn top(State(st): S, headers: HeaderMap, uri: Uri) -> Response {
    let namespace = query_namespace(&uri);
    let hosts: Vec<HostRec> = {
        let reg = st.reg.lock().unwrap();
        if let Err(refused) = crate::move_fence::listing(&reg, namespace.as_deref(), false) {
            return refused.into_response();
        }
        match namespace.as_deref().and_then(|t| reg.host_of_namespace(t)) {
            Some(h) => vec![h.clone()],
            None => reg
                .listed()
                .into_iter()
                .filter(|h| !reg.left_out(&h.id, namespace.as_deref()))
                .collect(),
        }
    };
    let path = match uri.query() {
        Some(q) => format!("/v1/top?{q}"),
        None => "/v1/top".into(),
    };
    let mut all: Vec<api::TopMachine> = Vec::new();
    for h in hosts {
        let resp = forward(&st, &h, Method::GET, &path, &headers, Bytes::new()).await;
        if !resp.status().is_success() {
            return resp;
        }
        let (_, data) = read(resp).await;
        match serde_json::from_slice::<Vec<api::TopMachine>>(&data) {
            Ok(ms) => all.extend(ms.into_iter().map(|m| api::TopMachine {
                host: h.id.clone(),
                ..m
            })),
            Err(e) => return unreadable(&h, e),
        }
    }
    {
        let reg = st.reg.lock().unwrap();
        if let Err(refused) = crate::move_fence::listing(&reg, namespace.as_deref(), false) {
            return refused.into_response();
        }
        all.retain(|m| !reg.withheld(&m.host, &m.namespace, &m.machine_id));
    }
    Json(all).into_response()
}

/// One host's atomic egress-signal snapshot (ADR 0161). A host is required: different
/// hosts have different log identities and cannot share one `seq` cursor.
pub(super) async fn egress_signals(
    State(st): S,
    headers: HeaderMap,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let Some(id) = query.get("host") else {
        return err(
            StatusCode::BAD_REQUEST,
            "invalid",
            "host is required: egress-signal snapshots use one host's log identity",
        )
        .into_response();
    };
    let host = st
        .reg
        .lock()
        .unwrap()
        .listed()
        .into_iter()
        .find(|host| &host.id == id);
    match host {
        Some(host) => {
            let resp = forward(
                &st,
                &host,
                Method::GET,
                "/v1/egress-signals",
                &headers,
                Bytes::new(),
            )
            .await;
            without_vacated(
                &st,
                &host.id,
                resp,
                |reg, host, mut page: api::EgressSignals| {
                    page.raised
                        .retain(|s| !reg.withheld(host, &s.namespace, &s.machine_id));
                    page
                },
            )
            .await
        }
        None => err(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("host {id} not found"),
        )
        .into_response(),
    }
}

#[derive(serde::Deserialize)]
pub(super) struct EventsQuery {
    pub(super) since: Option<String>,
    #[serde(alias = "tenant")]
    pub(super) namespace: Option<String>,
    pub(super) machine: Option<String>,
    /// That host's events, on its own cursor.
    pub(super) host: Option<String>,
    pub(super) limit: Option<usize>,
    #[serde(default)]
    pub(super) watch: bool,
}

/// Events (ADR 0019), which are per host. With a `host`, from that host; else with a namespace,
/// from the namespace's host; else with a machine, from the machine's host: the host's own
/// cursor, a watch streamed through, its `x-briqyard-log` as it gave it. With none of them,
/// every host, never partial, merged by time with each event's host, a cursor of every host's,
/// `<host>:<seq>,…`, and each host's log identity, `<host>:<log>,…`. A watch of every host
/// is refused. `reason` and the other filters go to the hosts as they came.
pub(super) async fn events(
    State(st): S,
    headers: HeaderMap,
    uri: Uri,
    Query(q): Query<EventsQuery>,
) -> Response {
    if q.host.is_none() {
        let reg = st.reg.lock().unwrap();
        if let Err(refused) = crate::move_fence::guard(
            &reg,
            q.namespace.as_deref().as_slice(),
            q.machine.as_deref().as_slice(),
            &[],
        ) {
            return refused.into_response();
        }
    }
    // The host is the fleet's to read: it does not go on to the daemon.
    let path = match uri.query() {
        Some(query) => {
            let rest: Vec<&str> = query
                .split('&')
                .filter(|kv| !kv.starts_with("host="))
                .collect();
            format!("/v1/events?{}", rest.join("&"))
        }
        None => "/v1/events".into(),
    };
    if let (Some(host), Some(namespace)) = (&q.host, &q.namespace) {
        if st.reg.lock().unwrap().vacated_on(namespace, host) {
            return crate::vacate::refuse_vacated_read(namespace, host).into_response();
        }
    }
    let host = match (&q.host, &q.namespace, &q.machine) {
        (Some(h), _, _) => st.reg.lock().unwrap().hosts.get(h).cloned().ok_or_else(|| {
            err(StatusCode::NOT_FOUND, "not_found", format!("host {h} not found"))
        }),
        (None, Some(t), _) => st.reg.lock().unwrap().host_of_namespace(t).cloned().ok_or_else(|| {
            err(StatusCode::NOT_FOUND, "not_found", format!("namespace {t} not found"))
        }),
        (None, None, Some(m)) => locate(&st, Indexed::Machine, m).await.and_then(|found| found.ok_or_else(|| {
            err(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("machine {m} not found: a destroyed machine's events are read with its namespace, ?namespace=…&machine={m}"),
            )
        })),
        (None, None, None) if q.watch => Err(err(
            StatusCode::BAD_REQUEST,
            "invalid",
            "a watch through the fleet names a namespace or a machine: events are per host, and a stream of every host would go on without one that drops",
        )),
        (None, None, None) => return events_of_every_host(&st, &headers, &uri, q).await,
    };
    match host {
        Ok(h) if q.watch => {
            // A stream cannot be filtered: it is not offered of a host that holds a namespace
            // vacated from it.
            let holds = st
                .reg
                .lock()
                .unwrap()
                .vacated
                .values()
                .any(|v| v.host == h.id);
            if holds {
                return err(
                    StatusCode::CONFLICT,
                    "vacated",
                    format!("host {} holds namespaces vacated from it: read its events, or watch a namespace", h.id),
                )
                .into_response();
            }
            forward_watch(&st, &h, &path, &headers).await
        }
        Ok(h) => {
            let resp = forward(&st, &h, Method::GET, &path, &headers, Bytes::new()).await;
            without_vacated(&st, &h.id, resp, |reg, host, mut page: api::EventsPage| {
                page.events
                    .retain(|e| !reg.vacated_item(host, &e.namespace, &e.machine_id));
                page
            })
            .await
        }
        Err(refused) => refused.into_response(),
    }
}

/// A host's answer with what belongs to a namespace vacated from it taken out by `filter`.
async fn without_vacated<T>(
    st: &AppState,
    host: &str,
    resp: Response,
    filter: impl FnOnce(&Registry, &str, T) -> T,
) -> Response
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    if !resp.status().is_success() {
        return resp;
    }
    let (mut parts, data) = read(resp).await;
    let data = match serde_json::from_slice::<T>(&data) {
        Ok(page) => {
            let page = filter(&st.reg.lock().unwrap(), host, page);
            parts.headers.remove(header::CONTENT_LENGTH);
            Bytes::from(serde_json::to_vec(&page).expect("a page serializes"))
        }
        Err(_) => data,
    };
    Response::from_parts(parts, Body::from(data))
}

/// A fleet-wide cursor, `<host>:<seq>,…`, as each host's seq; a host it does not name reads
/// from its start.
pub(super) fn parse_cursor(since: &str) -> Result<std::collections::HashMap<String, u64>, Refusal> {
    let bad = || {
        err(
            StatusCode::BAD_REQUEST,
            "invalid",
            format!("since {since:?}: want <host>:<seq>,… as a fleet-wide read's `next` gave it"),
        )
    };
    since
        .split(',')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (host, seq) = part.rsplit_once(':').ok_or_else(bad)?;
            Ok((host.to_string(), seq.parse().map_err(|_| bad())?))
        })
        .collect()
}

pub(super) fn cursor(seqs: &std::collections::BTreeMap<String, u64>) -> String {
    let parts: Vec<String> = seqs.iter().map(|(h, s)| format!("{h}:{s}")).collect();
    parts.join(",")
}

pub(super) async fn events_of_every_host(
    st: &AppState,
    headers: &HeaderMap,
    uri: &Uri,
    q: EventsQuery,
) -> Response {
    let mut since = match parse_cursor(q.since.as_deref().unwrap_or("")) {
        Ok(c) => c,
        Err(refused) => return refused.into_response(),
    };
    let limit = api::events_limit(q.limit);
    // The query as it came, for the hosts to read, but the cursor: each host gets its own.
    let rest: String = uri
        .query()
        .unwrap_or("")
        .split('&')
        .filter(|kv| !kv.is_empty() && !kv.starts_with("since="))
        .map(|kv| format!("&{kv}"))
        .collect();
    let hosts = match listed_for(st, q.namespace.as_deref()) {
        Ok(hosts) => hosts,
        Err(refused) => return refused.into_response(),
    };
    let mut all: Vec<api::Event> = Vec::new();
    let mut next = std::collections::BTreeMap::new();
    let mut logs = std::collections::BTreeMap::new();
    for h in hosts {
        let path = format!(
            "/v1/events?since={}{rest}",
            since.remove(&h.id).unwrap_or(0)
        );
        let resp = forward(st, &h, Method::GET, &path, headers, Bytes::new()).await;
        if !resp.status().is_success() {
            return resp;
        }
        let log = resp.headers().get(api::LOG_HEADER).cloned();
        let (_, data) = read(resp).await;
        match serde_json::from_slice::<api::EventsPage>(&data) {
            Ok(page) => {
                next.insert(h.id.clone(), page.next.parse().unwrap_or(0));
                if let Some(log) = log.as_ref().and_then(|l| l.to_str().ok()) {
                    logs.insert(h.id.clone(), log.to_owned());
                }
                let reg = st.reg.lock().unwrap();
                all.extend(
                    page.events
                        .into_iter()
                        .filter(|e| !reg.vacated_item(&h.id, &e.namespace, &e.machine_id))
                        .map(|e| api::Event {
                            host: h.id.clone(),
                            ..e
                        }),
                );
            }
            Err(e) => return unreadable(&h, e),
        }
    }
    all.sort_by(|a, b| (a.at, &a.host, a.seq).cmp(&(b.at, &b.host, b.seq)));
    // Past the limit, a host's cursor is its last event kept, so the next read goes on from it.
    if all.len() > limit {
        for e in all.drain(limit..) {
            let cut = next.get_mut(&e.host).expect("asked");
            *cut = (*cut).min(e.seq - 1);
        }
    }
    let mut resp = Json(api::EventsPage {
        events: all,
        next: cursor(&next),
    })
    .into_response();
    let named: Vec<String> = logs.iter().map(|(h, l)| format!("{h}:{l}")).collect();
    if let Some(v) = (!named.is_empty())
        .then(|| HeaderValue::from_str(&named.join(",")).ok())
        .flatten()
    {
        resp.headers_mut().insert(api::LOG_HEADER, v);
    }
    resp
}

/// Every host's lineages. Missing a host fails the listing rather than silently losing a cache.
pub(super) async fn list_lineages(State(st): S, headers: HeaderMap, uri: Uri) -> Response {
    let hosts = match listed_for(&st, None) {
        Ok(hosts) => hosts,
        Err(refused) => return refused.into_response(),
    };
    let path = match uri.query() {
        Some(query) => format!("/v1/lineages?{query}"),
        None => "/v1/lineages".into(),
    };
    let mut all = Vec::new();
    for host in hosts {
        let response = forward(&st, &host, Method::GET, &path, &headers, Bytes::new()).await;
        if !response.status().is_success() {
            return response;
        }
        let (_, data) = read(response).await;
        match serde_json::from_slice::<Vec<api::Lineage>>(&data) {
            Ok(lineages) => all.extend(lineages.into_iter().map(|lineage| api::Lineage {
                host: host.id.clone(),
                ..lineage
            })),
            Err(error) => return unreadable(&host, error),
        }
    }
    {
        let reg = st.reg.lock().unwrap();
        if let Err(refused) = crate::move_fence::listing(&reg, None, false) {
            return refused.into_response();
        }
        all.retain(|lineage| !reg.withheld(&lineage.host, &lineage.team, ""));
    }
    Json(all).into_response()
}
