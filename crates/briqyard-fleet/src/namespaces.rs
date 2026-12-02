//! Namespaces: listed, placed, pinned, deleted, with their gateway and quota.

use super::*;

/// The fleet's namespaces: those it pinned, each as its host reports it (subnet, router, machines,
/// creation time, gateway), with the host and its region. Every host holding one is asked at
/// once, each within `LIST_TIMEOUT`. A namespace whose host is down or does not answer stays
/// listed with what the fleet knows (its host and region) and `host_state` saying why the rest
/// is missing.
pub(super) async fn list_namespaces(State(st): S, headers: HeaderMap) -> Json<Vec<api::Namespace>> {
    let pins: Vec<(String, String)> = {
        let reg = st.reg.lock().unwrap();
        reg.namespaces
            .iter()
            .map(|(t, h)| (t.clone(), h.clone()))
            .collect()
    };
    let mut by_host: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for (namespace, host) in pins {
        by_host.entry(host).or_default().push(namespace);
    }
    let asked = by_host.into_iter().map(|(id, pinned)| {
        let st = &st;
        let headers = &headers;
        async move {
            let host = st.reg.lock().unwrap().hosts.get(&id).cloned();
            let known = match host {
                Some(h) => asked_namespaces(st, &h, headers).await,
                None => Err("unreachable"),
            };
            pinned
                .into_iter()
                .map(|t| {
                    let region = st
                        .reg
                        .lock()
                        .unwrap()
                        .region_of(&t)
                        .unwrap_or_default()
                        .into();
                    let mut n = match &known {
                        Ok(listed) => listed.iter().find(|n| n.id == t).cloned(),
                        Err(_) => None,
                    }
                    .unwrap_or_else(|| api::Namespace {
                        id: t,
                        subnet: String::new(),
                        router: String::new(),
                        machines: 0,
                        created_at: Default::default(),
                        host: String::new(),
                        region: String::new(),
                        host_state: String::new(),
                        gateway: None,
                    });
                    n.host = id.clone();
                    n.region = region;
                    if let Err(state) = &known {
                        n.host_state = state.to_string();
                    }
                    n
                })
                .collect::<Vec<_>>()
        }
    });
    let mut out: Vec<api::Namespace> = futures::future::join_all(asked)
        .await
        .into_iter()
        .flatten()
        .collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Json(out)
}

/// What a host lists as its namespaces, or why it cannot: `down` (the fleet marked it so and did
/// not ask) or `unreachable` (it did not answer within `LIST_TIMEOUT`, or not with a readable
/// list).
async fn asked_namespaces(
    st: &AppState,
    host: &HostRec,
    headers: &HeaderMap,
) -> Result<Vec<api::Namespace>, &'static str> {
    if host.state == "down" {
        return Err("down");
    }
    let asked = forward(
        st,
        host,
        Method::GET,
        "/v1/namespaces",
        headers,
        Bytes::new(),
    );
    let Ok(resp) = tokio::time::timeout(st.list_timeout, asked).await else {
        return Err("unreachable");
    };
    if !resp.status().is_success() {
        return Err("unreachable");
    }
    let (_, data) = read(resp).await;
    serde_json::from_slice(&data).map_err(|_| "unreachable")
}

pub(super) async fn delete_namespace(
    State(st): S,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Refusal> {
    let (host, version) = {
        let reg = st.reg.lock().unwrap();
        if reg.namespace_inflight(&id) {
            return Err(err(
                StatusCode::CONFLICT,
                "conflict",
                "namespace create is in progress",
            ));
        }
        (
            reg.host_of_namespace(&id).cloned(),
            reg.namespace_version(&id),
        )
    };

    let host = match host {
        Some(h) => h,
        None => return Ok(StatusCode::NO_CONTENT.into_response()),
    };
    let resp = forward(
        &st,
        &host,
        Method::DELETE,
        &format!("/v1/namespaces/{id}"),
        &headers,
        Bytes::new(),
    )
    .await;
    if resp.status().is_success() {
        {
            let mut reg = st.reg.lock().unwrap();
            if reg.namespaces.get(&id) == Some(&host.id)
                && reg.namespace_version(&id) == version
                && version != u64::MAX
            {
                reg.unpin(&id);
            }
        }
        st.save_after_host().await;
    }
    Ok(resp)
}

/// A namespace, from its host, with that host and its region.
pub(super) async fn get_namespace(
    State(st): S,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Refusal> {
    let host = st.reg.lock().unwrap().host_of_namespace(&id).cloned();
    let host =
        host.ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "namespace not found"))?;
    let path = format!("/v1/namespaces/{id}");
    let resp = forward(&st, &host, Method::GET, &path, &headers, Bytes::new()).await;
    let (parts, data) = read(resp).await;
    let data = match parts.status.is_success() {
        true => with_field(with_host(data, &host.id), "region", &host.region),
        false => data,
    };
    Ok(Response::from_parts(parts, Body::from(data)))
}

/// Where a PUT on a namespace with no host yet places it (ADR 0025).
#[derive(serde::Deserialize, Default)]
pub(super) struct PlaceQuery {
    #[serde(default)]
    pub(super) region: String,
    #[serde(default)]
    pub(super) placement_request_id: Option<String>,
}

/// A PUT on a namespace that the namespace's host answers: one with no host yet is placed as its
/// first machine would be, in `region`, with `need_mb` and `need_disk_mb` as the need. The
/// host's answer, with the host. `gateway`: the gateway a placement admission's id is matched to.
#[allow(clippy::too_many_arguments)]
pub(super) async fn put_on_namespace(
    st: &AppState,
    id: &str,
    what: &str,
    placement: &PlaceQuery,
    gateway: Option<&api::GatewaySpec>,
    (need_mb, need_disk_mb, need_cpu_millis): (u32, u64, u32),
    headers: &HeaderMap,
    body: Outgoing,
) -> Result<Response, Refusal> {
    if !api::valid_id(id) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid",
            "namespace must be a-z, 0-9, _ or -, at most 64 characters",
        ));
    }
    let region = placement.region.as_str();
    let ask = Ask {
        namespace: id,
        region,
        memory_mb: need_mb,
        cpu_millis: need_cpu_millis,
        disk_mb: need_disk_mb,
        what,
    };
    let (host, first, hold, version) = {
        let mut reg = st.reg.lock().unwrap();
        if crate::create_replay::relocation_unresolved(
            &reg,
            id,
            reg.namespaces.get(id).map(String::as_str),
        ) {
            return Err(err(
                StatusCode::CONFLICT,
                "conflict",
                "namespace has an unresolved sandbox dispatch",
            ));
        }
        crate::sandbox_admissions::check_gateway(
            &reg,
            id,
            region,
            placement.placement_request_id.as_deref(),
        )?;
        let admitted = match placement.placement_request_id.as_deref() {
            Some(pid) => crate::sandbox_admissions::placement::check_namespace_put(
                &reg, id, pid, region, gateway,
            )?,
            None => None,
        };
        let first = !reg.namespaces.contains_key(id);
        // A write on a version is to a namespace that has one: never placed, so never made.
        if first && what == "quota" && headers.contains_key(header::IF_MATCH) {
            return Err(err(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("namespace {id} not found"),
            ));
        }
        let bound = reg.namespaces.get(id).cloned();
        refuse_outside(&reg, bound.as_deref(), id, region)?;
        refuse_under_pressure(st, &reg, bound.as_deref(), &ask)?;
        let chosen = reg.place(
            id,
            region,
            need_mb,
            need_disk_mb,
            need_cpu_millis,
            &st.policy,
        );
        let Some(host) = chosen.and_then(|h| reg.hosts.get(&h).cloned()) else {
            return Err(no_room(st, &reg, &ask));
        };
        let physical = host
            .reservation_mb(need_mb)
            .ok_or_else(|| no_room(st, &reg, &ask))?;
        // Under a placement admission the gateway `PUT` is a dispatch (ADR 0128): the room is
        // checked for its requirement, and the role marked, before the host is asked.
        if let (Some(role), Some(pid)) = (admitted, placement.placement_request_id.as_deref()) {
            crate::sandbox_admissions::placement::dispatch(
                st, &mut reg, id, pid, role, &host.id, &ask,
            )?;
        }
        let hold = reg.hold(&host.id, physical, need_disk_mb, need_cpu_millis);
        reg.bind_hold_namespace(&host.id, hold, id);
        let id = hold;
        (host, first, id, reg.namespace_version(ask.namespace))
    };
    let hold = Held {
        st,
        host: host.id.clone(),
        id: hold,
    };
    st.save().await.map_err(registry_error)?;
    let at = quota_condition(headers).filter(|_| what == "quota");
    let path = match at {
        Some(version) => format!("/v1/namespaces/{id}/quota/at/{version}"),
        None => format!("/v1/namespaces/{id}/{what}"),
    };
    let resp = match body {
        Outgoing::Raw(body) => forward(st, &host, Method::PUT, &path, headers, body).await,
        Outgoing::Quota(body) => forward_quota_at(st, &host, &path, headers, body).await,
    };
    let (parts, data) = read(resp).await;
    if at.is_some() {
        if parts.status.is_redirection() {
            drop(hold);
            return Err(err(
                StatusCode::BAD_GATEWAY,
                "host_unreachable",
                format!(
                    "host {} redirected the quota write, which is not followed; nothing is known of the write, read the quota and retry",
                    host.id
                ),
            ));
        }
        match quota_route(parts.status, &parts.headers, &data) {
            QuotaRoute::Known => {}
            QuotaRoute::Missing => {
                drop(hold);
                return Err(err(
                    StatusCode::CONFLICT,
                    "capability_unsupported",
                    format!(
                        "host {} does not support conditional quota writes (If-Match)",
                        host.id
                    ),
                ));
            }
            QuotaRoute::Unclear => {
                drop(hold);
                return Err(err(
                    StatusCode::BAD_GATEWAY,
                    "host_unreachable",
                    format!(
                        "host {}: an answer to the quota write that is no answer of the API; nothing is known of the write, read the quota and retry",
                        host.id
                    ),
                ));
            }
        }
    }
    if parts.status.is_success() {
        hold.made();
        return Ok(Response::from_parts(
            parts,
            Body::from(with_host(data, &host.id)),
        ));
    }
    drop(hold);
    crate::create::host_refused(st, &host.id, &ask, &data);
    let quota_status = (what == "quota").then_some(parts.status);
    first_refused(st, id, first, &host.id, version, &data, quota_status).await;
    Ok(Response::from_parts(parts, Body::from(data)))
}

/// Puts a namespace's gateway on the namespace's host; a namespace with none yet is placed as its first
/// machine would be, the gateway's size as the need.
pub(super) async fn set_gateway(
    State(st): S,
    Path(id): Path<String>,
    Query(q): Query<PlaceQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Refusal> {
    let spec: api::GatewaySpec = serde_json::from_slice(&body)
        .map_err(|e| err(StatusCode::BAD_REQUEST, "invalid", format!("body: {e}")))?;
    spec.size()
        .check()
        .map_err(|why| err(StatusCode::BAD_REQUEST, "invalid", why))?;
    let need = (
        spec.size().memory_mb,
        disk_need(spec.volume_gb),
        spec.size().cpu_millis(),
    );
    put_on_namespace(
        &st,
        &id,
        "gateway",
        &q,
        Some(&spec),
        need,
        &headers,
        Outgoing::Raw(body),
    )
    .await
}

/// The loaded-policy readback of a namespace's gateway, asked of the namespace's pinned host
/// only (ADR 0143); `forward` refuses it unless that host says it supports it.
pub(super) async fn gateway_policy_status(
    State(st): S,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Refusal> {
    let host = st.reg.lock().unwrap().host_of_namespace(&id).cloned();
    let host =
        host.ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "namespace not found"))?;
    let path = format!("/v1/namespaces/{id}/gateway/policy-status");
    Ok(forward(&st, &host, Method::POST, &path, &headers, body).await)
}

/// Puts a namespace's quota on the namespace's host (ADR 0025); a namespace with none yet is placed,
/// with no need: the quota is what its machines will be held to there.
pub(super) async fn set_quota(
    State(st): S,
    Path(id): Path<String>,
    Query(q): Query<PlaceQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Refusal> {
    let outgoing = match headers.get(header::IF_MATCH) {
        None => Outgoing::Raw(body),
        Some(at) => {
            let text = at.to_str().unwrap_or("").trim().trim_matches('"');
            if text.parse::<u64>().ok().is_none_or(|version| version == 0) {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    format!("If-Match {text:?}: want a quota's version, a number above 0"),
                ));
            }
            Outgoing::Quota(body)
        }
    };
    put_on_namespace(&st, &id, "quota", &q, None, (0, 0, 0), &headers, outgoing).await
}

/// Puts a namespace's quota at a version, the version in the path (ADR 0161): the form a client
/// is safe to send to an ingress that may be rolled back, which answers an unknown route and
/// writes nothing where it would ignore an `If-Match`. The path's version wins over a header.
pub(super) async fn set_quota_at(
    State(st): S,
    Path((id, version)): Path<(String, String)>,
    Query(q): Query<PlaceQuery>,
    mut headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Refusal> {
    let at = version
        .parse::<u64>()
        .ok()
        .filter(|version| *version > 0)
        .ok_or_else(|| {
            err(
                StatusCode::BAD_REQUEST,
                "invalid",
                format!("version {version:?}: want a quota's version, a number above 0"),
            )
        })?;
    headers.insert(header::IF_MATCH, at.into());
    put_on_namespace(
        &st,
        &id,
        "quota",
        &q,
        None,
        (0, 0, 0),
        &headers,
        Outgoing::Quota(body),
    )
    .await
}

/// A namespace's quota and use, from its host.
pub(super) async fn get_quota(
    State(st): S,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Refusal> {
    let host = st.reg.lock().unwrap().host_of_namespace(&id).cloned();
    let host =
        host.ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "namespace not found"))?;
    let path = format!("/v1/namespaces/{id}/quota");
    Ok(forward(&st, &host, Method::GET, &path, &headers, Bytes::new()).await)
}

/// Removes a namespace's gateway on its host; a namespace the fleet never placed has none.
pub(super) async fn delete_gateway(
    State(st): S,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Refusal> {
    let host = st.reg.lock().unwrap().host_of_namespace(&id).cloned();
    let Some(host) = host else {
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    let path = format!("/v1/namespaces/{id}/gateway");
    Ok(forward(&st, &host, Method::DELETE, &path, &headers, Bytes::new()).await)
}

/// Releases a namespace from its host without touching the host: its next machine is placed
/// afresh. For the operator moving a namespace (backups, then a restore elsewhere) or freeing
/// one stuck on a host that is full or gone.
pub(super) async fn unpin_namespace(
    State(st): S,
    Path(id): Path<String>,
) -> Result<Response, Refusal> {
    {
        let mut reg = st.reg.lock().unwrap();
        if crate::create_replay::namespace_unresolved(&reg, &id) {
            return Err(err(
                StatusCode::CONFLICT,
                "conflict",
                "namespace has an unresolved sandbox dispatch",
            ));
        }
        reg.unpin(&id);
    }
    st.save().await.map_err(registry_error)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
