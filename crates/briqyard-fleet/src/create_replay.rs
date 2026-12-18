//! Durable dispatch intent is metadata, independent of live namespace/network placement.
use super::*;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct SandboxRoute {
    pub namespace: String,
    pub request_id: String,
    pub host: String,
    pub create_sha256: String,
    /// Missing state is conservatively unresolved, including after upgrade/restart.
    #[serde(default)]
    pub accepted: bool,
    /// The host answered that it recorded nothing for this request (ADR 0179). The route is
    /// settled, never accepted: it fences nothing, and the request id is not dispatched again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refused: bool,
    /// When acceptance or refusal was recorded; the replay window (ADR 0119) counts from here.
    /// Absent in a route accepted before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_at: Option<chrono::DateTime<chrono::Utc>>,
}
impl SandboxRoute {
    /// Neither accepted nor refused: the fleet cannot tell what the host holds for it.
    pub(super) fn unresolved(&self) -> bool {
        !self.accepted && !self.refused
    }
}
pub(super) fn key(namespace: &str, request_id: &str) -> String {
    serde_json::to_string(&(namespace, request_id)).expect("tuple serializes")
}
pub(super) fn request_route(
    req: &api::CreateMachineRequest,
    host: String,
) -> Result<SandboxRoute, Refusal> {
    Ok(SandboxRoute {
        namespace: req.namespace.clone(),
        request_id: req
            .sandbox_seed
            .as_ref()
            .expect("seed route")
            .request_id
            .clone(),
        host,
        accepted: false,
        refused: false,
        settled_at: None,
        create_sha256: format!(
            "{:x}",
            Sha256::digest(req.sandbox_create_bytes().map_err(|_| err(
                StatusCode::BAD_REQUEST,
                "invalid",
                "sandbox request fingerprint failed"
            ))?)
        ),
    })
}
pub(super) fn existing_route(
    reg: &Registry,
    req: &api::CreateMachineRequest,
) -> Result<Option<SandboxRoute>, Refusal> {
    let expected = request_route(req, String::new())?;
    // Undeployed earlier formats are not migrated implicitly if encountered on disk.
    if reg.unknown.get("sandbox_namespaces").is_some_and(|old| {
        old.as_array()
            .is_none_or(|values| values.iter().any(|v| v.as_str() == Some(&req.namespace)))
    }) {
        return Err(err(
            StatusCode::CONFLICT,
            "conflict",
            "legacy sandbox routing fence requires operator reconciliation",
        ));
    }
    let Some(route) = reg
        .sandbox_requests
        .get(&key(&req.namespace, &expected.request_id))
        .cloned()
    else {
        return Ok(None);
    };
    if route.namespace != expected.namespace
        || route.request_id != expected.request_id
        || route.create_sha256 != expected.create_sha256
        || route.host.is_empty()
    {
        return Err(err(
            StatusCode::CONFLICT,
            "conflict",
            "sandbox request routing identity conflict",
        ));
    }
    Ok(Some(route))
}
pub(super) fn insert_route(reg: &mut Registry, route: SandboxRoute) {
    reg.sandbox_requests
        .insert(key(&route.namespace, &route.request_id), route);
}
/// Only validated acceptance settles dispatch. Absence cannot exclude a delayed POST.
pub(super) fn accept_route(reg: &mut Registry, route: &SandboxRoute) {
    if let Some(stored) = reg
        .sandbox_requests
        .get_mut(&key(&route.namespace, &route.request_id))
    {
        if stored.host == route.host && stored.create_sha256 == route.create_sha256 {
            if !stored.accepted {
                stored.settled_at = Some(chrono::Utc::now());
            }
            stored.accepted = true;
            stored.refused = false;
        }
    }
}
/// Whether the host's answer to a forwarded seed create certifies it recorded nothing for the
/// request (ADR 0179): `capacity`, which the daemon answers before it records the machine, or
/// an authentication, validation or policy refusal (400, 401, 403, 415 or 422). Any other
/// answer (a 5xx, a 409, a transport error) may follow a record.
pub(super) fn certifies_nothing_recorded(status: StatusCode, answer: &[u8]) -> bool {
    matches!(status.as_u16(), 400 | 401 | 403 | 415 | 422) || error_code(answer) == "capacity"
}
/// The host refused the request and recorded nothing: its route is settled, so it no longer
/// fences its namespace or host. A route already settled stays as it is.
pub(super) fn refuse_route(reg: &mut Registry, route: &SandboxRoute) {
    if let Some(stored) = reg
        .sandbox_requests
        .get_mut(&key(&route.namespace, &route.request_id))
    {
        if stored.host == route.host
            && stored.create_sha256 == route.create_sha256
            && stored.unresolved()
        {
            stored.refused = true;
            stored.settled_at = Some(chrono::Utc::now());
        }
    }
}
/// Forgets the routes of requests settled longer ago than `window` (ADR 0119). A route not yet
/// settled is never forgotten: it fences its namespace and host until the host's answer settles
/// it or an operator reconciles it (ADR 0076, 0179). One accepted before the time was kept has
/// no age: it goes when its namespace is no longer pinned, else it starts its window now.
pub(super) fn prune(reg: &mut Registry, now: chrono::DateTime<chrono::Utc>, window: Duration) {
    let pinned = &reg.namespaces;
    reg.sandbox_requests.retain(|_, route| {
        if route.unresolved() {
            return true;
        }
        match route.settled_at {
            Some(at) => now - at < window,
            None if pinned.contains_key(&route.namespace) => {
                route.settled_at = Some(now);
                true
            }
            None => false,
        }
    });
}
pub(super) fn namespace_unresolved(reg: &Registry, namespace: &str) -> bool {
    crate::enrollment_dispatch::unresolved_namespace(reg, namespace, None)
        || reg
            .namespace_moves
            .values()
            .any(|m| m.namespace == namespace)
        || crate::sandbox_admissions::namespace_pending(reg, namespace)
        || reg
            .sandbox_requests
            .values()
            .any(|route| route.namespace == namespace && route.unresolved())
}
pub(super) fn host_unresolved(reg: &Registry, host: &str) -> bool {
    reg.hosts
        .get(host)
        .and_then(|h| h.enrollment.as_ref())
        .is_some_and(|e| {
            e.dispatches
                .values()
                .any(crate::enrollment_dispatch::Dispatch::unresolved)
        })
        || reg.namespace_moves.values().any(|m| m.host == host)
        || reg
            .sandbox_admissions
            .values()
            .any(|a| a.pending() && a.host.as_deref() == Some(host))
        || reg
            .sandbox_requests
            .values()
            .any(|route| route.host == host && route.unresolved())
}
pub(super) fn relocation_unresolved(reg: &Registry, namespace: &str, host: Option<&str>) -> bool {
    crate::enrollment_dispatch::unresolved_namespace(reg, namespace, host)
        || reg
            .namespace_moves
            .values()
            .any(|m| m.namespace == namespace && Some(m.host.as_str()) != host)
        || reg
            .sandbox_admissions
            .values()
            .any(|a| a.namespace == namespace && a.pending() && a.host.as_deref() != host)
        || reg.sandbox_requests.values().any(|route| {
            route.namespace == namespace && route.unresolved() && Some(route.host.as_str()) != host
        })
}
/// The route's host's authenticated answer to a lookup of its request.
async fn ask_host(
    st: &Arc<AppState>,
    route: &SandboxRoute,
    headers: &HeaderMap,
) -> Result<(HostRec, Response), Refusal> {
    let host = st
        .reg
        .lock()
        .unwrap()
        .hosts
        .get(&route.host)
        .cloned()
        .ok_or_else(|| {
            err(
                StatusCode::SERVICE_UNAVAILABLE,
                "host_unreachable",
                "sandbox request host was removed or is unavailable",
            )
        })?;
    let query = api::SandboxRequestLookup {
        namespace: route.namespace.clone(),
        request_id: route.request_id.clone(),
        create_sha256: route.create_sha256.clone(),
    };
    let mut headers = headers.clone();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let response = forward(
        st,
        &host,
        Method::POST,
        "/v1/sandbox-requests/lookup",
        &headers,
        Bytes::from(serde_json::to_vec(&query).expect("lookup serializes")),
    )
    .await;
    Ok((host, response))
}
pub(super) async fn sandbox_lookup(
    st: &Arc<AppState>,
    req: &api::CreateMachineRequest,
    headers: &HeaderMap,
    route: SandboxRoute,
) -> Result<Response, Refusal> {
    let (host, response) = ask_host(st, &route, headers).await?;
    let (parts, data) = read(response).await;
    if parts.status == StatusCode::OK {
        let machine: api::Machine = serde_json::from_slice(&data).map_err(|_| {
            err(
                StatusCode::BAD_GATEWAY,
                "host_unreachable",
                "malformed sandbox receipt response",
            )
        })?;
        if machine.namespace != req.namespace || !api::valid_id(&machine.id) {
            return Err(err(
                StatusCode::BAD_GATEWAY,
                "host_unreachable",
                "sandbox receipt returned a different destination",
            ));
        }
        accept_route(&mut st.reg.lock().unwrap(), &route);
        st.save().await.map_err(registry_error)?;
        // Returning an old receipt never changes a current namespace placement.
        return Ok(Response::from_parts(
            parts,
            Body::from(with_host(data, &host.id)),
        ));
    }
    if parts.status == StatusCode::CONFLICT && error_code(&data) == "conflict" {
        return Ok(Response::from_parts(parts, Body::from(data)));
    }
    if parts.status == StatusCode::NOT_FOUND && error_code(&data) == "sandbox_request_unknown" {
        if route.refused {
            return Err(err(
                StatusCode::CONFLICT,
                "conflict",
                "sandbox request was refused by its host, which recorded nothing; use a new request id",
            ));
        }
        return Err(err(StatusCode::CONFLICT, "conflict", "sandbox dispatch intent is consumed but acceptance is unconfirmed; request cannot be dispatched again"));
    }
    Err(err(
        StatusCode::SERVICE_UNAVAILABLE,
        "host_unreachable",
        "sandbox receipt lookup is unconfirmed; create was not forwarded",
    ))
}

/// `POST /v1/namespaces/{namespace}/sandbox-requests/{request_id}/refuse` (ADR 0179): the
/// operator's reconciliation of a route no answer settled, such as one made before refusals
/// were recorded. The host is asked now: acceptance settles it as accepted, an authoritative
/// miss settles it as refused, and any other answer changes nothing. Refused while a create of
/// the namespace is in flight in this fleet, whose answer may still settle it.
pub(super) async fn reconcile(
    State(st): State<Arc<AppState>>,
    Path((namespace, request_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, Refusal> {
    let route = {
        let reg = st.reg.lock().unwrap();
        let route = reg
            .sandbox_requests
            .get(&key(&namespace, &request_id))
            .cloned()
            .ok_or_else(|| {
                err(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    "no routing intent for this sandbox request",
                )
            })?;
        if !route.unresolved() {
            return Ok(settled(&route));
        }
        if reg.holding(&namespace) {
            return Err(err(
                StatusCode::CONFLICT,
                "conflict",
                "a create of this namespace is in flight; its answer may settle the request",
            ));
        }
        route
    };
    let (_, response) = ask_host(&st, &route, &headers).await?;
    let (parts, data) = read(response).await;
    let accepted = parts.status == StatusCode::OK
        && serde_json::from_slice::<api::Machine>(&data)
            .is_ok_and(|m| m.namespace == namespace && api::valid_id(&m.id));
    let unknown =
        parts.status == StatusCode::NOT_FOUND && error_code(&data) == "sandbox_request_unknown";
    if !accepted && !unknown {
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "host_unreachable",
            "sandbox request lookup is unconfirmed; the route is unchanged",
        ));
    }
    let settled_route = {
        let mut reg = st.reg.lock().unwrap();
        if accepted {
            accept_route(&mut reg, &route);
        } else {
            refuse_route(&mut reg, &route);
        }
        reg.sandbox_requests
            .get(&key(&namespace, &request_id))
            .cloned()
            .unwrap_or(route)
    };
    st.save().await.map_err(registry_error)?;
    Ok(settled(&settled_route))
}
fn settled(route: &SandboxRoute) -> Response {
    let state = match (route.accepted, route.refused) {
        (true, _) => "accepted",
        (_, true) => "refused",
        _ => "unresolved",
    };
    Json(serde_json::json!({
        "namespace": route.namespace,
        "request_id": route.request_id,
        "host": route.host,
        "state": state,
    }))
    .into_response()
}
