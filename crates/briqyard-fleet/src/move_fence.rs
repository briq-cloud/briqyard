//! The fence of a stopped machine's move between hosts (ADR 0184) at the API: one check for
//! every route and listing. A machine, endpoint or namespace of an unresolved move has no host,
//! so it answers 503 and is never a 404 or an empty listing; a settled move has one owner.

use super::*;
use api::move_reader::FleetMove;
use registry::Fence;

pub(super) fn unavailable(m: &FleetMove) -> Refusal {
    err(
        StatusCode::SERVICE_UNAVAILABLE,
        "move_unresolved",
        format!(
            "machine {} of namespace {} has no host until move {} settles",
            m.identity.machine, m.identity.namespace, m.identity.operation
        ),
    )
}

pub(super) fn guard(
    reg: &Registry,
    namespaces: &[&str],
    machines: &[&str],
    endpoints: &[&str],
) -> Result<(), Refusal> {
    match reg.fenced(namespaces, machines, endpoints) {
        Some(m) => Err(unavailable(m)),
        None => Ok(()),
    }
}

/// The host a settled move names for a machine or endpoint; `None` when no move names it.
pub(super) fn routed(reg: &Registry, what: Indexed, id: &str) -> Result<Option<HostRec>, Refusal> {
    let fence = match what {
        Indexed::Machine => reg.fence_machine(id),
        Indexed::Endpoint => reg.fence_endpoint(id),
    };
    match fence {
        Fence::Clear => Ok(None),
        Fence::Owner(owner) => Ok(reg.hosts.get(owner).cloned()),
        Fence::Unavailable(m) => Err(unavailable(m)),
    }
}

/// What a listing is allowed while a move is unresolved. A namespace's listing of an affected
/// namespace is unavailable. Any other listing is unavailable when it must be complete; a partial
/// one names the hosts of the move as unanswered. Returns those hosts.
pub(super) fn listing(
    reg: &Registry,
    namespace: Option<&str>,
    partial: bool,
) -> Result<Vec<String>, Refusal> {
    if let Some(namespace) = namespace {
        return guard(reg, &[namespace], &[], &[]).map(|_| Vec::new());
    }
    let mut hosts = Vec::new();
    for m in reg.unresolved_moves() {
        if !partial {
            return Err(unavailable(m));
        }
        for host in [&m.identity.source, &m.identity.target] {
            if !hosts.contains(host) {
                hosts.push(host.clone());
            }
        }
    }
    hosts.sort();
    Ok(hosts)
}

fn collect(value: &serde_json::Value, namespaces: &mut Vec<String>, machines: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(fields) => {
            for (key, value) in fields {
                match (key.as_str(), value.as_str()) {
                    ("namespace" | "tenant", Some(id)) => namespaces.push(id.into()),
                    ("machine_id" | "machine" | "source_machine", Some(id)) => {
                        machines.push(id.into())
                    }
                    _ => {}
                }
                collect(value, namespaces, machines);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect(item, namespaces, machines);
            }
        }
        _ => {}
    }
}

/// Refuses a request that names an affected machine, endpoint or namespace: in its path, its
/// query or a JSON body. With no move recorded it does nothing.
pub(super) async fn gate(State(st): S, req: Request, next: axum::middleware::Next) -> Response {
    if st.reg.lock().unwrap().fenced_moves.is_empty() {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let (mut namespaces, mut machines, mut endpoints) = (Vec::new(), Vec::new(), Vec::new());
    let mut segments = parts
        .uri
        .path()
        .split('/')
        .filter(|s| !s.is_empty())
        .skip(1);
    if let (Some(kind), Some(id)) = (segments.next(), segments.next()) {
        match kind {
            "machines" => machines.push(id.to_string()),
            "endpoints" => endpoints.push(id.to_string()),
            "namespaces" | "tenants" => namespaces.push(id.to_string()),
            _ => {}
        }
    }
    for pair in parts.uri.query().unwrap_or("").split('&') {
        match pair.split_once('=') {
            Some(("namespace" | "tenant", id)) => namespaces.push(id.to_string()),
            Some(("machine" | "source_machine", id)) => machines.push(id.to_string()),
            _ => {}
        }
    }
    let streamed =
        parts.uri.path().ends_with("/files/content") || parts.uri.path().contains("/exec");
    let bodied = matches!(parts.method, Method::POST | Method::PUT | Method::PATCH) && !streamed;
    let body = if bodied {
        match axum::body::to_bytes(body, 2 * 1024 * 1024).await {
            Ok(bytes) => {
                if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                    collect(&value, &mut namespaces, &mut machines);
                }
                Body::from(bytes)
            }
            Err(_) => {
                return err(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "invalid",
                    "request body too large",
                )
                .into_response()
            }
        }
    } else {
        body
    };
    let refused = {
        let reg = st.reg.lock().unwrap();
        let ids = |v: &[String]| v.iter().map(String::as_str).collect::<Vec<_>>();
        guard(&reg, &ids(&namespaces), &ids(&machines), &ids(&endpoints)).err()
    };
    match refused {
        Some(refusal) => refusal.into_response(),
        None => next.run(Request::from_parts(parts, body)).await,
    }
}
