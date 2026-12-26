//! The fence of a stopped machine's move between hosts (ADR 0187) at the API: one check for
//! every route and listing. A machine, endpoint or namespace of an unresolved move has no host,
//! so it answers 503 and is never a 404 or an empty listing; a settled move has one owner.

use super::*;
use api::move_reader::FleetMove;
use registry::Fence;

fn lost(m: &FleetMove) -> Refusal {
    err(
        StatusCode::GONE,
        "move_lost",
        format!(
            "machine {} of namespace {} was lost during move {}",
            m.identity.machine, m.identity.namespace, m.identity.operation
        ),
    )
}

fn unavailable(m: &FleetMove) -> Refusal {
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
        Some(Fence::Unavailable(m)) => Err(unavailable(m)),
        Some(Fence::Lost(m)) => Err(lost(m)),
        _ => Ok(()),
    }
}

pub(super) fn guard_create(reg: &Registry, req: &api::CreateMachineRequest) -> Result<(), Refusal> {
    let sources = [
        req.fork.as_ref().map(|f| f.machine_id.as_str()),
        req.restore.as_ref().map(|r| r.machine_id.as_str()),
        req.sandbox_seed.as_ref().map(|s| s.machine_id.as_str()),
    ];
    let sources: Vec<_> = sources.into_iter().flatten().collect();
    guard(reg, &[&req.namespace], &sources, &[])
}

pub(super) fn guard_namespace_release(reg: &Registry, namespace: &str) -> Result<(), Refusal> {
    match reg.fence_namespace(namespace) {
        Fence::Clear => Ok(()),
        Fence::Unavailable(m) => Err(unavailable(m)),
        Fence::Lost(m) => Err(lost(m)),
        Fence::Owner(_) => Err(err(
            StatusCode::CONFLICT,
            "move_owned",
            "the stopped move journal still owns this namespace's placement",
        )),
    }
}

pub(super) fn guard_host_release(reg: &Registry, host: &str) -> Result<(), Refusal> {
    if reg.holds_stopped_move_custody(host) {
        return Err(err(
            StatusCode::CONFLICT,
            "move_custody",
            format!("host {host} has unresolved stopped-move custody"),
        ));
    }
    Ok(())
}

pub(super) async fn latch_host_custody(st: &AppState, host: &HostRec, reported: Option<bool>) {
    if reported != Some(true) {
        return;
    }
    {
        let mut reg = st.reg.lock().unwrap();
        let same = reg.hosts.get(&host.id).is_some_and(|current| {
            current.url == host.url
                && current.tls_fingerprint == host.tls_fingerprint
                && current.token == host.token
                && current.enrollment.as_ref().map(enrollment::Enrollment::id)
                    == host.enrollment.as_ref().map(enrollment::Enrollment::id)
        });
        if !same {
            return;
        }
        if reg.hosts[&host.id].stopped_move_custody != Some(true) {
            reg.hosts.get_mut(&host.id).unwrap().stopped_move_custody = Some(true);
        }
    }
    let _ = st.save().await;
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
        Fence::Lost(m) => Err(lost(m)),
    }
}

pub(super) fn check_forwarded(
    reg: &Registry,
    what: Indexed,
    id: &str,
    host: &HostRec,
) -> Result<(), Refusal> {
    let fence = match what {
        Indexed::Machine => reg.fence_machine(id),
        Indexed::Endpoint => reg.fence_endpoint(id),
    };
    match fence {
        Fence::Clear => Ok(()),
        Fence::Owner(owner)
            if owner == host.id
                && reg.hosts.get(owner).is_some_and(|current| {
                    current.url == host.url
                        && current.tls_fingerprint == host.tls_fingerprint
                        && current.enrollment.as_ref().map(enrollment::Enrollment::id)
                            == host.enrollment.as_ref().map(enrollment::Enrollment::id)
                }) =>
        {
            Ok(())
        }
        Fence::Unavailable(m) => Err(unavailable(m)),
        Fence::Lost(m) => Err(lost(m)),
        _ => Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "move_unresolved",
            "stopped-move owner changed during the request",
        )),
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
