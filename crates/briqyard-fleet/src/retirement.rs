use super::*;
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering::Acquire;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Tombstone {
    retirement_id: String,
    retired_at: chrono::DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tls_fingerprint: Option<String>,
    #[serde(skip)]
    revision: u64,
}

pub(super) fn verify_floor(cfg: &config::Config, reg: &Registry) -> Result<()> {
    if !reg.retirements.is_empty() && cfg.retirement_floor.is_none() {
        anyhow::bail!("registry has permanent retirements: configure the trusted retirement_floor");
    }
    for (id, tombstone) in &reg.retirements {
        anyhow::ensure!(
            api::valid_id(id)
                && api::HostRetirement::valid_retirement_id(&tombstone.retirement_id)
                && tombstone.tls_fingerprint.as_ref().is_none_or(|pin| {
                    api::tls::parse_fingerprint(pin).is_ok_and(|parsed| &parsed == pin)
                }),
            "registry has an invalid permanent retirement for {id:?}"
        );
        anyhow::ensure!(
            !reg.hosts.contains_key(id),
            "registry has both a host and a permanent retirement for {id}"
        );
    }
    if let Some(floor) = &cfg.retirement_floor {
        for (id, expected) in floor {
            anyhow::ensure!(
                reg.retirements
                    .get(id)
                    .is_some_and(|t| &t.retirement_id == expected),
                "registry does not match retirement_floor for host {id}"
            );
        }
    }
    Ok(())
}

pub(super) fn allow_enrollment(reg: &Registry, id: &str) -> Result<(), Refusal> {
    if reg.retirements.contains_key(id) {
        return Err(err(
            StatusCode::CONFLICT,
            "host_retired",
            format!("host {id} is permanently retired; use a new host ID"),
        ));
    }
    Ok(())
}

fn check_route(st: &AppState, id: &str) -> Result<(), Refusal> {
    if st.cfg.retirement_floor.is_none() || st.cfg.token.is_empty() {
        return Err(err(
            StatusCode::CONFLICT,
            "retirement_disabled",
            "permanent retirement requires retirement_floor and a fleet API token",
        ));
    }
    if !api::valid_id(id) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid",
            "invalid stable host ID",
        ));
    }
    Ok(())
}

fn committed_receipt(
    st: &AppState,
    reg: &Registry,
    id: &str,
) -> Result<api::HostRetirement, Refusal> {
    if reg.hosts.contains_key(id) {
        return Err(err(
            StatusCode::CONFLICT,
            "host_member",
            format!("host {id} is still registered"),
        ));
    }
    let Some(t) = reg.retirements.get(id) else {
        return Err(err(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("no permanent retirement for host {id}"),
        ));
    };
    if st.written_rev.load(Acquire) < t.revision.max(1) {
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "retirement_pending",
            "the retirement is not yet confirmed on disk; use read-only receipt recovery",
        ));
    }
    Ok(api::HostRetirement {
        host_id: id.to_owned(),
        retirement_id: t.retirement_id.clone(),
        retired_at: t.retired_at,
        tls_fingerprint: t.tls_fingerprint.clone(),
        member: false,
    })
}

fn no_store(value: impl Serialize) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Json(value)).into_response()
}

fn receipt(st: &AppState, reg: &Registry, id: &str) -> Result<Response, Refusal> {
    committed_receipt(st, reg, id).map(no_store)
}

pub(super) async fn get(State(st): S, Path(id): Path<String>) -> Result<Response, Refusal> {
    check_route(&st, &id)?;
    receipt(&st, &st.reg.lock().unwrap(), &id)
}

pub(super) async fn floor(State(st): S, Path(id): Path<String>) -> Result<Response, Refusal> {
    check_route(&st, &id)?;
    let receipt = committed_receipt(&st, &st.reg.lock().unwrap(), &id)?;
    if !matches!(
        st.cfg.loaded_identity,
        api::LoadedConfigIdentity::File { .. }
    ) || st
        .cfg
        .retirement_floor
        .as_ref()
        .and_then(|floor| floor.get(&id))
        != Some(&receipt.retirement_id)
    {
        return Err(err(
            StatusCode::CONFLICT,
            "retirement_floor_unconfirmed",
            "the loaded fleet configuration does not confirm this retirement",
        ));
    }
    Ok(no_store(api::HostRetirementFloor {
        receipt,
        retirement_floor_version: 1,
    }))
}

pub(super) async fn post(State(st): S, Path(id): Path<String>) -> Result<Response, Refusal> {
    check_route(&st, &id)?;
    {
        let mut reg = st.reg.lock().unwrap();
        if reg.retirements.contains_key(&id) {
            return receipt(&st, &reg, &id);
        }
        let Some(host) = reg.hosts.get(&id) else {
            return receipt(&st, &reg, &id);
        };
        if host.withdrawn() {
            return Err(enrollment::held());
        }
        if st.cfg.execution.as_ref().is_some_and(|e| e.host_id == id) {
            return Err(err(
                StatusCode::CONFLICT,
                "host_execution_bound",
                format!("host {id} is configured for this fleet's execution listener"),
            ));
        }
        let _upgrade = st.upgrade.try_lock().map_err(|_| {
            err(
                StatusCode::CONFLICT,
                "host_upgrade_busy",
                "a host upgrade is pending or running; nothing retired",
            )
        })?;
        let observed = host.retirement_observation.is_some_and(|report| {
            report.empty
                && st
                    .policy
                    .down_after
                    .to_std()
                    .is_ok_and(|limit| report.started.elapsed() <= limit)
        });
        if !matches!(host.state.as_str(), "ready" | "draining" | "retiring")
            || host.capacity.memory_mb == 0
            || !observed
            || host.machines != 0
            || !host.namespaces.is_empty()
            || !host.holds.is_empty()
            || reg.machines.values().any(|h| h == &id)
            || reg.namespaces.values().any(|h| h == &id)
            || crate::create_replay::host_unresolved(&reg, &id)
        {
            return Err(err(
                StatusCode::CONFLICT,
                "host_not_empty",
                format!("host {id} must be recently seen and have no machines, namespaces, holds or unresolved dispatch"),
            ));
        }
        let tls_fingerprint = (!host.tls_fingerprint.is_empty())
            .then(|| api::tls::parse_fingerprint(&host.tls_fingerprint))
            .transpose()
            .map_err(|_| {
                err(
                    StatusCode::CONFLICT,
                    "host_identity",
                    format!("host {id} has an invalid certificate fingerprint"),
                )
            })?;
        reg.forget(&id);
        let revision = reg.rev() + 1;
        reg.retirements.insert(
            id.clone(),
            Tombstone {
                retirement_id: format!("{:032x}", rand::random::<u128>()),
                retired_at: Utc::now(),
                tls_fingerprint,
                revision,
            },
        );
    }
    st.save().await.map_err(registry_error)?;
    receipt(&st, &st.reg.lock().unwrap(), &id)
}
