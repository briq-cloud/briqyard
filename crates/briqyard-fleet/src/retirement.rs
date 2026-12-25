use super::*;
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering::Acquire;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Tombstone {
    retirement_id: String,
    retired_at: chrono::DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tls_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    predecessor: Option<RecordedPredecessor>,
    #[serde(skip)]
    revision: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RecordedPredecessor {
    enrollment_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct ExpectedPredecessor {
    pub(super) tls_fingerprint: String,
    pub(super) enrollment_id: Option<String>,
}

impl ExpectedPredecessor {
    pub(super) fn validate(&self) -> Result<(), Refusal> {
        if self
            .enrollment_id
            .as_deref()
            .is_some_and(|id| !api::valid_host_operation_id(id))
            || if self.tls_fingerprint.is_empty() {
                self.enrollment_id.is_none()
            } else {
                !api::tls::parse_fingerprint(&self.tls_fingerprint)
                    .is_ok_and(|parsed| parsed == self.tls_fingerprint)
            }
        {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "invalid",
                "expected a canonical TLS fingerprint or an enrollment ID; both must match",
            ));
        }
        Ok(())
    }

    pub(super) fn matches(&self, pin: &str, enrollment_id: Option<&str>) -> bool {
        self.tls_fingerprint == pin && self.enrollment_id.as_deref() == enrollment_id
    }

    pub(super) fn matches_tombstone(&self, t: &Tombstone) -> Option<bool> {
        t.predecessor.as_ref().map(|r| {
            self.matches(
                t.tls_fingerprint.as_deref().unwrap_or_default(),
                r.enrollment_id.as_deref(),
            )
        })
    }
}

impl Tombstone {
    pub(super) fn matches_loss(
        &self,
        id: &str,
        predecessor: &api::move_reader::HostLossPredecessor,
    ) -> bool {
        self.retirement_id == id
            && self.predecessor.as_ref().is_some_and(|rec| {
                predecessor.matches(
                    self.tls_fingerprint.as_deref().unwrap_or_default(),
                    rec.enrollment_id.as_deref(),
                )
            })
    }
}

pub(super) fn tombstone(
    tls_fingerprint: Option<String>,
    enrollment_id: Option<&str>,
    revision: u64,
    retirement_id: String,
) -> Tombstone {
    Tombstone {
        retirement_id,
        retired_at: Utc::now(),
        tls_fingerprint,
        predecessor: Some(RecordedPredecessor {
            enrollment_id: enrollment_id.map(str::to_owned),
        }),
        revision,
    }
}

fn predecessor_mismatch() -> Refusal {
    err(
        StatusCode::CONFLICT,
        "predecessor_mismatch",
        "the fleet cannot confirm the expected predecessor identity",
    )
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
    expected: Option<&ExpectedPredecessor>,
) -> Result<api::HostRetirement, Refusal> {
    if reg.peer_losses.contains_key(id) {
        return Err(err(
            StatusCode::CONFLICT,
            "use_loss_receipt",
            "use the permanent-loss receipt for this host",
        ));
    }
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
    if let Some(expected) = expected {
        match expected.matches_tombstone(t) {
            Some(true) => {}
            Some(false) => return Err(predecessor_mismatch()),
            None => {
                return Err(err(
                    StatusCode::CONFLICT,
                    "predecessor_unknown",
                    "the tombstone does not record the predecessor's enrollment identity",
                ));
            }
        }
    }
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
    committed_receipt(st, reg, id, None).map(no_store)
}

pub(super) async fn get(State(st): S, Path(id): Path<String>) -> Result<Response, Refusal> {
    check_route(&st, &id)?;
    receipt(&st, &st.reg.lock().unwrap(), &id)
}

pub(super) async fn get_expected(
    State(st): S,
    Path(id): Path<String>,
    query: Result<Query<ExpectedPredecessor>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, Refusal> {
    check_route(&st, &id)?;
    let Query(expected) = query.map_err(|_| {
        err(
            StatusCode::BAD_REQUEST,
            "invalid",
            "expected tls_fingerprint and optional enrollment_id query fields",
        )
    })?;
    expected.validate()?;
    committed_receipt(&st, &st.reg.lock().unwrap(), &id, Some(&expected)).map(no_store)
}

pub(super) async fn floor(State(st): S, Path(id): Path<String>) -> Result<Response, Refusal> {
    check_route(&st, &id)?;
    let receipt = committed_receipt(&st, &st.reg.lock().unwrap(), &id, None)?;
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
    retire(st, id, None).await
}

pub(super) async fn post_expected(
    State(st): S,
    Path(id): Path<String>,
    Json(expected): Json<ExpectedPredecessor>,
) -> Result<Response, Refusal> {
    retire(st, id, Some(expected)).await
}

async fn retire(
    st: Arc<AppState>,
    id: String,
    expected: Option<ExpectedPredecessor>,
) -> Result<Response, Refusal> {
    check_route(&st, &id)?;
    if let Some(expected) = &expected {
        expected.validate()?;
    }
    {
        let mut reg = st.reg.lock().unwrap();
        crate::move_fence::guard_host_release(&reg, &id)?;
        if let Some(t) = reg.retirements.get(&id) {
            if expected
                .as_ref()
                .is_some_and(|expected| expected.matches_tombstone(t) != Some(true))
            {
                return Err(predecessor_mismatch());
            }
            return receipt(&st, &reg, &id);
        }
        let Some(host) = reg.hosts.get(&id) else {
            return receipt(&st, &reg, &id);
        };
        let enrollment_id = host.enrollment.as_ref().map(enrollment::Enrollment::id);
        if let Some(expected) = &expected {
            let matched = if host.tls_fingerprint.is_empty() {
                expected.matches("", enrollment_id)
            } else {
                api::tls::parse_fingerprint(&host.tls_fingerprint)
                    .is_ok_and(|pin| expected.matches(&pin, enrollment_id))
            };
            if !matched {
                return Err(predecessor_mismatch());
            }
        }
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
        let predecessor = Some(RecordedPredecessor {
            enrollment_id: enrollment_id.map(str::to_owned),
        });
        reg.forget(&id);
        let revision = reg.rev() + 1;
        reg.retirements.insert(
            id.clone(),
            Tombstone {
                retirement_id: format!("{:032x}", rand::random::<u128>()),
                retired_at: Utc::now(),
                tls_fingerprint,
                predecessor,
                revision,
            },
        );
    }
    st.save().await.map_err(registry_error)?;
    receipt(&st, &st.reg.lock().unwrap(), &id)
}
