//! Permanent settlement of stopped moves after a participant is lost (ADR 0184).

use super::*;
use api::move_reader::{FleetMove, FleetPhase, HostMove, HostPhase, MoveIdentity};
use serde::{Deserialize, Serialize};
use std::sync::atomic::Acquire;

const MAX_OPERATIONS: usize = 4096;

fn guard_unrelated_work(
    reg: &Registry,
    id: &str,
    operations: &[MoveIdentity],
) -> Result<(), Refusal> {
    let host = reg.hosts.get(id).ok_or_else(|| {
        refusal(
            StatusCode::CONFLICT,
            "host_changed",
            "lost host membership changed",
        )
    })?;
    let move_machines: std::collections::HashSet<_> = operations
        .iter()
        .map(|operation| operation.machine.as_str())
        .collect();
    let expected_host_machines: Vec<_> = operations
        .iter()
        .filter(|operation| {
            operation.source == id
                || (operation.target == id
                    && reg.fenced_moves.iter().any(|entry| {
                        entry.identity.operation == operation.operation
                            && entry.phase == FleetPhase::Published
                    }))
        })
        .collect();
    let expected_namespaces: std::collections::HashSet<_> = expected_host_machines
        .iter()
        .map(|operation| operation.namespace.as_str())
        .collect();
    let expected_machines: std::collections::HashSet<_> = expected_host_machines
        .iter()
        .map(|operation| operation.machine.as_str())
        .collect();
    if host.machines as usize != expected_machines.len()
        || !host.holds.is_empty()
        || host
            .namespaces
            .iter()
            .any(|ns| !expected_namespaces.contains(ns.as_str()))
        || host.namespaces.len() != expected_namespaces.len()
        || reg.machines.iter().any(|(machine, owner)| {
            owner == id
                && !expected_machines.contains(machine.as_str())
                && !move_machines.contains(machine.as_str())
        })
        || reg.namespaces.iter().any(|(ns, owner)| {
            owner == id
                && !expected_namespaces.contains(ns.as_str())
                && !operations
                    .iter()
                    .any(|operation| operation.namespace == *ns)
        })
        || crate::create_replay::host_unresolved(reg, id)
    {
        return Err(refusal(
            StatusCode::CONFLICT,
            "host_has_unrelated_work",
            "the lost host has ordinary workloads, holds or unresolved dispatches outside the exact move set",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Claim {
    pub acknowledge_permanent_loss: bool,
    pub expected_predecessor: retirement::ExpectedPredecessor,
    pub operations: Vec<MoveIdentity>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct LossIntent {
    claim: Claim,
    retirement_id: String,
    #[serde(default)]
    outcomes: Vec<LossOutcome>,
    #[serde(default)]
    finalized: bool,
    #[serde(skip)]
    revision: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct LossOutcome {
    pub survivor: HostMove,
    pub fleet: FleetMove,
}

#[derive(Serialize)]
struct Receipt {
    host_id: String,
    retirement_id: String,
    operations: Vec<MoveIdentity>,
    outcomes: Vec<LossOutcome>,
    member: bool,
}

struct SurvivorEvidence {
    id: String,
    state: String,
    last_seen: chrono::DateTime<Utc>,
    url: String,
    token: String,
    tls_fingerprint: String,
    enrollment_id: Option<String>,
}

impl SurvivorEvidence {
    fn from_host(host: &HostRec) -> Self {
        Self {
            id: host.id.clone(),
            state: host.state.clone(),
            last_seen: host.last_seen.clone(),
            url: host.url.clone(),
            token: host.token.clone(),
            tls_fingerprint: host.tls_fingerprint.clone(),
            enrollment_id: host
                .enrollment
                .as_ref()
                .map(enrollment::Enrollment::id)
                .map(str::to_owned),
        }
    }

    fn matches(&self, host: &HostRec) -> bool {
        self.id == host.id
            && self.state == host.state
            && self.last_seen == host.last_seen
            && self.url == host.url
            && self.token == host.token
            && self.tls_fingerprint == host.tls_fingerprint
            && self.enrollment_id.as_deref()
                == host.enrollment.as_ref().map(enrollment::Enrollment::id)
    }
}

fn refusal(status: StatusCode, code: &'static str, message: impl Into<String>) -> Refusal {
    err(status, code, message)
}

fn enabled(st: &AppState, id: &str) -> Result<(), Refusal> {
    if st.cfg.token.is_empty() || st.cfg.retirement_floor.is_none() {
        return Err(refusal(
            StatusCode::CONFLICT,
            "retirement_disabled",
            "permanent loss requires a fleet API token and configured retirement_floor",
        ));
    }
    if !api::valid_id(id) {
        return Err(refusal(
            StatusCode::BAD_REQUEST,
            "invalid",
            "invalid host ID",
        ));
    }
    Ok(())
}

fn host_identity_pin(pin: &str) -> Result<String, Refusal> {
    if pin.is_empty() {
        Ok(String::new())
    } else {
        api::tls::parse_fingerprint(pin)
            .map_err(|_| refusal(StatusCode::CONFLICT, "host_identity", "invalid host pin"))
    }
}

pub(super) async fn receipt(State(st): S, Path(id): Path<String>) -> Result<Response, Refusal> {
    enabled(&st, &id)?;
    let reg = st.reg.lock().unwrap();
    let loss = reg.peer_losses.get(&id).ok_or_else(|| {
        refusal(
            StatusCode::NOT_FOUND,
            "not_found",
            "no permanent-loss receipt",
        )
    })?;
    if !loss.finalized || st.written_rev.load(Acquire) < loss.revision.max(1) {
        return Err(refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            "loss_pending",
            "permanent-loss settlement is not yet confirmed on disk",
        ));
    }
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(Receipt {
            host_id: id,
            retirement_id: loss.retirement_id.clone(),
            operations: loss.claim.operations.clone(),
            outcomes: loss.outcomes.clone(),
            member: false,
        }),
    )
        .into_response())
}

pub(super) async fn declare(
    State(st): S,
    Path(id): Path<String>,
    Json(mut claim): Json<Claim>,
) -> Result<Response, Refusal> {
    enabled(&st, &id)?;
    if !claim.acknowledge_permanent_loss || claim.operations.len() > MAX_OPERATIONS {
        return Err(refusal(
            StatusCode::BAD_REQUEST,
            "invalid",
            "permanent-loss acknowledgement and a bounded complete operation set are required",
        ));
    }
    claim.expected_predecessor.validate()?;
    claim
        .operations
        .sort_by(|a, b| a.operation.cmp(&b.operation));
    let mut ids = std::collections::HashSet::new();
    if claim.operations.iter().any(|op| {
        !op.valid() || (op.source != id && op.target != id) || !ids.insert(op.operation.as_str())
    }) {
        return Err(refusal(
            StatusCode::BAD_REQUEST,
            "invalid",
            "operation identities must be valid, unique and include the lost host",
        ));
    }

    let (host, complete, new_claim) = {
        let reg = st.reg.lock().unwrap();
        if let Some(loss) = reg.peer_losses.get(&id) {
            if loss.claim != claim {
                return Err(refusal(
                    StatusCode::CONFLICT,
                    "loss_claim_conflict",
                    "a different loss claim already exists",
                ));
            }
            if loss.finalized {
                (None, true, false)
            } else {
                let host = reg.hosts.get(&id).ok_or_else(|| {
                    refusal(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "loss_pending",
                        "lost host membership disappeared before finalization",
                    )
                })?;
                (Some(host.clone()), false, false)
            }
        } else {
            let host = reg
                .hosts
                .get(&id)
                .ok_or_else(|| refusal(StatusCode::NOT_FOUND, "not_found", "host not found"))?;
            if host.withdrawn()
                || host.state == "upgrading"
                || st.cfg.execution.as_ref().is_some_and(|e| e.host_id == id)
            {
                return Err(refusal(
                    StatusCode::CONFLICT,
                    "host_busy",
                    "withdrawn, upgrading or execution-bound hosts cannot be declared lost",
                ));
            }
            let enrollment_id = host.enrollment.as_ref().map(enrollment::Enrollment::id);
            let pin = if host.tls_fingerprint.is_empty() {
                String::new()
            } else {
                api::tls::parse_fingerprint(&host.tls_fingerprint).map_err(|_| {
                    refusal(
                        StatusCode::CONFLICT,
                        "host_identity",
                        "invalid host fingerprint",
                    )
                })?
            };
            if !claim.expected_predecessor.matches(&pin, enrollment_id) {
                return Err(refusal(
                    StatusCode::CONFLICT,
                    "predecessor_mismatch",
                    "the expected predecessor identity does not match",
                ));
            }
            let actual: Vec<_> = reg
                .fenced_moves
                .iter()
                .filter(|m| m.identity.source == id || m.identity.target == id)
                .map(|m| m.identity.clone())
                .collect();
            let mut actual = actual;
            actual.sort_by(|a, b| a.operation.cmp(&b.operation));
            if actual != claim.operations {
                return Err(refusal(
                    StatusCode::CONFLICT,
                    "operation_set_changed",
                    "the complete operation set differs from the registry",
                ));
            }
            guard_unrelated_work(&reg, &id, &claim.operations)?;
            (Some(host.clone()), false, true)
        }
    };
    if complete {
        st.save().await.map_err(registry_error)?;
        return receipt(State(st), Path(id)).await;
    }
    let host = host.expect("new claim has a registered host");
    if host.withdrawn()
        || host.state == "upgrading"
        || st.cfg.execution.as_ref().is_some_and(|e| e.host_id == id)
    {
        return Err(refusal(
            StatusCode::CONFLICT,
            "host_busy",
            "withdrawn, upgrading or execution-bound hosts cannot be declared lost",
        ));
    }
    let enrollment_id = host.enrollment.as_ref().map(enrollment::Enrollment::id);
    let pin = host_identity_pin(&host.tls_fingerprint)?;
    if !claim.expected_predecessor.matches(&pin, enrollment_id) {
        return Err(refusal(
            StatusCode::CONFLICT,
            "predecessor_mismatch",
            "the expected predecessor identity does not match",
        ));
    }
    if let Err(reason) =
        vacate::unreachable_by_connect(&host.url, std::time::Duration::from_secs(3)).await
    {
        return Err(refusal(
            StatusCode::CONFLICT,
            "host_reachable_or_unknown",
            format!("cannot prove the host unreachable: {reason}"),
        ));
    }

    {
        let mut reg = st.reg.lock().unwrap();
        let current = reg.hosts.get(&id).ok_or_else(|| {
            refusal(
                StatusCode::CONFLICT,
                "host_changed",
                "host membership changed",
            )
        })?;
        if current.url != host.url
            || current.last_seen != host.last_seen
            || current.state != host.state
            || current.token != host.token
            || current.tls_fingerprint != host.tls_fingerprint
            || current.enrollment.as_ref().map(enrollment::Enrollment::id)
                != host.enrollment.as_ref().map(enrollment::Enrollment::id)
        {
            return Err(refusal(
                StatusCode::CONFLICT,
                "host_changed",
                "host identity changed during loss preflight",
            ));
        }
        let actual: Vec<_> = reg
            .fenced_moves
            .iter()
            .filter(|m| m.identity.source == id || m.identity.target == id)
            .map(|m| m.identity.clone())
            .collect();
        let mut actual = actual;
        actual.sort_by(|a, b| a.operation.cmp(&b.operation));
        if actual != claim.operations {
            return Err(refusal(
                StatusCode::CONFLICT,
                "operation_set_changed",
                "the operation set changed during loss preflight",
            ));
        }
        guard_unrelated_work(&reg, &id, &claim.operations)?;
        if reg.peer_losses.iter().any(|(other_host, other)| {
            other_host != &id
                && other.claim.operations.iter().any(|op| {
                    claim.operations.iter().any(|mine| {
                        mine.operation == op.operation
                            || mine.machine == op.machine
                            || mine.namespace == op.namespace
                            || mine.endpoints.iter().any(|ep| op.endpoints.contains(ep))
                    })
                })
        }) {
            return Err(refusal(
                StatusCode::CONFLICT,
                "loss_claim_overlap",
                "another pending permanent-loss claim overlaps this operation set",
            ));
        }
        if new_claim {
            reg.peer_losses.insert(
                id.clone(),
                LossIntent {
                    claim: claim.clone(),
                    retirement_id: format!("{:032x}", rand::random::<u128>()),
                    outcomes: Vec::new(),
                    finalized: false,
                    revision: 0,
                },
            );
        } else if reg
            .peer_losses
            .get(&id)
            .is_none_or(|loss| loss.claim != claim)
        {
            return Err(refusal(
                StatusCode::CONFLICT,
                "loss_claim_conflict",
                "the durable loss claim changed during preflight",
            ));
        }
    }
    st.save().await.map_err(registry_error)?;

    // The durable intent precedes every mutating survivor call. A failure remains unresolved
    // and can only be resumed by replaying this exact claim.
    let result = settle_survivors(&st, &id, &claim).await;
    if result.is_err() {
        return Err(refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            "loss_pending",
            "survivor evidence is incomplete or contradictory; the durable claim remains pending",
        ));
    }
    let (outcomes, survivor_evidence) = result.expect("checked above");
    if vacate::unreachable_by_connect(&host.url, std::time::Duration::from_secs(3))
        .await
        .is_err()
    {
        return Err(refusal(
            StatusCode::CONFLICT,
            "host_reachable_or_unknown",
            "the lost host became reachable or its reachability is indeterminate",
        ));
    }
    {
        let mut reg = st.reg.lock().unwrap();
        let current = reg.hosts.get(&id).ok_or_else(|| {
            refusal(
                StatusCode::CONFLICT,
                "host_changed",
                "host membership changed",
            )
        })?;
        if current.url != host.url
            || current.last_seen != host.last_seen
            || current.state != host.state
            || current.token != host.token
            || current.tls_fingerprint != host.tls_fingerprint
            || current.enrollment.as_ref().map(enrollment::Enrollment::id)
                != host.enrollment.as_ref().map(enrollment::Enrollment::id)
        {
            return Err(refusal(
                StatusCode::CONFLICT,
                "host_changed",
                "host identity changed",
            ));
        }
        let loss = reg.peer_losses.get(&id).ok_or_else(|| {
            refusal(
                StatusCode::CONFLICT,
                "loss_pending",
                "loss intent disappeared",
            )
        })?;
        if loss.claim != claim {
            return Err(refusal(
                StatusCode::CONFLICT,
                "loss_claim_conflict",
                "loss claim changed",
            ));
        }
        let actual: Vec<_> = reg
            .fenced_moves
            .iter()
            .filter(|m| m.identity.source == id || m.identity.target == id)
            .map(|m| m.identity.clone())
            .collect();
        let mut actual = actual;
        actual.sort_by(|a, b| a.operation.cmp(&b.operation));
        if actual != claim.operations {
            return Err(refusal(
                StatusCode::CONFLICT,
                "operation_set_changed",
                "the operation set changed before finalization",
            ));
        }
        if survivor_evidence.iter().any(|evidence| {
            reg.hosts
                .get(&evidence.id)
                .is_none_or(|current| !evidence.matches(current))
        }) {
            return Err(refusal(
                StatusCode::CONFLICT,
                "survivor_changed",
                "a survivor identity changed after its durable move receipt",
            ));
        }
        guard_unrelated_work(&reg, &id, &claim.operations)?;
        for outcome in &outcomes {
            if let Some(previous) = reg
                .fenced_moves
                .iter()
                .find(|m| m.identity.operation == outcome.fleet.identity.operation)
            {
                let compatible = match previous.phase {
                    FleetPhase::Published | FleetPhase::Aborted
                        if previous.phase.owner(&previous.identity) == Some(id.as_str())
                            && outcome.fleet.phase == FleetPhase::Lost =>
                    {
                        true
                    }
                    FleetPhase::Published => outcome.fleet.phase == FleetPhase::Published,
                    FleetPhase::Aborted => outcome.fleet.phase == FleetPhase::Aborted,
                    FleetPhase::Lost => outcome.fleet.phase == FleetPhase::Lost,
                    FleetPhase::Preparing | FleetPhase::Routed => true,
                };
                if !compatible {
                    return Err(refusal(
                        StatusCode::CONFLICT,
                        "settled_phase_conflict",
                        "survivor evidence conflicts with a previously settled fleet phase",
                    ));
                }
            }
        }
        let retirement_id = loss.retirement_id.clone();
        let pin = (!current.tls_fingerprint.is_empty())
            .then(|| api::tls::parse_fingerprint(&current.tls_fingerprint))
            .transpose()
            .map_err(|_| refusal(StatusCode::CONFLICT, "host_identity", "invalid host pin"))?;
        let enrollment_id = current
            .enrollment
            .as_ref()
            .map(enrollment::Enrollment::id)
            .map(str::to_owned);
        for outcome in &outcomes {
            reg.fenced_moves
                .insert(
                    outcome.fleet.identity.machine.clone(),
                    outcome.fleet.clone(),
                )
                .map_err(registry_error)?;
        }
        reg.settle_fences();
        reg.forget_peer_loss(&id);
        let revision = reg.rev() + 1;
        reg.retirements.insert(
            id.clone(),
            retirement::tombstone(pin, enrollment_id.as_deref(), revision, retirement_id),
        );
        let loss = reg.peer_losses.get_mut(&id).expect("intent retained");
        loss.outcomes = outcomes;
        loss.finalized = true;
        loss.revision = revision;
    }
    st.save().await.map_err(registry_error)?;
    receipt(State(st), Path(id)).await
}

async fn settle_survivors(
    st: &Arc<AppState>,
    lost_host: &str,
    claim: &Claim,
) -> Result<(Vec<FleetMove>, Vec<SurvivorEvidence>), Refusal> {
    let mut outcomes = Vec::with_capacity(claim.operations.len());
    let mut survivors = Vec::with_capacity(claim.operations.len());
    for identity in &claim.operations {
        let survivor_id = if identity.source == lost_host {
            &identity.target
        } else {
            &identity.source
        };
        let host = st
            .reg
            .lock()
            .unwrap()
            .hosts
            .get(survivor_id)
            .cloned()
            .ok_or_else(|| {
                refusal(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "survivor_unknown",
                    "survivor is not registered",
                )
            })?;
        survivors.push(SurvivorEvidence::from_host(&host));
        if host.state == "down" || host.withdrawn() {
            return Err(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "survivor_unknown",
                "survivor is unavailable",
            ));
        }
        let path = "/v1/status";
        let status = pinned_request(st, &host, Method::GET, path)?
            .send()
            .await
            .map_err(|e| {
                refusal(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "survivor_unknown",
                    e.to_string(),
                )
            })?;
        if !status.status().is_success() {
            return Err(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "survivor_unknown",
                "survivor status failed",
            ));
        }
        let status: serde_json::Value = status.json().await.map_err(|e| {
            refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "survivor_unknown",
                e.to_string(),
            )
        })?;
        let daemon = status["host_id"].as_str().ok_or_else(|| {
            refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "survivor_unknown",
                "survivor status lacks daemon identity",
            )
        })?;
        let req = api::move_reader::SettlePeerLoss {
            identity: identity.clone(),
            daemon: daemon.to_owned(),
            lost_host: lost_host.to_owned(),
        };
        let path = api::move_reader::SETTLE_PEER_LOSS_PATH;
        let response = pinned_request(st, &host, Method::POST, path)?
            .json(&req)
            .send()
            .await
            .map_err(|e| {
                refusal(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "survivor_unknown",
                    e.to_string(),
                )
            })?;
        if !response.status().is_success() {
            return Err(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "survivor_unknown",
                "survivor settlement is not confirmed",
            ));
        }
        let proof: HostMove = response.json().await.map_err(|e| {
            refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "survivor_unknown",
                e.to_string(),
            )
        })?;
        let phase = validate_proof(&proof, identity, daemon, lost_host)?;
        let format = proof.format;
        outcomes.push(LossOutcome {
            survivor: proof,
            fleet: FleetMove {
                format,
                identity: identity.clone(),
                phase,
            },
        });
    }
    Ok((outcomes, survivors))
}

fn validate_proof(
    proof: &HostMove,
    identity: &MoveIdentity,
    daemon: &str,
    lost_host: &str,
) -> Result<FleetPhase, Refusal> {
    if proof.identity != *identity || proof.daemon != daemon {
        return Err(refusal(
            StatusCode::CONFLICT,
            "survivor_conflict",
            "survivor receipt identity differs",
        ));
    }
    disposition(identity, lost_host, proof.phase)
}

fn disposition(
    identity: &MoveIdentity,
    lost_host: &str,
    phase: HostPhase,
) -> Result<FleetPhase, Refusal> {
    if identity.source == lost_host {
        match phase {
            HostPhase::TargetPublished => Ok(FleetPhase::Published),
            HostPhase::TargetAbandoned | HostPhase::TargetAborted => Ok(FleetPhase::Lost),
            _ => Err(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "survivor_pending",
                "target disposition is not durable",
            )),
        }
    } else {
        match phase {
            HostPhase::SourceAborted => Ok(FleetPhase::Aborted),
            HostPhase::SourceFenced | HostPhase::SourceRetired => Ok(FleetPhase::Lost),
            _ => Err(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "survivor_pending",
                "source disposition is not durable",
            )),
        }
    }
}

fn pinned_request(
    st: &AppState,
    host: &HostRec,
    method: Method,
    path: &str,
) -> Result<reqwest::RequestBuilder, Refusal> {
    forward::request_on(
        st.client_without_redirects(host),
        host,
        method,
        forward::HostRoute::Forward(path),
        &HeaderMap::new(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(source: &str, target: &str) -> MoveIdentity {
        MoveIdentity {
            operation: "mv_1".into(),
            machine: "m_1".into(),
            namespace: "ns".into(),
            stopped_version: 7,
            source: source.into(),
            target: target.into(),
            endpoints: vec!["ep_1".into()],
        }
    }

    #[test]
    fn settlement_requires_a_terminal_survivor_disposition() {
        let lost_source = identity("h_lost", "h_live");
        assert_eq!(
            disposition(&lost_source, "h_lost", HostPhase::TargetPublished).unwrap(),
            FleetPhase::Published
        );
        assert_eq!(
            disposition(&lost_source, "h_lost", HostPhase::TargetAbandoned).unwrap(),
            FleetPhase::Lost
        );
        assert!(disposition(&lost_source, "h_lost", HostPhase::TargetStaged).is_err());

        let lost_target = identity("h_live", "h_lost");
        assert_eq!(
            disposition(&lost_target, "h_lost", HostPhase::SourceAborted).unwrap(),
            FleetPhase::Aborted
        );
        assert_eq!(
            disposition(&lost_target, "h_lost", HostPhase::SourceFenced).unwrap(),
            FleetPhase::Lost
        );
        assert!(disposition(&lost_target, "h_lost", HostPhase::SourceHeld).is_err());
    }

    #[test]
    fn durable_loss_intent_round_trips_the_exact_claim_and_results() {
        let claim = Claim {
            acknowledge_permanent_loss: true,
            expected_predecessor: retirement::ExpectedPredecessor {
                tls_fingerprint: String::new(),
                enrollment_id: Some("en_1".into()),
            },
            operations: vec![identity("h_lost", "h_live")],
        };
        let intent = LossIntent {
            claim: claim.clone(),
            retirement_id: "0123456789abcdef0123456789abcdef".into(),
            outcomes: vec![LossOutcome {
                survivor: HostMove {
                    format: api::move_reader::Format::V1,
                    identity: claim.operations[0].clone(),
                    daemon: "daemon_1".into(),
                    phase: HostPhase::SourceFenced,
                    cleanup_parent_guid: None,
                },
                fleet: FleetMove {
                    format: api::move_reader::Format::V1,
                    identity: claim.operations[0].clone(),
                    phase: FleetPhase::Lost,
                },
            }],
            finalized: true,
            revision: 17,
        };
        let bytes = serde_json::to_vec(&intent).unwrap();
        let recovered: LossIntent = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(recovered.claim, claim);
        assert_eq!(recovered.retirement_id, intent.retirement_id);
        assert_eq!(recovered.outcomes, intent.outcomes);
    }

    #[test]
    fn survivor_receipt_must_bind_exact_identity_and_current_daemon() {
        let identity = identity("h_lost", "h_live");
        let proof = HostMove {
            format: api::move_reader::Format::V1,
            identity: identity.clone(),
            daemon: "daemon_1".into(),
            phase: HostPhase::TargetPublished,
            cleanup_parent_guid: None,
        };
        assert_eq!(
            validate_proof(&proof, &identity, "daemon_1", "h_lost").unwrap(),
            FleetPhase::Published
        );
        assert!(validate_proof(&proof, &identity, "daemon_2", "h_lost").is_err());
        let mut wrong = identity.clone();
        wrong.stopped_version += 1;
        assert!(validate_proof(&proof, &wrong, "daemon_1", "h_lost").is_err());
    }
}
