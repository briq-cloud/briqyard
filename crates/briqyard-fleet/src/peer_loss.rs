//! Permanent settlement of stopped moves after a participant is lost (ADR 0187).

use super::*;
use api::move_reader::{
    loss_disposition, FleetMove, FleetPhase, HostLossClaim as Claim,
    HostLossOutcome as LossOutcome, HostLossReceipt as Receipt, HostMove, HostPhase, MoveIdentity,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Acquire;

pub(crate) mod survivors;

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
    let expected_namespaces: std::collections::HashSet<_> = operations
        .iter()
        .map(|operation| operation.namespace.as_str())
        .collect();
    let indexed_machines = reg
        .machines
        .iter()
        .filter(|(machine, owner)| *owner == id && move_machines.contains(machine.as_str()))
        .count();
    if host.machines > indexed_machines
        || !host.holds.is_empty()
        || host
            .namespaces
            .iter()
            .any(|ns| !expected_namespaces.contains(ns.as_str()))
        || reg
            .machines
            .iter()
            .any(|(machine, owner)| owner == id && !move_machines.contains(machine.as_str()))
        || reg
            .namespaces
            .iter()
            .any(|(ns, owner)| owner == id && !expected_namespaces.contains(ns.as_str()))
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

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LossIntent {
    pub(super) claim: Claim,
    pub(super) retirement_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) survivors: Option<BTreeMap<String, survivors::Binding>>,
    #[serde(default)]
    pub(super) outcomes: Vec<LossOutcome>,
    #[serde(default)]
    pub(super) finalized: bool,
    #[serde(skip)]
    pub(super) seal_verified: bool,
    #[serde(skip)]
    revision: u64,
}

impl LossIntent {
    pub(crate) fn pending(&self) -> bool {
        !self.finalized || !self.seal_verified
    }

    pub(super) fn validate_loaded(&self, reg: &Registry, id: &str) -> Result<()> {
        anyhow::ensure!(
            api::valid_host_operation_id(&self.retirement_id) && self.claim.valid_for(id),
            "invalid stopped-move loss claim"
        );
        if let Some(survivors) = &self.survivors {
            anyhow::ensure!(
                survivors
                    .keys()
                    .map(String::as_str)
                    .eq(survivors::ids(&self.claim, id))
                    && survivors.values().all(survivors::Binding::valid)
                    && self.outcomes.iter().all(|outcome| {
                        survivors
                            .get(survivors::surviving_host(&outcome.fleet.identity, id))
                            .is_some_and(|binding| binding.daemon == outcome.survivor.daemon)
                    }),
                "stopped-move loss claim does not match its survivor bindings"
            );
        }
        let mut actual: Vec<_> = reg
            .fenced_moves
            .iter()
            .filter(|m| m.identity.source == id || m.identity.target == id)
            .collect();
        actual.sort_by(|a, b| a.identity.operation.cmp(&b.identity.operation));
        anyhow::ensure!(
            actual
                .iter()
                .map(|m| &m.identity)
                .eq(&self.claim.operations),
            "stopped-move loss claim does not match the registry move set"
        );
        if self.finalized {
            anyhow::ensure!(
                !reg.hosts.contains_key(id)
                    && reg
                        .retirements
                        .get(id)
                        .is_some_and(|t| t
                            .matches_loss(&self.retirement_id, &self.claim.expected_predecessor)),
                "finalized stopped-move loss lacks its exact host tombstone"
            );
        } else {
            let current = reg
                .hosts
                .get(id)
                .context("pending stopped-move loss host is missing")?;
            anyhow::ensure!(
                !reg.retirements.contains_key(id)
                    && host_identity_pin(&current.tls_fingerprint).is_ok_and(|pin| self
                        .claim
                        .expected_predecessor
                        .matches(
                            &pin,
                            current.enrollment.as_ref().map(enrollment::Enrollment::id)
                        )),
                "pending stopped-move loss has an inconsistent host membership"
            );
        }
        if !self.finalized && self.outcomes.is_empty() {
            return Ok(());
        }
        anyhow::ensure!(
            self.outcomes.len() == actual.len()
                && self.outcomes.iter().zip(actual).all(|(outcome, previous)| {
                    outcome.fleet.identity == previous.identity
                        && outcome.survivor.identity == previous.identity
                        && api::valid_id(&outcome.survivor.daemon)
                        && disposition(&previous.identity, id, outcome.survivor.phase)
                            .is_ok_and(|phase| phase == outcome.fleet.phase)
                        && if self.finalized {
                            outcome.fleet.phase == previous.phase
                        } else {
                            compatible(previous, id, outcome.fleet.phase)
                        }
                }),
            "stopped-move loss decision does not match its exact survivor evidence"
        );
        Ok(())
    }
}

fn compatible(previous: &FleetMove, lost_host: &str, outcome: FleetPhase) -> bool {
    previous
        .phase
        .allows_loss(&previous.identity, lost_host, outcome)
}

async fn anchor(
    st: &AppState,
    id: &str,
    fact: move_floor::LossFact,
    create: bool,
) -> Result<(), Refusal> {
    let loss = st
        .reg
        .lock()
        .unwrap()
        .peer_losses
        .get(id)
        .cloned()
        .context("staged stopped-move loss claim disappeared")
        .map_err(registry_error)?;
    let epoch = st
        .cfg
        .stopped_move_floor_epoch
        .as_deref()
        .context("stopped-move floor is not configured")
        .map_err(registry_error)?;
    let store = st
        .backup
        .as_ref()
        .context("stopped-move floor requires the fleet backup store")
        .map_err(registry_error)?
        .floor_store();
    move_floor::anchor_loss(epoch, store, id, fact, &loss, create)
        .await
        .map_err(registry_error)
}

fn refusal(status: StatusCode, code: &'static str, message: impl Into<String>) -> Refusal {
    err(status, code, message)
}

pub(super) fn guard_member(reg: &Registry, id: &str) -> Result<(), Refusal> {
    if reg.peer_loss_pending(id) {
        return Err(refusal(
            StatusCode::CONFLICT,
            "loss_pending",
            "host has a pending permanent-loss claim",
        ));
    }
    Ok(())
}

fn enabled(st: &AppState, id: &str) -> Result<(), Refusal> {
    if st.cfg.token.is_empty()
        || st.cfg.retirement_floor.is_none()
        || st.cfg.stopped_move_floor_epoch.is_none()
        || st.backup.is_none()
    {
        return Err(refusal(
            StatusCode::CONFLICT,
            "retirement_disabled",
            "permanent loss requires a fleet API token and configured retirement and move floors",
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
    let loss = {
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
        loss.clone()
    };
    if loss.survivors.is_some() {
        anchor(&st, &id, move_floor::LossFact::Survivors, false).await?;
    }
    anchor(&st, &id, move_floor::LossFact::Finalized, false).await?;
    {
        let mut reg = st.reg.lock().unwrap();
        let current = reg
            .peer_losses
            .get_mut(&id)
            .filter(|current| {
                current.finalized
                    && current.revision == loss.revision
                    && current.retirement_id == loss.retirement_id
                    && current.claim == loss.claim
                    && current.survivors == loss.survivors
                    && current.outcomes == loss.outcomes
            })
            .context("verified loss claim changed")
            .map_err(registry_error)?;
        if !current.seal_verified {
            current.seal_verified = true;
            reg.settle_fences();
        }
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
    claim
        .operations
        .sort_by(|a, b| a.operation.cmp(&b.operation));
    if !claim.valid_for(&id) {
        return Err(refusal(
            StatusCode::BAD_REQUEST,
            "invalid",
            "permanent-loss acknowledgement, exact predecessor and complete unique move identities are required",
        ));
    }
    let _turn = st.peer_loss_turn.lock().await;

    let (host, complete, expected_survivors) = {
        let reg = st.reg.lock().unwrap();
        if claim.operations.iter().any(|operation| {
            reg.stopped_move_decisions
                .get(&operation.machine)
                .is_some_and(|decision| !decision.verified())
        }) {
            return Err(refusal(
                StatusCode::CONFLICT,
                "move_decision_pending",
                "a normal stopped-move decision remains unverified",
            ));
        }
        if let Some(loss) = reg.peer_losses.get(&id) {
            if loss.claim != claim {
                return Err(refusal(
                    StatusCode::CONFLICT,
                    "loss_claim_conflict",
                    "a different loss claim already exists",
                ));
            }
            if loss.finalized {
                (None, true, None)
            } else {
                let host = reg.hosts.get(&id).ok_or_else(|| {
                    refusal(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "loss_pending",
                        "lost host membership disappeared before finalization",
                    )
                })?;
                let survivors = loss.survivors.clone().ok_or_else(|| {
                    refusal(
                        StatusCode::CONFLICT,
                        "loss_survivors_unbound",
                        "an older pending loss claim has no durable survivor bindings",
                    )
                })?;
                (Some(host.clone()), false, Some(survivors))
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
            (Some(host.clone()), false, None)
        }
    };
    if complete {
        st.save().await.map_err(registry_error)?;
        anchor(&st, &id, move_floor::LossFact::Finalized, true).await?;
        return receipt(State(st.clone()), Path(id)).await;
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
    let observed = survivors::observe(&st, &id, &claim, expected_survivors.as_ref()).await?;

    {
        let mut reg = st.reg.lock().unwrap();
        survivors::recheck(&reg, &observed)?;
        let current = reg.hosts.get(&id).ok_or_else(|| {
            refusal(
                StatusCode::CONFLICT,
                "host_changed",
                "host membership changed",
            )
        })?;
        if current.url != host.url
            || current.last_seen != host.last_seen
            || current.peer_replies != host.peer_replies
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
        if claim.operations.iter().any(|operation| {
            reg.stopped_move_decisions
                .get(&operation.machine)
                .is_some_and(|normal| {
                    let survivor = survivors::surviving_host(operation, &id);
                    observed.get(survivor).is_none_or(|peer| {
                        !normal.matches_loss(&id, &claim.expected_predecessor, &peer.binding)
                    })
                })
        }) {
            return Err(refusal(
                StatusCode::CONFLICT,
                "move_predecessor_changed",
                "loss participants differ from the normal stopped-move decision",
            ));
        }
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
        if expected_survivors.is_none() {
            reg.peer_losses.insert(
                id.clone(),
                LossIntent {
                    claim: claim.clone(),
                    retirement_id: format!("{:032x}", rand::random::<u128>()),
                    survivors: Some(
                        observed
                            .iter()
                            .map(|(id, member)| (id.clone(), member.binding.clone()))
                            .collect(),
                    ),
                    outcomes: Vec::new(),
                    finalized: false,
                    seal_verified: false,
                    revision: 0,
                },
            );
        } else if reg
            .peer_losses
            .get(&id)
            .is_none_or(|loss| loss.claim != claim || loss.survivors != expected_survivors)
        {
            return Err(refusal(
                StatusCode::CONFLICT,
                "loss_claim_conflict",
                "the durable loss claim changed during preflight",
            ));
        }
    }
    st.save().await.map_err(registry_error)?;
    anchor(&st, &id, move_floor::LossFact::Claim, true).await?;
    anchor(&st, &id, move_floor::LossFact::Survivors, true).await?;
    check_unreachable(
        &st,
        &host,
        "the host became reachable before settling its moves",
    )
    .await?;

    // The durable intent precedes every mutating survivor call. A failure remains unresolved
    // and can only be resumed by replaying this exact claim.
    let outcomes = survivors::settle(&st, &id, &claim, &observed).await?;
    check_unreachable(
        &st,
        &host,
        "the host became reachable after settling its moves",
    )
    .await?;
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
            || current.peer_replies != host.peer_replies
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
        survivors::recheck(&reg, &observed)?;
        guard_unrelated_work(&reg, &id, &claim.operations)?;
        for outcome in &outcomes {
            if let Some(previous) = reg
                .fenced_moves
                .iter()
                .find(|m| m.identity.operation == outcome.fleet.identity.operation)
            {
                if !compatible(previous, &id, outcome.fleet.phase) {
                    return Err(refusal(
                        StatusCode::CONFLICT,
                        "settled_phase_conflict",
                        "survivor evidence conflicts with a previously settled fleet phase",
                    ));
                }
            }
        }
        if !loss.outcomes.is_empty() && loss.outcomes != outcomes {
            return Err(refusal(
                StatusCode::CONFLICT,
                "loss_decision_changed",
                "survivor evidence differs from the staged loss decision",
            ));
        }
        reg.peer_losses
            .get_mut(&id)
            .expect("intent retained")
            .outcomes = outcomes.clone();
    }
    st.save().await.map_err(registry_error)?;
    anchor(&st, &id, move_floor::LossFact::Decision, true).await?;
    check_unreachable(
        &st,
        &host,
        "the host became reachable before publishing its loss decision",
    )
    .await?;
    {
        let mut reg = st.reg.lock().unwrap();
        let loss = reg
            .peer_losses
            .get(&id)
            .context("anchored loss disappeared")
            .map_err(registry_error)?;
        loss.validate_loaded(&reg, &id).map_err(registry_error)?;
        let current = reg.hosts.get(&id).expect("pending recorded host validated");
        survivors::recheck(&reg, &observed)?;
        if current.last_seen != host.last_seen
            || current.peer_replies != host.peer_replies
            || !survivors::same_member(&host, current)
        {
            return Err(refusal(
                StatusCode::CONFLICT,
                "host_changed",
                "a participant changed before publishing the loss decision",
            ));
        }
        guard_unrelated_work(&reg, &id, &claim.operations)?;
        let retirement_id = loss.retirement_id.clone();
        let pin = (!claim.expected_predecessor.tls_fingerprint.is_empty())
            .then(|| claim.expected_predecessor.tls_fingerprint.clone());
        let enrollment_id = claim.expected_predecessor.enrollment_id.as_deref();
        for outcome in &outcomes {
            reg.fenced_moves
                .insert(
                    outcome.fleet.identity.machine.clone(),
                    outcome.fleet.clone(),
                )
                .map_err(registry_error)?;
        }
        reg.forget_peer_loss(&id);
        let revision = reg.rev() + 1;
        reg.retirements.insert(
            id.clone(),
            retirement::tombstone(pin, enrollment_id, revision, retirement_id),
        );
        let loss = reg.peer_losses.get_mut(&id).expect("intent retained");
        loss.finalized = true;
        loss.revision = revision;
    }
    st.save().await.map_err(registry_error)?;
    anchor(&st, &id, move_floor::LossFact::Finalized, true).await?;
    receipt(State(st.clone()), Path(id)).await
}

async fn check_unreachable(st: &AppState, host: &HostRec, context: &str) -> Result<(), Refusal> {
    vacate::unreachable_by_connect(&host.url, std::time::Duration::from_secs(3))
        .await
        .map_err(|reason| {
            refusal(
                StatusCode::CONFLICT,
                "host_reachable_or_unknown",
                format!("{context} or its reachability is indeterminate: {reason}"),
            )
        })?;
    if st
        .reg
        .lock()
        .unwrap()
        .hosts
        .get(&host.id)
        .is_some_and(|current| current.peer_replies != host.peer_replies)
    {
        return Err(refusal(
            StatusCode::CONFLICT,
            "host_reachable_or_unknown",
            "the host replied during its loss declaration",
        ));
    }
    Ok(())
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
    loss_disposition(identity, lost_host, phase).ok_or_else(|| {
        refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            "survivor_pending",
            "survivor disposition is not durable",
        )
    })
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
            disposition(&lost_source, "h_lost", HostPhase::TargetPublished).ok(),
            Some(FleetPhase::Published)
        );
        assert_eq!(
            disposition(&lost_source, "h_lost", HostPhase::TargetAbandoned).ok(),
            Some(FleetPhase::Lost)
        );
        assert!(disposition(&lost_source, "h_lost", HostPhase::TargetStaged).is_err());

        let lost_target = identity("h_live", "h_lost");
        assert_eq!(
            disposition(&lost_target, "h_lost", HostPhase::SourceAborted).ok(),
            Some(FleetPhase::Aborted)
        );
        assert_eq!(
            disposition(&lost_target, "h_lost", HostPhase::SourceFenced).ok(),
            Some(FleetPhase::Lost)
        );
        assert!(disposition(&lost_target, "h_lost", HostPhase::SourceHeld).is_err());
    }

    #[test]
    fn durable_loss_intent_round_trips_the_exact_claim_and_results() {
        let claim = Claim {
            acknowledge_permanent_loss: true,
            expected_predecessor: api::move_reader::HostLossPredecessor {
                tls_fingerprint: String::new(),
                enrollment_id: Some("en_1".into()),
            },
            operations: vec![identity("h_lost", "h_live")],
        };
        let intent = LossIntent {
            claim: claim.clone(),
            retirement_id: "0123456789abcdef0123456789abcdef".into(),
            survivors: None,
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
            seal_verified: true,
            revision: 17,
        };
        let bytes = serde_json::to_vec(&intent).unwrap();
        let recovered: LossIntent = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(recovered.claim, claim);
        assert_eq!(recovered.retirement_id, intent.retirement_id);
        assert_eq!(recovered.outcomes, intent.outcomes);
        assert!(recovered.pending());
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
            validate_proof(&proof, &identity, "daemon_1", "h_lost").ok(),
            Some(FleetPhase::Published)
        );
        assert!(validate_proof(&proof, &identity, "daemon_2", "h_lost").is_err());
        let mut wrong = identity.clone();
        wrong.stopped_version += 1;
        assert!(validate_proof(&proof, &wrong, "daemon_1", "h_lost").is_err());
    }
}
