use crate::{peer_loss::LossIntent, registry::Registry};
use anyhow::{Context, Result};
use briqyard_api::move_reader::{FleetPhase, Format, MoveIdentity};
use briqyard_objstore::ObjectStore;
use futures::{pin_mut, TryStreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;

mod normal;
mod writer;
pub(crate) use normal::{deserialize_decisions, NormalDecision};
pub(crate) use writer::start::maybe_start;

const BYTES: usize = 4096;
const LOCAL_FLOOR: &str = "required-stopped-move-epoch";

pub(super) fn verify_local(dir: &Path, epoch: Option<&str>) -> Result<bool> {
    let path = dir.join(LOCAL_FLOOR);
    let info = match std::fs::symlink_metadata(&path) {
        Ok(info) => info,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).context("inspect the local stopped-move floor"),
    };
    anyhow::ensure!(
        info.is_file() && info.len() <= BYTES as u64,
        "invalid local stopped-move floor"
    );
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(
        epoch.is_some_and(|e| e.as_bytes() == bytes),
        "configuration cannot remove or replace the required stopped-move floor epoch"
    );
    Ok(true)
}

pub(super) fn record_local(dir: &Path, epoch: Option<&str>) -> Result<()> {
    if verify_local(dir, epoch)? {
        return Ok(());
    }
    if let Some(epoch) = epoch {
        crate::write_registry(&dir.join(LOCAL_FLOOR), epoch.as_bytes())
            .context("persist the checked stopped-move floor epoch")?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Fact {
    Intent,
    Published,
    Aborted,
    Lost,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum LossFact {
    Claim,
    Survivors,
    Decision,
    Finalized,
}

impl LossFact {
    fn key(self) -> &'static str {
        match self {
            Self::Claim => "claim",
            Self::Survivors => "survivors",
            Self::Decision => "decision",
            Self::Finalized => "finalized",
        }
    }

    fn digest(self, loss: &LossIntent) -> Result<String> {
        match self {
            Self::Claim => digest(&(&loss.retirement_id, &loss.claim)),
            Self::Survivors => {
                let survivors = loss
                    .survivors
                    .as_ref()
                    .context("missing survivor bindings")?;
                digest(&(&loss.retirement_id, &loss.claim, survivors))
            }
            Self::Decision | Self::Finalized => {
                anyhow::ensure!(
                    !loss.outcomes.is_empty() && (self != Self::Finalized || loss.finalized),
                    "stopped-move loss decision must be staged"
                );
                if let Some(survivors) = &loss.survivors {
                    digest(&(&loss.retirement_id, &loss.claim, survivors, &loss.outcomes))
                } else {
                    digest(&(&loss.retirement_id, &loss.claim, &loss.outcomes))
                }
            }
        }
    }
}

impl Fact {
    fn key(self) -> &'static str {
        match self {
            Self::Intent => "intent",
            Self::Published | Self::Aborted => "decision",
            Self::Lost => "loss",
        }
    }

    fn outcome(phase: FleetPhase) -> Option<Self> {
        match phase {
            FleetPhase::Preparing | FleetPhase::Routed => None,
            FleetPhase::Published => Some(Self::Published),
            FleetPhase::Aborted => Some(Self::Aborted),
            FleetPhase::Lost => Some(Self::Lost),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    format: Format,
    epoch: String,
    operation: String,
    identity_digest: String,
    fact: Fact,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registration_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    decision_digest: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LossAnchor {
    format: Format,
    epoch: String,
    host: String,
    digest: String,
    fact: LossFact,
}

fn prefix(epoch: &str) -> String {
    format!("fleet/stopped-moves/{epoch}")
}

fn key(prefix: &str, operation: &str, fact: Fact) -> String {
    format!("{prefix}/{operation}/{}.json", fact.key())
}

fn identity_digest(identity: &MoveIdentity) -> Result<String> {
    digest(identity)
}

fn digest(value: &impl Serialize) -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(value)?)))
}

fn loss_key(prefix: &str, host: &str, fact: LossFact) -> String {
    format!("{prefix}/peer-loss/{host}/{}.json", fact.key())
}

pub(super) async fn anchor_loss(
    epoch: &str,
    store: &ObjectStore,
    host: &str,
    fact: LossFact,
    loss: &LossIntent,
    create: bool,
) -> Result<()> {
    let record = LossAnchor {
        format: Format::V1,
        epoch: epoch.to_owned(),
        host: host.to_owned(),
        digest: fact.digest(loss)?,
        fact,
    };
    let prefix = prefix(epoch);
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let epoch_key = format!("{prefix}/epoch");
        anyhow::ensure!(
            store.get_small_bytes(&epoch_key, BYTES).await? == epoch.as_bytes(),
            "trusted stopped-move floor epoch is missing or changed"
        );
        if fact == LossFact::Claim {
            for identity in &loss.claim.operations {
                let intent_key = key(&prefix, &identity.operation, Fact::Intent);
                let intent: Anchor =
                    serde_json::from_slice(&store.get_small_bytes(&intent_key, BYTES).await?)?;
                anyhow::ensure!(
                    intent.epoch == epoch
                        && intent.operation == identity.operation
                        && intent.fact == Fact::Intent
                        && intent.identity_digest == identity_digest(identity)?,
                    "stopped-move loss requires an exact anchored move intent"
                );
            }
        }
        let key = loss_key(&prefix, host, fact);
        let bytes = serde_json::to_vec(&record)?;
        if create {
            store.create_verified_bytes(&key, &bytes).await
        } else {
            anyhow::ensure!(
                store.get_small_bytes(&key, BYTES).await? == bytes,
                "stopped-move loss anchor differs"
            );
            Ok(())
        }
    })
    .await
    .context("stopped-move loss anchor write timed out")?
}

#[derive(Default)]
pub(super) struct EpochEvidence {
    sealed_losses: HashSet<String>,
    normal: HashSet<String>,
    writer_anchors: HashMap<(String, crate::backup::checkpoint::CheckpointPhase), String>,
}

pub(super) async fn verify(
    epoch: Option<&str>,
    store: Option<&ObjectStore>,
    registry: &Registry,
) -> Result<EpochEvidence> {
    let Some(epoch) = epoch else {
        anyhow::ensure!(
            registry.fenced_moves.is_empty()
                && registry.peer_losses.is_empty()
                && registry.stopped_move_decisions.is_empty()
                && !registry
                    .hosts
                    .values()
                    .any(|h| h.stopped_move_custody == Some(true)),
            "registry has stopped-move custody without a trusted move floor"
        );
        return Ok(EpochEvidence::default());
    };
    anyhow::ensure!(
        briqyard_api::valid_id(epoch),
        "invalid stopped-move floor epoch"
    );
    let store = store.context("stopped-move floor requires the trusted fleet backup store")?;
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        verify_epoch(epoch, store, registry),
    )
    .await
    .context("stopped-move floor check timed out")?
}

pub(super) async fn verify_startup(
    epoch: Option<&str>,
    store: Option<&ObjectStore>,
    registry: &mut Registry,
    persist: impl Fn(&Registry) -> Result<()>,
) -> Result<()> {
    let evidence = verify(epoch, store, registry).await?;
    for (host, loss) in &mut registry.peer_losses {
        loss.seal_verified = evidence.sealed_losses.contains(host);
    }
    if registry.stopped_move_decisions.is_empty() {
        return Ok(());
    }
    let (epoch, store) = epoch
        .zip(store)
        .context("trusted stopped-move floor not configured")?;
    let missing = evidence.normal.len() < registry.stopped_move_decisions.len();
    let can_repair = if missing {
        match persist(registry) {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(%error, "stopped-move decisions remain fenced without a durable registry");
                false
            }
        }
    } else {
        false
    };
    let mut next = registry.clone();
    let mut changed = false;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    for (machine, decision) in &mut next.stopped_move_decisions {
        let entry = next
            .fenced_moves
            .get_mut(machine)
            .context("normal stopped-move decision has no exact registry entry")?;
        if !evidence.normal.contains(machine) {
            if !can_repair {
                continue;
            }
            let anchor = decision.anchor(epoch, &entry.identity)?;
            let bytes = serde_json::to_vec(&anchor)?;
            let path = key(&prefix(epoch), &anchor.operation, anchor.fact);
            let result =
                tokio::time::timeout_at(deadline, store.create_verified_bytes(&path, &bytes))
                    .await
                    .context("normal stopped-move decision recovery timed out")
                    .and_then(|result| result);
            if result.is_err() {
                tracing::warn!(
                    operation = %anchor.operation,
                    "normal stopped-move decision remains fenced without an exact anchor"
                );
                continue;
            }
        }
        changed |= decision.apply(entry)?;
    }
    if changed {
        next.settle_fences();
        if let Err(error) = persist(&next) {
            tracing::warn!(%error, "recovered stopped-move decisions remain fenced until saved");
            return Ok(());
        }
    }
    *registry = next;
    Ok(())
}

async fn verify_epoch(
    epoch: &str,
    store: &ObjectStore,
    registry: &Registry,
) -> Result<EpochEvidence> {
    let prefix = prefix(epoch);
    let sentinel = format!("{prefix}/epoch");
    let facts = store
        .list_checked(&prefix)?
        .map_ok(|item| async move {
            let body = store.get_bytes_bounded(&item, BYTES).await?;
            Ok::<_, anyhow::Error>((item.key, body))
        })
        .try_buffer_unordered(16);
    pin_mut!(facts);

    let moves: HashMap<_, _> = registry
        .fenced_moves
        .iter()
        .map(|m| (m.identity.operation.as_str(), m))
        .collect();
    let mut staged = 0;
    for entry in moves.values() {
        if let Some(decision) = registry.stopped_move_decisions.get(&entry.identity.machine) {
            decision.verify_entry(entry)?;
            staged += 1;
        }
    }
    anyhow::ensure!(
        staged == registry.stopped_move_decisions.len(),
        "normal stopped-move decision has no exact registry entry"
    );
    let mut evidence = EpochEvidence::default();
    let mut seen = HashMap::<&str, HashSet<Fact>>::new();
    let mut bound_intents = HashSet::new();
    let mut losses = HashMap::<&str, HashSet<LossFact>>::new();
    let mut decided = HashSet::<(&str, Fact)>::new();
    let mut found_epoch = false;
    let loss_prefix = format!("{prefix}/peer-loss/");
    while let Some((path, body)) = facts.try_next().await? {
        if path == sentinel {
            anyhow::ensure!(
                !found_epoch && body == epoch.as_bytes(),
                "stopped-move floor epoch mismatch"
            );
            found_epoch = true;
            continue;
        }
        if path
            .strip_prefix(&loss_prefix)
            .is_some_and(|relative| relative.contains('/'))
        {
            let anchor: LossAnchor =
                serde_json::from_slice(&body).context("invalid stopped-move loss anchor")?;
            anyhow::ensure!(
                anchor.epoch == epoch && path == loss_key(&prefix, &anchor.host, anchor.fact),
                "stopped-move loss anchor is in the wrong epoch or path"
            );
            let (host, loss) = registry
                .peer_losses
                .get_key_value(&anchor.host)
                .context("registry is missing an anchored stopped-move loss declaration")?;
            anyhow::ensure!(
                anchor.digest == anchor.fact.digest(loss)?
                    && losses.entry(host).or_default().insert(anchor.fact),
                "registry disagrees with a stopped-move loss declaration"
            );
            if anchor.fact == LossFact::Decision {
                for outcome in &loss.outcomes {
                    if let Some(normal) = registry
                        .stopped_move_decisions
                        .get(&outcome.fleet.identity.machine)
                    {
                        anyhow::ensure!(
                            normal.outcome()?.allows_loss(
                                &outcome.fleet.identity,
                                host,
                                outcome.fleet.phase
                            ),
                            "stopped-move loss contradicts an earlier normal decision"
                        );
                    }
                    let fact = Fact::outcome(outcome.fleet.phase)
                        .context("anchored stopped-move loss decision is not terminal")?;
                    decided.insert((&outcome.fleet.identity.operation, fact));
                }
            }
            continue;
        }
        let anchor: Anchor =
            serde_json::from_slice(&body).context("invalid stopped-move floor anchor")?;
        anyhow::ensure!(
            anchor.epoch == epoch && path == key(&prefix, &anchor.operation, anchor.fact),
            "stopped-move floor anchor is in the wrong epoch or path"
        );
        let entry = moves.get(anchor.operation.as_str()).with_context(|| {
            format!(
                "registry is missing stopped-move operation {}",
                anchor.operation
            )
        })?;
        let outcome = Fact::outcome(entry.phase);
        let normal = registry.stopped_move_decisions.get(&entry.identity.machine);
        let matches = match (anchor.fact, normal) {
            (Fact::Intent, Some(normal)) => {
                anchor.decision_digest.is_none()
                    && anchor.registration_digest.as_ref() == Some(&normal.registration_digest()?)
            }
            (Fact::Published | Fact::Aborted, Some(normal)) => {
                let matches = anchor.registration_digest.is_none() && normal.matches(&anchor)?;
                if matches {
                    evidence.normal.insert(entry.identity.machine.clone());
                }
                matches
            }
            (fact, _) => {
                anchor.decision_digest.is_none()
                    && (fact == Fact::Intent || anchor.registration_digest.is_none())
                    && (fact == Fact::Intent
                        || outcome == Some(fact)
                        || (outcome == Some(Fact::Lost)
                            && matches!(fact, Fact::Published | Fact::Aborted)))
            }
        };
        anyhow::ensure!(
            anchor.identity_digest == identity_digest(&entry.identity)? && matches,
            "registry disagrees with the trusted stopped-move floor for {}",
            anchor.operation
        );
        if anchor.fact == Fact::Intent && anchor.registration_digest.is_some() {
            bound_intents.insert(entry.identity.operation.as_str());
            evidence.writer_anchors.insert(
                (
                    anchor.operation.clone(),
                    crate::backup::checkpoint::CheckpointPhase::Intent,
                ),
                digest(&anchor)?,
            );
        }
        if matches!(anchor.fact, Fact::Published | Fact::Aborted)
            && anchor.decision_digest.is_some()
        {
            evidence.writer_anchors.insert(
                (
                    anchor.operation.clone(),
                    crate::backup::checkpoint::CheckpointPhase::Decision,
                ),
                digest(&anchor)?,
            );
        }
        anyhow::ensure!(
            seen.entry(&entry.identity.operation)
                .or_default()
                .insert(anchor.fact),
            "duplicate stopped-move floor fact"
        );
    }
    anyhow::ensure!(found_epoch, "trusted stopped-move floor epoch is missing");
    for (host, claim) in &registry.peer_losses {
        let recorded = losses.get(host.as_str());
        claim.validate_loaded(registry, host)?;
        for identity in &claim.claim.operations {
            if let Some(normal) = registry.stopped_move_decisions.get(&identity.machine) {
                let survivor = if identity.source == *host {
                    &identity.target
                } else {
                    &identity.source
                };
                anyhow::ensure!(
                    claim.survivors.as_ref().and_then(|peers| peers.get(survivor)).is_some_and(
                        |peer| normal.matches_loss(host, &claim.claim.expected_predecessor, peer)
                    ),
                    "stopped-move loss does not match the normal decision's participant registrations"
                );
            }
        }
        if claim.survivors.is_some() && !claim.outcomes.is_empty() {
            anyhow::ensure!(
                recorded.is_some_and(|facts| facts.contains(&LossFact::Survivors)),
                "trusted stopped-move survivor bindings are missing"
            );
        }
        if recorded.is_some_and(|facts| facts.contains(&LossFact::Survivors)) {
            anyhow::ensure!(
                recorded.is_some_and(|facts| facts.contains(&LossFact::Claim)),
                "trusted stopped-move loss claim is missing for survivor bindings"
            );
        }
        if claim.finalized || recorded.is_some_and(|facts| facts.contains(&LossFact::Decision)) {
            anyhow::ensure!(
                recorded
                    .is_some_and(|facts| facts.contains(&LossFact::Claim)
                        && facts.contains(&LossFact::Decision)),
                "trusted stopped-move loss claim or decision is missing"
            );
        }
        if recorded.is_some_and(|facts| facts.contains(&LossFact::Finalized)) {
            anyhow::ensure!(
                claim.finalized,
                "registry is missing the finalized stopped-move host loss"
            );
            evidence.sealed_losses.insert(host.clone());
        }
    }
    for (operation, entry) in moves {
        let recorded = seen.get(operation);
        let staged = registry
            .stopped_move_decisions
            .contains_key(&entry.identity.machine);
        if bound_intents.contains(operation) {
            anyhow::ensure!(
                !recorded.is_some_and(|facts| {
                    facts.contains(&Fact::Lost)
                        || (!staged
                            && (facts.contains(&Fact::Published) || facts.contains(&Fact::Aborted)))
                }),
                "participant-bound stopped-move intent has a legacy outcome for {operation}"
            );
        }
        if entry.phase != FleetPhase::Preparing || staged {
            anyhow::ensure!(
                recorded.is_some_and(|s| s.contains(&Fact::Intent)),
                "trusted stopped-move intent is missing for {operation}"
            );
        }
        let pending_normal = staged && !evidence.normal.contains(&entry.identity.machine);
        if pending_normal {
            anyhow::ensure!(
                entry.phase != FleetPhase::Lost
                    && !registry.peer_losses.contains_key(&entry.identity.source)
                    && !registry.peer_losses.contains_key(&entry.identity.target),
                "normal stopped-move decision is missing its anchor before participant loss"
            );
        }
        if staged && entry.phase == FleetPhase::Lost {
            anyhow::ensure!(
                decided.contains(&(operation, Fact::Lost)),
                "normal stopped-move decision cannot be superseded without exact participant loss"
            );
        }
        if let Some(normal) = registry.stopped_move_decisions.get(&entry.identity.machine) {
            if pending_normal
                || !matches!(
                    entry.phase,
                    FleetPhase::Published | FleetPhase::Aborted | FleetPhase::Lost
                )
            {
                anyhow::ensure!(
                    [&entry.identity.source, &entry.identity.target]
                        .iter()
                        .all(|id| registry
                            .hosts
                            .get(*id)
                            .is_some_and(|host| &host.id == *id && normal.matches_member(host))),
                    "normal stopped-move decision has a changed participant registration"
                );
            }
            let any_loss = registry.peer_losses.contains_key(&entry.identity.source)
                || registry.peer_losses.contains_key(&entry.identity.target);
            anyhow::ensure!(
                !any_loss || entry.phase == FleetPhase::Lost || entry.phase == normal.outcome()?,
                "stopped-move loss overlaps a normal decision that has not been applied"
            );
        }
        if let Some(outcome) = Fact::outcome(entry.phase) {
            anyhow::ensure!(
                recorded.is_some_and(|s| s.contains(&outcome))
                    || decided.contains(&(operation, outcome))
                    || (pending_normal && matches!(outcome, Fact::Published | Fact::Aborted)),
                "trusted stopped-move outcome is missing for {operation}"
            );
        }
    }
    Ok(evidence)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use serde_json::json;

    mod normal_recovery;

    fn registry(phase: &str) -> Registry {
        let mut state = serde_json::to_value(Registry::default()).unwrap();
        state["fenced_moves"] = json!({
            "m_1": {
                "format": "v1",
                "identity": {
                    "operation": "mv_1", "machine": "m_1", "namespace": "ns",
                    "stopped_version": 5, "source": "h_a", "target": "h_b", "endpoints": [],
                },
                "phase": phase,
            },
        });
        serde_json::from_value(state).unwrap()
    }

    fn fixture() -> (tempfile::TempDir, ObjectStore) {
        let root = tempfile::tempdir().unwrap();
        let store = ObjectStore::open(&format!("file://{}", root.path().display()), "", "", "", "")
            .unwrap();
        (root, store)
    }

    pub(crate) async fn seed_intent(store: &ObjectStore, reg: &Registry) {
        store
            .create_verified_bytes("fleet/stopped-moves/epoch_1/epoch", b"epoch_1")
            .await
            .unwrap();
        anchor(store, reg, Fact::Intent).await;
    }

    async fn anchor(store: &ObjectStore, reg: &Registry, fact: Fact) {
        let m = reg.fenced_moves.iter().next().unwrap();
        let record = Anchor {
            format: Format::V1,
            epoch: "epoch_1".into(),
            operation: m.identity.operation.clone(),
            identity_digest: identity_digest(&m.identity).unwrap(),
            fact,
            registration_digest: reg
                .stopped_move_decisions
                .get(&m.identity.machine)
                .filter(|_| fact == Fact::Intent)
                .map(|decision| decision.registration_digest().unwrap()),
            decision_digest: None,
        };
        store
            .create_verified_bytes(
                &key(&prefix("epoch_1"), &record.operation, fact),
                &serde_json::to_vec(&record).unwrap(),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_registry_before_an_anchored_intent_or_decision_is_refused() {
        let (_root, store) = fixture();
        let pre_move = Registry::default();
        let preparing = registry("preparing");
        let published = registry("published");
        let lost = registry("lost");
        let configured = Some("epoch_1");
        assert!(verify(None, None, &pre_move).await.is_ok());
        assert!(verify(configured, Some(&store), &pre_move).await.is_err());
        store
            .create_verified_bytes("fleet/stopped-moves/epoch_1/epoch", b"epoch_1")
            .await
            .unwrap();
        assert!(verify(configured, Some(&store), &pre_move).await.is_ok());
        anchor(&store, &preparing, Fact::Intent).await;
        assert!(verify(configured, Some(&store), &pre_move).await.is_err());
        assert!(verify(configured, Some(&store), &preparing).await.is_ok());
        assert!(verify(configured, Some(&store), &published).await.is_err());
        anchor(&store, &published, Fact::Published).await;
        assert!(verify(configured, Some(&store), &preparing).await.is_err());
        assert!(verify(configured, Some(&store), &published).await.is_ok());
        assert!(verify(configured, Some(&store), &lost).await.is_err());
        anchor(&store, &lost, Fact::Lost).await;
        assert!(verify(configured, Some(&store), &published).await.is_err());
        assert!(verify(configured, Some(&store), &lost).await.is_ok());
        assert!(verify(None, None, &lost).await.is_err());
    }

    #[test]
    fn a_local_floor_survives_a_config_rollback_or_an_empty_registry() {
        let root = tempfile::tempdir().unwrap();
        assert!(!verify_local(root.path(), None).unwrap());
        record_local(root.path(), Some("epoch_1")).unwrap();
        assert!(verify_local(root.path(), Some("epoch_1")).unwrap());
        assert!(verify_local(root.path(), Some("epoch_2")).is_err());
        assert!(verify_local(root.path(), None).is_err());
        assert!(record_local(root.path(), Some("epoch_2")).is_err());
        assert!(verify_local(root.path(), Some("epoch_1")).unwrap());
    }

    #[tokio::test]
    async fn selected_archive_restore_refuses_stale_bytes_before_writing_the_registry() {
        let root = tempfile::tempdir().unwrap();
        let identity = root.path().join("identity");
        let cfg = crate::config::Config {
            state_dir: root.path().join("state"),
            stopped_move_floor_epoch: Some("epoch_1".into()),
            backup: crate::config::Backup {
                store: format!("file://{}/objects", root.path().display()),
                recipient: crate::backup::keygen(&identity).unwrap(),
                ..Default::default()
            },
            ..Default::default()
        };
        let backups = crate::backup::Backup::open(&cfg.backup).unwrap().unwrap();
        let store = backups.floor_store();
        let state = cfg.state_dir.join("registry.json");
        let latest = crate::backup::LATEST;
        let stale = "fleet/registry.before.json.age";
        let current = "fleet/registry.current.json.age";
        backups
            .push(&crate::registry::RegLock::new(Registry::default()))
            .await
            .unwrap();
        store
            .put_bytes(stale, &store.get_bytes(latest).await.unwrap())
            .await
            .unwrap();

        let published = registry("published");
        seed_intent(store, &published).await;
        anchor(store, &published, Fact::Published).await;
        backups
            .push(&crate::registry::RegLock::new(published))
            .await
            .unwrap();
        store
            .put_bytes(current, &store.get_bytes(latest).await.unwrap())
            .await
            .unwrap();
        assert!(crate::restore(&cfg, &state, &identity, stale)
            .await
            .is_err());
        assert!(!state.exists());
        assert!(!cfg.state_dir.join(LOCAL_FLOOR).exists());

        crate::restore(&cfg, &state, &identity, current)
            .await
            .unwrap();
        assert!(verify_local(&cfg.state_dir, Some("epoch_1")).unwrap());
        let restored = Registry::load(&state).unwrap();
        assert_eq!(
            restored.fenced_moves.iter().next().unwrap().phase,
            FleetPhase::Published
        );
    }

    #[tokio::test]
    async fn an_anchored_loss_requires_the_exact_claim_and_staged_decision_on_restart() {
        let (_root, store) = fixture();
        let mut prior = registry("routed");
        prior.hosts.insert(
            "h_a".into(),
            crate::registry::HostRec {
                id: "h_a".into(),
                tls_fingerprint: briqyard_api::tls::fingerprint(b"lost fixture"),
                ..Default::default()
            },
        );
        let identity = prior.fenced_moves.iter().next().unwrap().identity.clone();
        let claim: LossIntent = serde_json::from_value(json!({
            "claim": {
                "acknowledge_permanent_loss": true,
                "expected_predecessor": {
                    "tls_fingerprint": briqyard_api::tls::fingerprint(b"lost fixture"),
                    "enrollment_id": null,
                },
                "operations": [identity],
            },
            "retirement_id": "1234567890abcdef1234567890abcdef",
        }))
        .unwrap();
        let epoch = "epoch_1";
        store
            .create_verified_bytes("fleet/stopped-moves/epoch_1/epoch", epoch.as_bytes())
            .await
            .unwrap();
        assert!(
            anchor_loss(epoch, &store, "h_a", LossFact::Claim, &claim, true)
                .await
                .is_err()
        );
        anchor(&store, &prior, Fact::Intent).await;
        assert!(verify(Some(epoch), Some(&store), &prior).await.is_ok());
        let mut pending = prior.clone();
        pending.peer_losses.insert("h_a".into(), claim.clone());
        anchor_loss(epoch, &store, "h_a", LossFact::Claim, &claim, true)
            .await
            .unwrap();
        assert!(verify(Some(epoch), Some(&store), &prior).await.is_err());
        assert!(verify(Some(epoch), Some(&store), &pending).await.is_ok());

        let mut staged = claim;
        staged.outcomes = vec![serde_json::from_value(json!({
            "survivor": {
                "format": "v1", "identity": identity, "daemon": "h_b", "phase": "target_abandoned"
            },
            "fleet": {"format": "v1", "identity": identity, "phase": "lost"}
        }))
        .unwrap()];
        anchor_loss(epoch, &store, "h_a", LossFact::Decision, &staged, true)
            .await
            .unwrap();
        assert!(verify(Some(epoch), Some(&store), &pending).await.is_err());
        pending.peer_losses.insert("h_a".into(), staged.clone());
        assert!(verify(Some(epoch), Some(&store), &pending).await.is_ok());

        let mut settled = registry("lost");
        staged.finalized = true;
        settled.peer_losses.insert("h_a".into(), staged.clone());
        assert!(verify(Some(epoch), Some(&store), &settled).await.is_err());
        settled.retirements.insert(
            "h_a".into(),
            crate::retirement::tombstone(
                Some(staged.claim.expected_predecessor.tls_fingerprint.clone()),
                None,
                1,
                staged.retirement_id.clone(),
            ),
        );
        assert!(verify(Some(epoch), Some(&store), &settled).await.is_ok());
        let final_record = settled.peer_losses.get("h_a").unwrap();
        assert!(anchor_loss(
            epoch,
            &store,
            "h_a",
            LossFact::Finalized,
            final_record,
            false
        )
        .await
        .is_err());
        anchor_loss(
            epoch,
            &store,
            "h_a",
            LossFact::Finalized,
            final_record,
            true,
        )
        .await
        .unwrap();
        assert!(verify(Some(epoch), Some(&store), &pending).await.is_err());
        assert!(verify(Some(epoch), Some(&store), &settled).await.is_ok());
    }

    #[tokio::test]
    async fn a_surviving_owner_is_not_routed_from_an_unsealed_archive() {
        use crate::registry::{Fence, HostRec};

        let (_root, store) = fixture();
        let mut reg = registry("published");
        reg.hosts.insert(
            "h_b".into(),
            HostRec {
                id: "h_b".into(),
                url: "https://127.0.0.1:7420".into(),
                tls_fingerprint: "a".repeat(64),
                ..Default::default()
            },
        );
        let identity = &reg.fenced_moves.iter().next().unwrap().identity;
        let predecessor = briqyard_api::tls::fingerprint(b"previous host");
        let retirement = "1234567890abcdef1234567890abcdef";
        let loss: LossIntent = serde_json::from_value(json!({
            "claim": {
                "acknowledge_permanent_loss": true,
                "expected_predecessor": {"tls_fingerprint": predecessor},
                "operations": [identity]
            },
            "retirement_id": retirement,
            "survivors": {
                "h_b": {
                    "url": "https://127.0.0.1:7420",
                    "predecessor": {"tls_fingerprint": "a".repeat(64)},
                    "daemon": "h_b"
                }
            },
            "outcomes": [{
                "survivor": {
                    "format": "v1", "identity": identity, "daemon": "h_b",
                    "phase": "target_published"
                },
                "fleet": {"format": "v1", "identity": identity, "phase": "published"}
            }],
            "finalized": true
        }))
        .unwrap();
        reg.retirements.insert(
            "h_a".into(),
            crate::retirement::tombstone(Some(predecessor), None, 1, retirement.into()),
        );
        reg.peer_losses.insert("h_a".into(), loss.clone());
        seed_intent(&store, &reg).await;
        for fact in [LossFact::Claim, LossFact::Survivors, LossFact::Decision] {
            anchor_loss("epoch_1", &store, "h_a", fact, &loss, true)
                .await
                .unwrap();
        }
        let bytes = serde_json::to_vec(&reg).unwrap();
        let mut restored = serde_json::from_slice::<Registry>(&bytes).unwrap();
        verify_startup(Some("epoch_1"), Some(&store), &mut restored, |_| Ok(()))
            .await
            .unwrap();
        assert!(matches!(
            restored.fence_machine("m_1"),
            Fence::Unavailable(_)
        ));
        anchor_loss("epoch_1", &store, "h_a", LossFact::Finalized, &loss, true)
            .await
            .unwrap();
        verify_startup(Some("epoch_1"), Some(&store), &mut restored, |_| Ok(()))
            .await
            .unwrap();
        assert_eq!(restored.fence_machine("m_1"), Fence::Owner("h_b"));
        assert_eq!(serde_json::to_vec(&restored).unwrap(), bytes);
    }
}
