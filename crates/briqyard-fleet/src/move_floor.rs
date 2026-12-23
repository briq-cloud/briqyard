use crate::registry::Registry;
use anyhow::{Context, Result};
use briqyard_api::move_reader::{FleetPhase, Format, MoveIdentity};
use briqyard_objstore::ObjectStore;
use futures::{stream, StreamExt, TryStreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

const OBJECTS: usize = 4096;
const BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Fact {
    Intent,
    Published,
    Aborted,
    Lost,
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
}

fn prefix(epoch: &str) -> String {
    format!("fleet/stopped-moves/{epoch}")
}

fn key(prefix: &str, operation: &str, fact: Fact) -> String {
    format!("{prefix}/{operation}/{}.json", fact.key())
}

fn identity_digest(identity: &MoveIdentity) -> Result<String> {
    Ok(format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(identity)?)
    ))
}

pub(super) async fn verify(
    epoch: Option<&str>,
    store: Option<&ObjectStore>,
    registry: &Registry,
) -> Result<()> {
    let Some(epoch) = epoch else {
        anyhow::ensure!(
            registry.fenced_moves.is_empty()
                && !registry
                    .hosts
                    .values()
                    .any(|h| h.stopped_move_custody == Some(true)),
            "registry has stopped-move custody without a trusted move floor"
        );
        return Ok(());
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

async fn verify_epoch(epoch: &str, store: &ObjectStore, registry: &Registry) -> Result<()> {
    let prefix = prefix(epoch);
    let sentinel = format!("{prefix}/epoch");
    let listing = store.list_bounded(&prefix, OBJECTS).await?;
    anyhow::ensure!(listing.complete, "stopped-move floor is incomplete");
    let facts: Vec<(String, Vec<u8>)> = stream::iter(listing.objects)
        .map(|item| async move {
            let body = store.get_bytes_bounded(&item, BYTES).await?;
            Ok::<_, anyhow::Error>((item.key, body))
        })
        .buffer_unordered(16)
        .try_collect()
        .await?;

    let moves: HashMap<_, _> = registry
        .fenced_moves
        .iter()
        .map(|m| (m.identity.operation.as_str(), m))
        .collect();
    let mut seen = HashMap::<&str, HashSet<Fact>>::new();
    let mut found_epoch = false;
    for (path, body) in facts {
        if path == sentinel {
            anyhow::ensure!(
                !found_epoch && body == epoch.as_bytes(),
                "stopped-move floor epoch mismatch"
            );
            found_epoch = true;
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
        anyhow::ensure!(
            anchor.identity_digest == identity_digest(&entry.identity)?
                && (anchor.fact == Fact::Intent
                    || outcome == Some(anchor.fact)
                    || (outcome == Some(Fact::Lost)
                        && matches!(anchor.fact, Fact::Published | Fact::Aborted))),
            "registry disagrees with the trusted stopped-move floor for {}",
            anchor.operation
        );
        anyhow::ensure!(
            seen.entry(&entry.identity.operation)
                .or_default()
                .insert(anchor.fact),
            "duplicate stopped-move floor fact"
        );
    }
    anyhow::ensure!(found_epoch, "trusted stopped-move floor epoch is missing");
    for (operation, entry) in moves {
        let recorded = seen.get(operation);
        if entry.phase != FleetPhase::Preparing {
            anyhow::ensure!(
                recorded.is_some_and(|s| s.contains(&Fact::Intent)),
                "trusted stopped-move intent is missing for {operation}"
            );
        }
        if let Some(outcome) = Fact::outcome(entry.phase) {
            anyhow::ensure!(
                recorded.is_some_and(|s| s.contains(&outcome)),
                "trusted stopped-move outcome is missing for {operation}"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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

    async fn anchor(store: &ObjectStore, reg: &Registry, fact: Fact) {
        let m = reg.fenced_moves.iter().next().unwrap();
        let record = Anchor {
            format: Format::V1,
            epoch: "epoch_1".into(),
            operation: m.identity.operation.clone(),
            identity_digest: identity_digest(&m.identity).unwrap(),
            fact,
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
}
