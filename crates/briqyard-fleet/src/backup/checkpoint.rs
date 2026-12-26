use super::*;
use bytes::Bytes;
use futures::TryStreamExt;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const MAX_PLAINTEXT: usize = 128 << 20;
const MAX_SEALED: usize = 64 << 20;
const MAX_HEADER: usize = 4096;
const MAX_ENVELOPE: usize = MAX_SEALED + MAX_HEADER + 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CheckpointPhase {
    Intent,
    Decision,
}

impl CheckpointPhase {
    fn name(self) -> &'static str {
        match self {
            Self::Intent => "intent",
            Self::Decision => "decision",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    epoch: String,
    operation: String,
    phase: CheckpointPhase,
    evidence: String,
    recipient: String,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    binding: Binding,
    digest: String,
    sealed_bytes: usize,
}

impl Witness {
    fn archive(&self) -> String {
        format!("fleet/stopped-move-archives/{}.json.age", self.digest)
    }
}

impl Backup {
    /// The checkpoints whose registry passes the move floor, for a refused restore to name.
    /// The operator selects one: nothing here picks, merges or writes.
    pub(crate) async fn stopped_move_recovery_candidates(
        &self,
        epoch: &str,
        identity: &age::x25519::Identity,
    ) -> Result<Vec<String>> {
        let store = self.floor_store();
        let mut accepted = Vec::new();
        for key in store
            .list(&format!("fleet/stopped-move-checkpoints/{epoch}"))
            .await?
        {
            if !key.ends_with(".json") {
                continue;
            }
            let witness: Witness =
                serde_json::from_slice(&store.get_small_bytes(&key, MAX_HEADER).await?)?;
            let archive = witness.archive();
            let Ok(registry) = self.fetch(&archive, identity).await else {
                continue;
            };
            if crate::move_floor::verify(Some(epoch), Some(store), &registry)
                .await
                .is_ok()
            {
                accepted.push(archive);
            }
        }
        accepted.sort();
        accepted.dedup();
        Ok(accepted)
    }

    pub(crate) async fn verify_stopped_move_checkpoint_predecessors(
        &self,
        epoch: &str,
        current: &str,
        anchored: &HashMap<(String, CheckpointPhase), String>,
    ) -> Result<()> {
        let prefix = format!("fleet/stopped-move-checkpoints/{epoch}");
        let relative = format!("{prefix}/");
        let relative = relative.as_str();
        let recipient = self.recipient.to_string();
        let recipient = recipient.as_str();
        tokio::time::timeout(PUT_WITHIN, async {
            self.store
                .list_checked(&prefix)?
                .map_ok(|object| async move {
                    let (operation, suffix) = object
                        .key
                        .strip_prefix(relative)
                        .and_then(|path| path.split_once('/'))
                        .filter(|(operation, _)| briqyard_api::valid_id(operation))
                        .context("invalid stopped-move checkpoint path")?;
                    let phase = match suffix {
                        "intent.json" | "intent.envelope" => CheckpointPhase::Intent,
                        "decision.json" | "decision.envelope" => CheckpointPhase::Decision,
                        _ => anyhow::bail!("invalid stopped-move checkpoint phase"),
                    };
                    if operation == current {
                        return Ok(());
                    }
                    let evidence =
                        anchored
                            .get(&(operation.to_owned(), phase))
                            .with_context(|| {
                                format!("stopped-move checkpoint {operation} is not installed")
                            })?;
                    let witness_key = format!("{relative}{operation}/{}.json", phase.name());
                    let encoded = self.store.get_small_bytes(&witness_key, MAX_HEADER).await?;
                    let witness: Witness = serde_json::from_slice(&encoded)?;
                    let binding = &witness.binding;
                    anyhow::ensure!(
                        binding.epoch == epoch
                            && binding.operation == operation
                            && binding.phase == phase
                            && binding.evidence == *evidence
                            && binding.recipient == recipient
                            && (1..=MAX_SEALED).contains(&witness.sealed_bytes)
                            && valid_digest(&witness.digest),
                        "installed stopped-move checkpoint witness differs"
                    );
                    Ok(())
                })
                .try_buffer_unordered(16)
                .try_for_each(|()| async { Ok(()) })
                .await
        })
        .await
        .context("stopped-move checkpoint predecessor check timed out")?
    }

    pub(crate) async fn stopped_move_checkpoint(
        &self,
        epoch: &str,
        operation: &str,
        phase: CheckpointPhase,
        evidence: &str,
        registry: &Registry,
    ) -> Result<String> {
        anyhow::ensure!(
            briqyard_api::valid_id(epoch)
                && briqyard_api::valid_id(operation)
                && valid_digest(evidence),
            "invalid stopped-move checkpoint binding"
        );
        let binding = Binding {
            epoch: epoch.to_owned(),
            operation: operation.to_owned(),
            phase,
            evidence: evidence.to_owned(),
            recipient: self.recipient.to_string(),
        };
        let slot = format!(
            "fleet/stopped-move-checkpoints/{epoch}/{operation}/{}",
            phase.name()
        );
        let envelope = format!("{slot}.envelope");
        let witness_key = format!("{slot}.json");
        tokio::time::timeout(PUT_WITHIN, async {
            let prior = self
                .store
                .get_bytes_if_present_bounded(&witness_key, MAX_HEADER)
                .await?;
            let mut bytes = self
                .store
                .get_bytes_if_present_bounded(&envelope, MAX_ENVELOPE)
                .await?;
            if bytes.is_none() {
                anyhow::ensure!(
                    prior.is_none(),
                    "stopped-move checkpoint envelope is missing"
                );
                let recipient = self.recipient.clone();
                let header = serde_json::to_vec(&binding)?;
                anyhow::ensure!(header.len() <= MAX_HEADER, "checkpoint binding too large");
                let mut data = Vec::new();
                serde_json::to_writer(
                    Capped {
                        bytes: &mut data,
                        limit: MAX_PLAINTEXT,
                    },
                    &registry.archived(),
                )
                .context("encode stopped-move registry checkpoint")?;
                let proposed = tokio::task::spawn_blocking(move || {
                    let sealed = seal(&recipient, &data)?;
                    anyhow::ensure!(
                        (1..=MAX_SEALED).contains(&sealed.len()),
                        "sealed stopped-move checkpoint too large"
                    );
                    let mut proposal = Vec::with_capacity(4 + header.len() + sealed.len());
                    proposal.extend_from_slice(&(header.len() as u32).to_be_bytes());
                    proposal.extend_from_slice(&header);
                    proposal.extend_from_slice(&sealed);
                    Ok::<_, anyhow::Error>(proposal)
                })
                .await??;
                self.store
                    .create_bytes_if_absent(&envelope, proposed.into())
                    .await?;
                bytes = self
                    .store
                    .get_bytes_if_present_bounded(&envelope, MAX_ENVELOPE)
                    .await?;
            }
            let bytes = Bytes::from(bytes.context("stopped-move checkpoint envelope is missing")?);
            let sealed = decode(&binding, bytes)?;
            let witness = Witness {
                binding,
                digest: format!("{:x}", Sha256::digest(&sealed)),
                sealed_bytes: sealed.len(),
            };
            let encoded = serde_json::to_vec(&witness)?;
            if let Some(prior) = prior {
                anyhow::ensure!(prior == encoded, "stopped-move checkpoint witness differs");
            }
            self.store
                .create_verified_bytes(&witness_key, &encoded)
                .await?;
            let archive = witness.archive();
            self.store
                .create_bytes_if_absent(&archive, sealed.clone())
                .await?;
            let actual = self
                .store
                .get_bytes_if_present_bounded(&archive, sealed.len())
                .await?;
            anyhow::ensure!(
                actual.as_deref() == Some(sealed.as_ref()),
                "stopped-move checkpoint archive differs"
            );
            Ok(archive)
        })
        .await
        .context("stopped-move checkpoint timed out")?
    }
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn decode(expected: &Binding, bytes: Bytes) -> Result<Bytes> {
    let width = bytes
        .get(..4)
        .context("truncated stopped-move checkpoint envelope")?;
    let len = u32::from_be_bytes(width.try_into()?) as usize;
    anyhow::ensure!(
        (1..=MAX_HEADER).contains(&len),
        "invalid checkpoint binding width"
    );
    let header = bytes
        .get(4..(4 + len))
        .context("truncated stopped-move checkpoint binding")?;
    let actual: Binding = serde_json::from_slice(header)?;
    anyhow::ensure!(
        actual == *expected,
        "stopped-move checkpoint binding differs"
    );
    let sealed = bytes.slice((4 + len)..);
    anyhow::ensure!(
        (1..=MAX_SEALED).contains(&sealed.len()),
        "invalid checkpoint ciphertext width"
    );
    Ok(sealed)
}

struct Capped<'a> {
    bytes: &'a mut Vec<u8>,
    limit: usize,
}

impl std::io::Write for Capped<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(std::io::Error::other(
                "registry exceeds the checkpoint limit",
            ));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn predecessor_must_be_installed_before_a_different_move_can_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let identity = age::x25519::Identity::generate();
        let backup = Backup::open(&crate::config::Backup {
            store: format!("file://{}", dir.path().display()),
            recipient: identity.to_public().to_string(),
            ..Default::default()
        })
        .unwrap()
        .unwrap();
        let epoch = "epoch_test";
        let phase = CheckpointPhase::Intent;
        let evidence = "a".repeat(64);
        backup
            .stopped_move_checkpoint(epoch, "mv_first", phase, &evidence, &Registry::default())
            .await
            .unwrap();

        let mut installed = HashMap::new();
        backup
            .verify_stopped_move_checkpoint_predecessors(epoch, "mv_first", &installed)
            .await
            .unwrap();
        assert!(backup
            .verify_stopped_move_checkpoint_predecessors(epoch, "mv_second", &installed)
            .await
            .unwrap_err()
            .to_string()
            .contains("mv_first is not installed"));
        installed.insert(("mv_first".into(), phase), "b".repeat(64));
        assert!(backup
            .verify_stopped_move_checkpoint_predecessors(epoch, "mv_second", &installed)
            .await
            .is_err());
        installed.insert(("mv_first".into(), phase), evidence);
        backup
            .verify_stopped_move_checkpoint_predecessors(epoch, "mv_second", &installed)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn checkpoint_replays_the_winning_ciphertext_and_restores_that_registry() {
        let dir = tempfile::tempdir().unwrap();
        let identity = age::x25519::Identity::generate();
        let cfg = crate::config::Backup {
            store: format!("file://{}", dir.path().display()),
            recipient: identity.to_public().to_string(),
            ..Default::default()
        };
        let backup = Backup::open(&cfg).unwrap().unwrap();
        let mut registry = Registry::default();
        registry
            .machines
            .insert("m_first".into(), "h_source".into());
        registry.note_first_create("ns", "h_source", chrono::Utc::now());
        let evidence = "a".repeat(64);
        let phase = CheckpointPhase::Intent;
        let first = backup
            .stopped_move_checkpoint("epoch_test", "mv_test", phase, &evidence, &registry)
            .await
            .unwrap();
        let sealed = backup.floor_store().get_bytes(&first).await.unwrap();
        registry.machines.clear();
        let replay = backup
            .stopped_move_checkpoint("epoch_test", "mv_test", phase, &evidence, &registry)
            .await
            .unwrap();
        assert_eq!(first, replay);
        let restored = open(&sealed, &identity).unwrap();
        assert_eq!(restored.machines["m_first"], "h_source");
        assert!(restored.first_creates.is_empty(), "never written");
        assert!(backup
            .stopped_move_checkpoint("epoch_test", "mv_test", phase, &"b".repeat(64), &registry)
            .await
            .is_err());
        backup.floor_store().delete(&first).await.unwrap();
        assert_eq!(
            backup
                .stopped_move_checkpoint("epoch_test", "mv_test", phase, &evidence, &registry)
                .await
                .unwrap(),
            first
        );
        assert_eq!(
            backup.floor_store().get_bytes(&first).await.unwrap(),
            sealed
        );
        backup
            .floor_store()
            .delete("fleet/stopped-move-checkpoints/epoch_test/mv_test/intent.envelope")
            .await
            .unwrap();
        assert!(backup
            .stopped_move_checkpoint("epoch_test", "mv_test", phase, &evidence, &registry)
            .await
            .unwrap_err()
            .to_string()
            .contains("checkpoint envelope is missing"));
    }
}
