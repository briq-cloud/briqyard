use super::*;
use briqyard_api::move_reader::{FleetMove, HostLossPredecessor, HostMove, HostPhase};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    predecessor: HostLossPredecessor,
    host: HostMove,
}

impl Receipt {
    fn valid(&self, identity: &MoveIdentity) -> bool {
        self.host.identity == *identity
            && !self.predecessor.tls_fingerprint.is_empty()
            && self.predecessor.valid()
            && briqyard_api::valid_id(&self.host.daemon)
            && (self.host.cleanup_parent_guid.is_none()
                || self.host.phase == HostPhase::TargetAborted)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NormalDecision {
    source: Receipt,
    target: Receipt,
    #[serde(skip)]
    verified: bool,
}

impl NormalDecision {
    pub(crate) fn verified(&self) -> bool {
        self.verified
    }

    fn phases(&self) -> Result<(FleetPhase, FleetPhase)> {
        Ok(match (self.source.host.phase, self.target.host.phase) {
            (HostPhase::SourceFenced, HostPhase::TargetPublished) => {
                (FleetPhase::Routed, FleetPhase::Published)
            }
            (HostPhase::SourceAborted, HostPhase::TargetAborted) => {
                (FleetPhase::Preparing, FleetPhase::Aborted)
            }
            _ => anyhow::bail!("invalid stopped-move normal decision receipts"),
        })
    }

    pub(super) fn outcome(&self) -> Result<FleetPhase> {
        self.phases().map(|(_, terminal)| terminal)
    }

    pub(super) fn verify_entry(&self, entry: &FleetMove) -> Result<()> {
        let (prior, terminal) = self.phases()?;
        anyhow::ensure!(
            self.source.valid(&entry.identity)
                && self.target.valid(&entry.identity)
                && self.source.host.daemon != self.target.host.daemon
                && (entry.phase == prior
                    || entry.phase == terminal
                    || entry.phase == FleetPhase::Lost),
            "stopped-move normal decision does not match its registry entry"
        );
        Ok(())
    }

    pub(super) fn matches(&self, anchor: &Anchor) -> Result<bool> {
        let (_, phase) = self.phases()?;
        Ok(Fact::outcome(phase) == Some(anchor.fact)
            && anchor.decision_digest.as_deref()
                == Some(digest(&(&self.source, &self.target))?.as_str()))
    }

    pub(super) fn anchor(&self, epoch: &str, identity: &MoveIdentity) -> Result<Anchor> {
        let (_, phase) = self.phases()?;
        Ok(Anchor {
            format: Format::V1,
            epoch: epoch.into(),
            operation: identity.operation.clone(),
            identity_digest: identity_digest(identity)?,
            fact: Fact::outcome(phase).expect("normal decision is terminal"),
            decision_digest: Some(digest(&(&self.source, &self.target))?),
        })
    }

    pub(super) fn apply(&mut self, entry: &mut FleetMove) -> Result<bool> {
        let (_, phase) = self.phases()?;
        self.verified = true;
        if entry.phase == phase || entry.phase == FleetPhase::Lost {
            return Ok(false);
        }
        entry.phase = phase;
        Ok(true)
    }
}
