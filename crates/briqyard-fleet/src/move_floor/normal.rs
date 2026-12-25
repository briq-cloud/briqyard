use super::*;
use crate::{enrollment::Enrollment, peer_loss::survivors::Binding, registry::HostRec};
use briqyard_api::move_reader::{FleetMove, HostLossPredecessor, HostMove, HostPhase};
use briqyard_api::move_writer::Intent;
use serde::de::{self, MapAccess, Visitor};
use std::collections::BTreeMap;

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
    pub(super) fn from_move_writer(
        intent: &Intent,
        source: HostMove,
        target: HostMove,
    ) -> Result<Self> {
        anyhow::ensure!(
            source.daemon == intent.source.daemon && target.daemon == intent.target.daemon,
            "stopped-move receipts name other daemons"
        );
        let decision = Self {
            source: Receipt {
                predecessor: intent.source.registration.clone(),
                host: source,
            },
            target: Receipt {
                predecessor: intent.target.registration.clone(),
                host: target,
            },
            verified: false,
        };
        decision.verify_entry(&FleetMove {
            format: Format::V1,
            identity: intent.identity.clone(),
            phase: decision.phases()?.0,
        })?;
        Ok(decision)
    }

    pub(super) fn set_unverified(&mut self) {
        self.verified = false;
    }

    pub(super) fn set_verified(&mut self) {
        self.verified = true;
    }

    pub(crate) fn verified(&self) -> bool {
        self.verified
    }

    pub(super) fn host_receipts(&self) -> [HostMove; 2] {
        [self.source.host.clone(), self.target.host.clone()]
    }

    pub(crate) fn matches_member(&self, member: &HostRec) -> bool {
        self.peers(&member.id).is_some_and(|(receipt, _)| {
            briqyard_api::tls::parse_fingerprint(&member.tls_fingerprint).is_ok_and(|pin| {
                receipt
                    .predecessor
                    .matches(&pin, member.enrollment.as_ref().map(Enrollment::id))
            })
        })
    }

    pub(crate) fn matches_loss(
        &self,
        lost: &str,
        predecessor: &HostLossPredecessor,
        survivor: &Binding,
    ) -> bool {
        self.peers(lost).is_some_and(|(receipt, other)| {
            receipt.predecessor == *predecessor
                && survivor.matches_receipt(&other.predecessor, &other.host.daemon)
        })
    }

    fn peers(&self, participant: &str) -> Option<(&Receipt, &Receipt)> {
        let identity = &self.source.host.identity;
        if participant == identity.source {
            Some((&self.source, &self.target))
        } else if participant == identity.target {
            Some((&self.target, &self.source))
        } else {
            None
        }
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

    pub(super) fn registration_digest(&self) -> Result<String> {
        digest(&(
            (&self.source.predecessor, &self.source.host.daemon),
            (&self.target.predecessor, &self.target.host.daemon),
        ))
    }

    pub(super) fn anchor(&self, epoch: &str, identity: &MoveIdentity) -> Result<Anchor> {
        let (_, phase) = self.phases()?;
        Ok(Anchor {
            format: Format::V1,
            epoch: epoch.into(),
            operation: identity.operation.clone(),
            identity_digest: identity_digest(identity)?,
            fact: Fact::outcome(phase).expect("normal decision is terminal"),
            registration_digest: None,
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

pub(crate) fn deserialize_decisions<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, NormalDecision>, D::Error> {
    struct Decisions;
    impl<'de> Visitor<'de> for Decisions {
        type Value = BTreeMap<String, NormalDecision>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("exactly one stopped-move decision per machine")
        }

        fn visit_map<M: MapAccess<'de>>(
            self,
            mut map: M,
        ) -> std::result::Result<Self::Value, M::Error> {
            let mut decisions = BTreeMap::new();
            while let Some((machine, decision)) = map.next_entry::<String, NormalDecision>()? {
                if decisions.insert(machine, decision).is_some() {
                    return Err(de::Error::custom("duplicate stopped-move decision"));
                }
            }
            Ok(decisions)
        }
    }
    deserializer.deserialize_map(Decisions)
}
