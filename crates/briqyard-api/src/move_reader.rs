use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::num::NonZeroU64;

pub const CAPABILITY: &str = "fenced-move-reader-v1";
pub const ROLLBACK_CAPABILITY: &str = "stopped-move-rollback-v1";
pub const SETTLE_PEER_LOSS_PATH: &str = "/internal/stopped-moves/v1/settle-peer-loss";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MoveIdentity {
    pub operation: String,
    pub machine: String,
    pub namespace: String,
    pub stopped_version: u64,
    pub source: String,
    pub target: String,
    pub endpoints: Vec<String>,
}

impl MoveIdentity {
    pub fn valid(&self) -> bool {
        let ids = [&self.operation, &self.machine, &self.namespace];
        let host =
            |id: &str| !id.is_empty() && id.len() <= 255 && !id.chars().any(|c| c.is_control());
        let mut endpoints = HashSet::with_capacity(self.endpoints.len().min(4096));
        ids.into_iter().all(|id| crate::types::valid_id(id))
            && host(&self.source)
            && host(&self.target)
            && self.source != self.target
            && self.endpoints.len() <= 4096
            && self
                .endpoints
                .iter()
                .all(|id| crate::types::valid_id(id) && endpoints.insert(id))
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    V1,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostMove {
    pub format: Format,
    pub identity: MoveIdentity,
    pub daemon: String,
    pub phase: HostPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup_parent_guid: Option<NonZeroU64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SettlePeerLoss {
    pub identity: MoveIdentity,
    pub daemon: String,
    pub lost_host: String,
    pub fleet_phase: FleetPhase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Survivor {
    Source,
    Target,
}

impl SettlePeerLoss {
    pub fn survivor(&self) -> Option<Survivor> {
        if !self.identity.valid() || !crate::types::valid_id(&self.daemon) {
            return None;
        }
        if self.lost_host == self.identity.source {
            Some(Survivor::Target)
        } else if self.lost_host == self.identity.target {
            Some(Survivor::Source)
        } else {
            None
        }
    }

    pub fn allows_receipt(&self, phase: HostPhase) -> bool {
        let outcome = match (self.survivor(), phase) {
            (Some(Survivor::Source), HostPhase::SourceAborted) => FleetPhase::Aborted,
            (Some(Survivor::Source), HostPhase::SourceFenced | HostPhase::SourceRetired)
            | (Some(Survivor::Target), HostPhase::TargetAbandoned | HostPhase::TargetAborted) => {
                FleetPhase::Lost
            }
            (Some(Survivor::Target), HostPhase::TargetPublished) => FleetPhase::Published,
            _ => return false,
        };
        self.fleet_phase
            .allows_loss(&self.identity, &self.lost_host, outcome)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostPhase {
    SourceHeld,
    SourceFenced,
    SourceAborted,
    SourceRetired,
    TargetStaged,
    TargetPublishing,
    TargetPublished,
    TargetAborted,
    TargetAbandoned,
}

impl HostPhase {
    pub fn hides_machine(self) -> bool {
        !matches!(self, Self::SourceAborted | Self::TargetPublished)
    }

    pub fn protects_backing(self) -> bool {
        matches!(
            self,
            Self::SourceHeld | Self::SourceFenced | Self::TargetStaged | Self::TargetPublishing
        )
    }

    pub fn holds_namespace(self) -> bool {
        self.protects_backing() || matches!(self, Self::SourceRetired | Self::TargetAbandoned)
    }

    pub fn holds_retirement_custody(self) -> bool {
        self.holds_namespace() || self == Self::TargetAborted
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FleetMove {
    pub format: Format,
    pub identity: MoveIdentity,
    pub phase: FleetPhase,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetPhase {
    Preparing,
    Routed,
    Published,
    Aborted,
    Lost,
}

impl FleetPhase {
    pub fn allows_loss(self, id: &MoveIdentity, lost_host: &str, outcome: Self) -> bool {
        match outcome {
            Self::Preparing | Self::Routed => false,
            _ => match self {
                Self::Preparing => true,
                Self::Routed => outcome != Self::Aborted,
                phase => {
                    phase == outcome
                        || (outcome == Self::Lost && phase.owner(id) == Some(lost_host))
                }
            },
        }
    }

    pub fn owner(self, identity: &MoveIdentity) -> Option<&str> {
        match self {
            Self::Preparing | Self::Routed | Self::Lost => None,
            Self::Published => Some(&identity.target),
            Self::Aborted => Some(&identity.source),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> MoveIdentity {
        MoveIdentity {
            operation: "mv_1".into(),
            machine: "m_1".into(),
            namespace: "n_1".into(),
            stopped_version: 9,
            source: "h_1".into(),
            target: "h_2".into(),
            endpoints: vec!["ep_1".into()],
        }
    }

    #[test]
    fn validates_identities_before_using_them_as_record_keys() {
        let original = identity();
        assert!(original.valid());
        let mut bad = original.clone();
        bad.operation = "../mv_1".into();
        assert!(!bad.valid());
        let mut bad = original.clone();
        bad.target = bad.source.clone();
        assert!(!bad.valid());
        let mut bad = original;
        bad.endpoints.push(bad.endpoints[0].clone());
        assert!(!bad.valid());
    }

    #[test]
    fn no_route_is_granted_to_an_unpublished_target() {
        let identity = identity();
        assert_eq!(FleetPhase::Preparing.owner(&identity), None);
        assert_eq!(FleetPhase::Routed.owner(&identity), None);
        assert_eq!(FleetPhase::Lost.owner(&identity), None);
        assert_eq!(FleetPhase::Aborted.owner(&identity), Some("h_1"));
        assert_eq!(FleetPhase::Published.owner(&identity), Some("h_2"));
        assert!(HostPhase::SourceFenced.hides_machine());
        assert!(HostPhase::TargetPublishing.protects_backing());
        assert!(HostPhase::TargetPublishing.hides_machine());
        assert!(!HostPhase::TargetPublished.hides_machine());
    }
}
