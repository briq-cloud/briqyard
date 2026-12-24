use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::num::NonZeroU64;

pub const CAPABILITY: &str = "fenced-move-reader-v1";
pub const ROLLBACK_CAPABILITY: &str = "stopped-move-rollback-v1";
pub const SETTLE_PEER_LOSS_PATH: &str = "/internal/stopped-moves/v1/settle-peer-loss";
pub const CONFIRM_UNRESERVED_ABORT_PATH: &str =
    "/internal/stopped-moves/v1/confirm-unreserved-abort";
pub const CONFIRM_PRIVATE_SUBNET_ABORT_PATH: &str =
    "/internal/stopped-moves/v1/confirm-private-subnet-abort";
pub const CONFIRM_PRIVATE_TCP_ABORT_PATH: &str =
    "/internal/stopped-moves/v1/confirm-private-tcp-abort";
pub const INVENTORY_PATH: &str = "/internal/stopped-moves/v1/inventory";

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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostLossPredecessor {
    pub tls_fingerprint: String,
    #[serde(default)]
    pub enrollment_id: Option<String>,
}

impl HostLossPredecessor {
    pub fn valid(&self) -> bool {
        let pin_ok = if self.tls_fingerprint.is_empty() {
            self.enrollment_id.is_some()
        } else {
            self.tls_fingerprint.len() == 64
                && self
                    .tls_fingerprint
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        pin_ok
            && self
                .enrollment_id
                .as_deref()
                .is_none_or(crate::valid_host_operation_id)
    }

    pub fn matches(&self, pin: &str, enrollment_id: Option<&str>) -> bool {
        self.tls_fingerprint == pin && self.enrollment_id.as_deref() == enrollment_id
    }
}

fn valid_operations(operations: &[MoveIdentity], host_id: &str) -> bool {
    if !crate::valid_id(host_id) || operations.is_empty() || operations.len() > 4096 {
        return false;
    }
    let mut machines = HashSet::new();
    let mut endpoints = HashSet::new();
    operations
        .windows(2)
        .all(|pair| pair[0].operation < pair[1].operation)
        && operations.iter().all(|identity| {
            identity.valid()
                && (identity.source == host_id || identity.target == host_id)
                && machines.insert(identity.machine.as_str())
                && identity
                    .endpoints
                    .iter()
                    .all(|endpoint| endpoints.insert(endpoint.as_str()))
        })
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostLossClaim {
    pub acknowledge_permanent_loss: bool,
    pub expected_predecessor: HostLossPredecessor,
    pub operations: Vec<MoveIdentity>,
}

impl HostLossClaim {
    pub fn valid_for(&self, host_id: &str) -> bool {
        self.acknowledge_permanent_loss
            && self.expected_predecessor.valid()
            && valid_operations(&self.operations, host_id)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostLossOutcome {
    pub survivor: HostMove,
    pub fleet: FleetMove,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostLossReceipt {
    pub host_id: String,
    pub retirement_id: String,
    pub operations: Vec<MoveIdentity>,
    pub outcomes: Vec<HostLossOutcome>,
    pub member: bool,
}

impl HostLossReceipt {
    pub fn valid(&self) -> bool {
        crate::valid_id(&self.host_id)
            && crate::valid_host_operation_id(&self.retirement_id)
            && !self.member
            && valid_operations(&self.operations, &self.host_id)
            && self.outcomes.len() == self.operations.len()
            && self
                .operations
                .iter()
                .zip(&self.outcomes)
                .all(|(identity, outcome)| {
                    outcome.survivor.identity == *identity
                        && outcome.fleet.identity == *identity
                        && crate::valid_id(&outcome.survivor.daemon)
                        && loss_disposition(identity, &self.host_id, outcome.survivor.phase)
                            == Some(outcome.fleet.phase)
                })
    }

    pub fn matches_claim(&self, host_id: &str, claim: &HostLossClaim) -> bool {
        self.valid()
            && self.host_id == host_id
            && claim.valid_for(host_id)
            && self.operations == claim.operations
    }
}

pub fn loss_disposition(
    identity: &MoveIdentity,
    lost_host: &str,
    phase: HostPhase,
) -> Option<FleetPhase> {
    if identity.source == lost_host {
        match phase {
            HostPhase::TargetPublished => Some(FleetPhase::Published),
            HostPhase::TargetAbandoned | HostPhase::TargetAborted => Some(FleetPhase::Lost),
            _ => None,
        }
    } else if identity.target == lost_host {
        match phase {
            HostPhase::SourceAborted => Some(FleetPhase::Aborted),
            HostPhase::SourceFenced | HostPhase::SourceRetired => Some(FleetPhase::Lost),
            _ => None,
        }
    } else {
        None
    }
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
        self.survivor().is_some()
            && loss_disposition(&self.identity, &self.lost_host, phase).is_some_and(|outcome| {
                self.fleet_phase
                    .allows_loss(&self.identity, &self.lost_host, outcome)
            })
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
        self.protects_backing()
            || matches!(
                self,
                Self::SourceRetired | Self::TargetAborted | Self::TargetAbandoned
            )
    }

    pub fn holds_retirement_custody(self) -> bool {
        self.holds_namespace()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FleetMove {
    pub format: Format,
    pub identity: MoveIdentity,
    pub phase: FleetPhase,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmUnreservedAbort {
    pub fleet: FleetMove,
    pub daemon: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UnreservedAbortReceipt {
    pub claim: ConfirmUnreservedAbort,
    pub host: HostMove,
}

impl UnreservedAbortReceipt {
    pub fn valid(&self) -> bool {
        self.claim.fleet.phase == FleetPhase::Aborted
            && self.claim.fleet.identity == self.host.identity
            && self.claim.daemon == self.host.daemon
            && crate::valid_id(&self.host.daemon)
            && self.host.identity.valid()
            && self.host.phase == HostPhase::TargetAborted
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmPrivateSubnetAbort {
    pub fleet: FleetMove,
    pub daemon: String,
    pub reservations_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateSubnetAbortReceipt {
    pub claim: ConfirmPrivateSubnetAbort,
    pub host: HostMove,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmPrivateTcpAbort {
    pub fleet: FleetMove,
    pub daemon: String,
    pub reservations_sha256: String,
    pub endpoints: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateTcpAbortReceipt {
    pub claim: ConfirmPrivateTcpAbort,
    pub host: HostMove,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MoveInventory {
    pub daemon: String,
    pub moves: Vec<MoveInventoryEntry>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MoveInventoryEntry {
    pub host: HostMove,
    pub reservations: Option<MoveReservationInventory>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MoveReservationInventory {
    pub disposition: FleetPhase,
    pub reservations_sha256: String,
    pub subnet_reserved: bool,
    pub tcp_endpoints: Vec<String>,
    pub http_endpoints: Vec<String>,
    pub never_reserved: Vec<String>,
    pub unreserved_abort: Option<UnreservedAbortReceipt>,
    pub private_tcp_abort: Option<PrivateTcpAbortReceipt>,
    pub private_subnet_abort: Option<PrivateSubnetAbortReceipt>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TcpDeliveryAcknowledgment {
    pub fleet: FleetMove,
    pub daemon: String,
    pub reservations_sha256: String,
    pub publisher_policy_sha256: String,
    pub route_generation: NonZeroU64,
    pub replacements: Vec<TcpDeliveryReplacement>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TcpDeliveryReplacement {
    pub endpoint: String,
    pub address: SocketAddr,
}

impl TcpDeliveryAcknowledgment {
    pub fn valid(&self) -> bool {
        let identity = &self.fleet.identity;
        let mut destinations = HashSet::new();
        self.fleet.phase == FleetPhase::Published
            && identity.valid()
            && crate::valid_id(&self.daemon)
            && [&self.reservations_sha256, &self.publisher_policy_sha256]
                .into_iter()
                .all(|digest| {
                    digest.len() == 64
                        && digest
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
            && !self.replacements.is_empty()
            && self.replacements.len() == identity.endpoints.len()
            && identity
                .endpoints
                .iter()
                .zip(&self.replacements)
                .all(|(endpoint, replacement)| {
                    let ip = replacement.address.ip().to_canonical();
                    &replacement.endpoint == endpoint
                        && replacement.address.port() != 0
                        && !ip.is_unspecified()
                        && !ip.is_multicast()
                        && destinations.insert((ip, replacement.address.port()))
                })
    }
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TcpDeliveryObserved {
    pub acknowledgment: TcpDeliveryAcknowledgment,
    pub observed_for_ms: u64,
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

    #[test]
    fn permanent_loss_claim_requires_acknowledgement_and_the_canonical_exact_batch() {
        let claim = HostLossClaim {
            acknowledge_permanent_loss: true,
            expected_predecessor: HostLossPredecessor {
                tls_fingerprint: "a".repeat(64),
                enrollment_id: None,
            },
            operations: vec![identity()],
        };
        assert!(claim.valid_for("h_1"));
        assert!(
            serde_json::to_value(&claim).unwrap()["expected_predecessor"]
                .as_object()
                .unwrap()
                .get("enrollment_id")
                .is_some_and(serde_json::Value::is_null)
        );
        assert!(claim.valid_for("h_2"));
        assert!(!claim.valid_for("h_3"));

        let mut unacknowledged = claim.clone();
        unacknowledged.acknowledge_permanent_loss = false;
        assert!(!unacknowledged.valid_for("h_1"));

        let mut bad_predecessor = claim.clone();
        bad_predecessor.expected_predecessor.tls_fingerprint = "A".repeat(64);
        assert!(!bad_predecessor.valid_for("h_1"));

        let mut duplicate_operation = claim.clone();
        duplicate_operation.operations.push(identity());
        assert!(!duplicate_operation.valid_for("h_1"));

        let mut wrong_host = claim;
        wrong_host.operations[0].source = "h_3".into();
        assert!(!wrong_host.valid_for("h_1"));
    }

    #[test]
    fn loss_receipt_matches_the_complete_claim_and_typed_survivor_evidence() {
        let identity = identity();
        let claim = HostLossClaim {
            acknowledge_permanent_loss: true,
            expected_predecessor: HostLossPredecessor {
                tls_fingerprint: "a".repeat(64),
                enrollment_id: None,
            },
            operations: vec![identity.clone()],
        };
        let receipt = HostLossReceipt {
            host_id: "h_1".into(),
            retirement_id: "0".repeat(32),
            operations: vec![identity.clone()],
            outcomes: vec![HostLossOutcome {
                survivor: HostMove {
                    format: Format::V1,
                    identity: identity.clone(),
                    daemon: "daemon_1".into(),
                    phase: HostPhase::TargetPublished,
                    cleanup_parent_guid: None,
                },
                fleet: FleetMove {
                    format: Format::V1,
                    identity,
                    phase: FleetPhase::Published,
                },
            }],
            member: false,
        };
        assert!(receipt.matches_claim("h_1", &claim));

        let mut wrong = receipt;
        wrong.operations[0].stopped_version += 1;
        assert!(!wrong.matches_claim("h_1", &claim));
    }
}
