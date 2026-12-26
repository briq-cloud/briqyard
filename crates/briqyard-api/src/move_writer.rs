use crate::move_reader::{HostLossPredecessor, MoveIdentity};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU64;

pub const HOST_PREFIX: &str = "/v1/internal/stopped-move";
pub const STREAM_KEY_HEADER: &str = "x-briqyard-move-pool-key";
pub const START_CLAIM_HEADER: &str = "x-briqyard-relocate-claim";
pub const START_OUTCOME_HEADER: &str = "x-briqyard-start-outcome";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationBoot {
    pub intent: Intent,
    pub outcome: DestinationBootOutcome,
    pub machine: crate::Machine,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinationBootOutcome {
    RelocatedColdBoot,
    RelocatedBootFailed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskRole {
    Root,
    Data,
}

impl DiskRole {
    pub fn name(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Data => "data",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "root" => Some(Self::Root),
            "data" => Some(Self::Data),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DiskProof {
    pub role: DiskRole,
    pub snapshot_guid: NonZeroU64,
    pub logical_bytes: NonZeroU64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetReady {
    pub intent: Intent,
    pub stage_parent_guid: NonZeroU64,
    pub source_manifest_sha256: String,
}

impl DiskProof {
    pub const MAX_LOGICAL_BYTES: u64 = 64 << 30;

    pub fn stream_limit(&self) -> Option<u64> {
        let bytes = self.logical_bytes.get();
        (bytes <= Self::MAX_LOGICAL_BYTES).then(|| bytes * 2 + (1 << 20))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Participant {
    pub daemon: String,
    pub url: String,
    pub registration: HostLossPredecessor,
}

impl Participant {
    pub fn valid(&self) -> bool {
        crate::valid_id(&self.daemon)
            && self.url.starts_with("https://")
            && self.url.len() <= 4096
            && !self.url.chars().any(char::is_control)
            && !self.registration.tls_fingerprint.is_empty()
            && self.registration.valid()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub epoch: String,
    pub caller_digest: String,
    pub identity: MoveIdentity,
    pub source: Participant,
    pub target: Participant,
}

impl Intent {
    pub fn valid(&self) -> bool {
        crate::valid_id(&self.epoch)
            && self.identity.valid()
            && self.caller_digest.len() == 64
            && self
                .caller_digest
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && self.source.valid()
            && self.target.valid()
            && self.source.daemon != self.target.daemon
    }
}
