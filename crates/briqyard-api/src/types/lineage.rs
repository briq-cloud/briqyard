//! Host-local volume lineages and their readers (ADR 0153).

use super::*;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lineage {
    pub id: String,
    /// Set by the fleet's aggregate listing; empty on a host's own answer.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    pub team: String,
    pub size_gb: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    /// Host-time publication sequence of the current head.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    /// The machine that published the current head.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_by: Option<String>,
    pub used: u64,
    #[serde(default)]
    pub readers: Vec<String>,
    /// `live`, `deleting`, or `deleted` for a tombstone.
    pub state: String,
}
