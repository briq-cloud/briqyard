//! A disk fork of a machine bound to a gateway loaded policy, behind its own gateway with the
//! same rules (ADR 0176): the proof a create carries, and what a machine says of it.

use super::*;

pub const POLICY_FORK_PROOF_FORMAT: u32 = 1;
/// The gateway's own bounds on a policy (its `egress.rs`).
pub const POLICY_MAX_HOSTS: usize = 100;
pub const POLICY_MAX_ID_BYTES: usize = 128;
pub const POLICY_FORK_PROOF_MAX_BYTES: usize = 64 * 1024;

/// One side of the proof: what the gateway's policy object names besides its hosts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyIdentity {
    pub namespace: String,
    pub team_id: String,
    pub briq_id: String,
}

/// The canonical rules and both identities: the daemon rebuilds the source's and the target's
/// commitments from it and matches them with the source record's binding and the request's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyForkProof {
    pub proof_format: u32,
    pub policy_format: u32,
    /// Exactly the gateway's canonical list: lowercase exact hostnames, strictly ascending;
    /// empty denies everything.
    pub hosts: Vec<String>,
    pub source: PolicyIdentity,
    pub target: PolicyIdentity,
}

/// What a machine made by a policy fork says of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyFork {
    pub source_machine: String,
    pub source_namespace: String,
    pub source_policy: GatewayPolicyBinding,
}

impl PolicyForkProof {
    /// The proof's own shape; nothing it says is taken as a match.
    pub fn check(&self) -> Result<(), String> {
        if self.proof_format != POLICY_FORK_PROOF_FORMAT {
            return Err(format!(
                "policy_proof.proof_format {}: want {POLICY_FORK_PROOF_FORMAT}",
                self.proof_format
            ));
        }
        if self.policy_format != GATEWAY_POLICY_FORMAT {
            return Err(format!(
                "policy_proof.policy_format {}: want {GATEWAY_POLICY_FORMAT}",
                self.policy_format
            ));
        }
        for id in [&self.source, &self.target]
            .into_iter()
            .flat_map(|i| [&i.namespace, &i.team_id, &i.briq_id])
        {
            if !policy_id(id) {
                return Err(
                    "policy_proof: an identifier is empty, too long or not A-Z, a-z, 0-9, _ or -"
                        .into(),
                );
            }
        }
        if self.hosts.len() > POLICY_MAX_HOSTS {
            return Err(format!("policy_proof.hosts: at most {POLICY_MAX_HOSTS}"));
        }
        if self
            .hosts
            .iter()
            .any(|h| canonical_host(h).as_deref() != Some(h.as_str()))
            || self.hosts.windows(2).any(|w| w[0] >= w[1])
        {
            return Err(
                "policy_proof.hosts: want the canonical list, lowercase exact hostnames strictly ascending"
                    .into(),
            );
        }
        if serde_json::to_vec(self).map_or(true, |b| b.len() > POLICY_FORK_PROOF_MAX_BYTES) {
            return Err(format!(
                "policy_proof: at most {POLICY_FORK_PROOF_MAX_BYTES} bytes"
            ));
        }
        Ok(())
    }

    /// The bytes the gateway digests for `who`: the compact JSON of its canonical policy, fields
    /// in this order.
    pub fn canonical(&self, who: &PolicyIdentity) -> Vec<u8> {
        #[derive(Serialize)]
        struct Canonical<'a> {
            policy_format: u32,
            namespace: &'a str,
            team_id: &'a str,
            briq_id: &'a str,
            hosts: &'a [String],
        }
        serde_json::to_vec(&Canonical {
            policy_format: self.policy_format,
            namespace: &who.namespace,
            team_id: &who.team_id,
            briq_id: &who.briq_id,
            hosts: &self.hosts,
        })
        .expect("strings serialize")
    }
}

fn policy_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= POLICY_MAX_ID_BYTES
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// The gateway's canonical form of an exact ASCII DNS name, or `None`: two labels or more,
/// each 1–63 letters, digits and inner hyphens, 253 bytes at most, and a last label that is
/// not a number (all digits, or `0x…`).
pub fn canonical_host(host: &str) -> Option<String> {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in &labels {
        let b = label.as_bytes();
        if b.is_empty()
            || b.len() > 63
            || !b.first().is_some_and(u8::is_ascii_alphanumeric)
            || !b.last().is_some_and(u8::is_ascii_alphanumeric)
            || !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        {
            return None;
        }
    }
    let last = labels[labels.len() - 1].to_ascii_lowercase();
    let numeric = last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    if numeric {
        return None;
    }
    Some(host.to_ascii_lowercase())
}
