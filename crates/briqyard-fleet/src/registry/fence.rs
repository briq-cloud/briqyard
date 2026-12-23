//! Moves of a stopped machine between hosts, as the fleet reads them (ADR 0184): the typed
//! entry the registry keeps for each machine, and the one place that says where an affected
//! machine, endpoint or namespace may be routed. This version reads, fences and never starts a
//! move.

use super::*;
use api::move_reader::{FleetMove, FleetPhase};
use serde::de::{Deserializer, Error as _, MapAccess, Visitor};
use std::collections::BTreeSet;

/// machine id → its move. Loading refuses an entry that is malformed, filed under another
/// machine, or repeated by key, operation or endpoint: a registry the fleet cannot read in
/// full is never read in part.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(transparent)]
pub struct FencedMoves(BTreeMap<String, FleetMove>);

impl FencedMoves {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &FleetMove> {
        self.0.values()
    }

    pub fn insert(&mut self, machine: String, entry: FleetMove) -> anyhow::Result<()> {
        anyhow::ensure!(
            entry.identity.valid() && entry.identity.machine == machine,
            "invalid fenced move identity"
        );
        if let Some(old) = self.0.get(&machine) {
            anyhow::ensure!(
                old.identity == entry.identity,
                "conflicting fenced move identity"
            );
        }
        self.0.insert(machine, entry);
        Ok(())
    }
}

impl<'de> Deserialize<'de> for FencedMoves {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Keyed;
        impl<'de> Visitor<'de> for Keyed {
            type Value = FencedMoves;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a map of machine id to fenced move")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<FencedMoves, A::Error> {
                let mut moves = BTreeMap::new();
                let mut operations = BTreeSet::new();
                let mut endpoints = BTreeSet::new();
                while let Some((machine, entry)) = map.next_entry::<String, FleetMove>()? {
                    let id = &entry.identity;
                    if !id.valid() {
                        return Err(A::Error::custom(format!(
                            "fenced move of {machine}: invalid identity"
                        )));
                    }
                    if id.machine != machine {
                        return Err(A::Error::custom(format!(
                            "fenced move filed under {machine} names machine {}",
                            id.machine
                        )));
                    }
                    if !operations.insert(id.operation.clone()) {
                        return Err(A::Error::custom(format!(
                            "fenced move operation {} appears twice",
                            id.operation
                        )));
                    }
                    if let Some(endpoint) = id
                        .endpoints
                        .iter()
                        .find(|e| !endpoints.insert((*e).clone()))
                    {
                        return Err(A::Error::custom(format!(
                            "endpoint {endpoint} is in two fenced moves"
                        )));
                    }
                    if moves.insert(machine.clone(), entry).is_some() {
                        return Err(A::Error::custom(format!(
                            "fenced move of {machine} appears twice"
                        )));
                    }
                }
                Ok(FencedMoves(moves))
            }
        }
        deserializer.deserialize_map(Keyed)
    }
}

/// Where a request about a machine, endpoint or namespace may go.
#[derive(Debug, PartialEq, Eq)]
pub enum Fence<'a> {
    /// No move names it.
    Clear,
    /// A settled move: this host alone.
    Owner(&'a str),
    /// No host may answer for it: the move is unresolved, its owners disagree, or its owner is
    /// not a host the fleet knows.
    Unavailable(&'a FleetMove),
    Lost(&'a FleetMove),
}

impl<'a> Fence<'a> {
    fn held(self) -> Option<&'a FleetMove> {
        match self {
            Fence::Unavailable(m) | Fence::Lost(m) => Some(m),
            _ => None,
        }
    }

    fn hides_from(&self, host: &str) -> bool {
        match self {
            Fence::Clear => false,
            Fence::Owner(owner) => *owner != host,
            Fence::Unavailable(_) | Fence::Lost(_) => true,
        }
    }
}

impl Registry {
    pub fn holds_stopped_move_custody(&self, host: &str) -> bool {
        self.hosts
            .get(host)
            .and_then(|rec| rec.stopped_move_custody)
            == Some(true)
            || self.fenced_moves.iter().any(|m| {
                let source = m.identity.source == host;
                let target = m.identity.target == host;
                (source || target)
                    && (matches!(
                        self.fence_machine(&m.identity.machine),
                        Fence::Unavailable(_) | Fence::Lost(_)
                    ) || (source && m.phase == FleetPhase::Published)
                        || (target && m.phase == FleetPhase::Aborted))
            })
    }

    fn resolve<'a>(&'a self, moves: impl Iterator<Item = &'a FleetMove>) -> Fence<'a> {
        let mut owner: Option<(&'a str, &'a FleetMove)> = None;
        let mut unresolved = None;
        for m in moves {
            if m.phase == FleetPhase::Lost {
                return Fence::Lost(m);
            }
            match (m.phase.owner(&m.identity), owner) {
                (Some(host), Some((previous, _))) if previous == host => {}
                (Some(host), None) => owner = Some((host, m)),
                _ => {
                    unresolved.get_or_insert(m);
                }
            }
        }
        if let Some(m) = unresolved {
            return Fence::Unavailable(m);
        }
        match owner {
            None => Fence::Clear,
            Some((host, _)) if self.hosts.contains_key(host) => Fence::Owner(host),
            Some((_, m)) => Fence::Unavailable(m),
        }
    }

    pub fn fence_machine(&self, id: &str) -> Fence<'_> {
        match self.fenced_moves.0.get(id) {
            Some(m) => self.fence_namespace(&m.identity.namespace),
            None => Fence::Clear,
        }
    }

    pub fn fence_namespace(&self, namespace: &str) -> Fence<'_> {
        self.resolve(
            self.fenced_moves
                .iter()
                .filter(|m| m.identity.namespace == namespace),
        )
    }

    pub fn fence_endpoint(&self, id: &str) -> Fence<'_> {
        match self
            .fenced_moves
            .iter()
            .find(|m| m.identity.endpoints.iter().any(|e| e == id))
        {
            Some(m) => self.fence_namespace(&m.identity.namespace),
            None => Fence::Clear,
        }
    }

    /// The first unresolved or lost move that names any of these, if one does.
    pub fn fenced(
        &self,
        namespaces: &[&str],
        machines: &[&str],
        endpoints: &[&str],
    ) -> Option<&FleetMove> {
        namespaces
            .iter()
            .find_map(|n| self.fence_namespace(n).held())
            .or_else(|| machines.iter().find_map(|m| self.fence_machine(m).held()))
            .or_else(|| endpoints.iter().find_map(|e| self.fence_endpoint(e).held()))
    }

    /// Moves whose machine has no current host to answer for it, but is not known lost.
    pub fn unresolved_moves(&self) -> impl Iterator<Item = &FleetMove> {
        self.fenced_moves.iter().filter(|m| {
            matches!(
                self.fence_machine(&m.identity.machine),
                Fence::Unavailable(_)
            )
        })
    }

    /// Whether a report of `host` about a namespace or machine is not one to show or learn: the
    /// fence has no owner for it, or another host owns it.
    pub fn hidden_report(&self, host: &str, namespace: &str, machine: &str) -> bool {
        (!namespace.is_empty() && self.fence_namespace(namespace).hides_from(host))
            || (!machine.is_empty() && self.fence_machine(machine).hides_from(host))
    }

    pub fn hidden_endpoint(&self, host: &str, endpoint: &str, machine: &str) -> bool {
        self.fence_endpoint(endpoint).hides_from(host) || self.hidden_report(host, "", machine)
    }

    /// An item of a listing by `host` that is not shown: a vacated namespace's, or a fenced one's.
    pub fn withheld(&self, host: &str, namespace: &str, machine: &str) -> bool {
        self.vacated_item(host, namespace, machine) || self.hidden_report(host, namespace, machine)
    }

    /// Whether a heartbeat of `host` may pin `namespace` to it.
    pub(super) fn learnable(&self, namespace: &str, host: &str) -> bool {
        !self.fence_namespace(namespace).hides_from(host)
    }

    /// Points the indexes of every settled move at its owner.
    pub(crate) fn settle_fences(&mut self) {
        let settled: Vec<(String, String, Vec<String>, String)> = self
            .fenced_moves
            .iter()
            .filter_map(|m| {
                let owner = match self.fence_machine(&m.identity.machine) {
                    Fence::Owner(owner) => owner.to_string(),
                    _ => return None,
                };
                Some((
                    m.identity.machine.clone(),
                    m.identity.namespace.clone(),
                    m.identity.endpoints.clone(),
                    owner,
                ))
            })
            .collect();
        for (machine, namespace, endpoints, owner) in settled {
            self.machines.insert(machine, owner.clone());
            for endpoint in endpoints {
                self.endpoints.insert(endpoint, owner.clone());
            }
            if self.namespaces.get(&namespace) != Some(&owner) {
                self.namespaces.insert(namespace.clone(), owner);
                self.note_namespace_create(&namespace);
            }
        }
    }
}
