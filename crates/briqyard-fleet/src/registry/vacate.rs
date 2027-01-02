//! A fresh namespace taken from a host the fleet cannot reach (ADR 0173): the record of a plain
//! first create, the tombstone of a vacate, and what each one refuses.

use super::*;

/// How long a tombstone stands whatever the host's reports say: as long as a forward is given.
pub const TOMBSTONE_FLOOR: Duration = Duration::seconds(900);

impl Registry {
    /// Records that a plain first create pinned `namespace` to `host` at its current version.
    pub fn note_first_create(&mut self, namespace: &str, host: &str, now: DateTime<Utc>) {
        let version = self.namespace_version(namespace);
        self.first_creates.insert(
            namespace.into(),
            FirstCreate {
                host: host.into(),
                version,
                at: now,
                machine: None,
            },
        );
    }

    /// The machine the host answered a plain first create with, while the record stands.
    pub fn note_first_machine(&mut self, namespace: &str, host: &str, machine: &str) {
        if let Some(first) = self
            .first_creates
            .get_mut(namespace)
            .filter(|f| f.host == host)
        {
            first.machine = Some(machine.into());
        }
    }

    /// Whether `namespace` was vacated from `host` and may not come back to it.
    pub fn vacated_on(&self, namespace: &str, host: &str) -> bool {
        self.vacated.get(namespace).is_some_and(|v| v.host == host)
    }

    /// The namespace a vacated machine id belonged to.
    pub fn vacated_machine(&self, machine: &str) -> Option<&str> {
        self.vacated
            .iter()
            .find(|(_, v)| v.machines.iter().any(|m| m == machine))
            .map(|(namespace, _)| namespace.as_str())
    }

    /// Indexes a machine `host` made in `namespace`, unless the namespace was vacated from the
    /// host meanwhile: then the tombstone names the machine, so it answers 410 and is cleaned.
    pub fn index_machine(&mut self, machine: &str, namespace: &str, host: &str) {
        match self.vacated.get_mut(namespace).filter(|v| v.host == host) {
            Some(v) => {
                if !v.machines.iter().any(|m| m == machine) {
                    v.machines.push(machine.into());
                }
            }
            None => {
                self.machines.insert(machine.into(), host.into());
            }
        }
    }

    /// Whether `machine` is one the fleet knew of a namespace vacated from `host`.
    pub fn vacated_machine_on(&self, host: &str, machine: &str) -> bool {
        self.vacated
            .values()
            .any(|v| v.host == host && v.machines.iter().any(|m| m == machine))
    }

    /// Whether an item of a listing by `host` is of a namespace vacated from it: its namespace,
    /// or its machine, which the tombstone names.
    pub fn vacated_item(&self, host: &str, namespace: &str, machine: &str) -> bool {
        self.vacated_on(namespace, host)
            || (!machine.is_empty() && self.vacated_machine_on(host, machine))
    }

    /// Whether a listing scoped to `namespace` leaves `host` out: nothing of that namespace is
    /// asked of the host it was vacated from.
    pub fn left_out(&self, host: &str, namespace: Option<&str>) -> bool {
        namespace.is_some_and(|namespace| self.vacated_on(namespace, host))
    }

    /// Whether a host's answer about one machine, endpoint or listed item is of a namespace
    /// vacated from that host: its `namespace`, or its machine, which the tombstone names.
    pub fn vacated_value(&self, host: &str, value: &serde_json::Value) -> bool {
        ["namespace", "tenant", "team"]
            .iter()
            .filter_map(|key| value[key].as_str())
            .any(|namespace| self.vacated_on(namespace, host))
            || ["machine_id", "id"]
                .iter()
                .filter_map(|key| value[key].as_str())
                .any(|machine| self.vacated_machine_on(host, machine))
    }

    /// What the registry alone says of vacating `namespace` from `host` at `now`: it is done, it
    /// can be done once the host is proven unreachable, or it cannot. `window` is how long a
    /// first create can be vacated.
    pub fn vacatable(
        &self,
        namespace: &str,
        host: &str,
        now: DateTime<Utc>,
        window: Duration,
    ) -> Result<Vacatable, VacateRefusal> {
        if self.vacated_on(namespace, host) {
            return Ok(Vacatable::Done);
        }
        let fresh = self.first_creates.get(namespace).is_some_and(|f| {
            f.host == host && f.version == self.namespace_version(namespace) && now - f.at <= window
        });
        if !fresh
            || self.namespaces.get(namespace).map(String::as_str) != Some(host)
            || !self.hosts.contains_key(host)
            || self.namespace_inflight(namespace)
        {
            return Err(VacateRefusal::NotVacatable);
        }
        if self.vacated.contains_key(namespace) {
            return Err(VacateRefusal::VacatedElsewhere);
        }
        Ok(Vacatable::Now)
    }

    /// Takes `namespace` from `host`: the tombstone, the pin and the index entries go in one
    /// step, and what the host's figures held for it is given back. The caller has found it
    /// `vacatable` and writes the registry before answering.
    pub fn vacate(&mut self, namespace: &str, host: &str, now: DateTime<Utc>) {
        let machines: Vec<String> = self
            .first_creates
            .remove(namespace)
            .and_then(|f| f.machine)
            .into_iter()
            .collect();
        self.machines
            .retain(|id, h| !(h == host && machines.contains(id)));
        if let Some(h) = self.hosts.get_mut(host) {
            while let Some(i) = h.holds.iter().position(|x| x.namespace == namespace) {
                let hold = h.give_back(i);
                h.just_placed.remove(&hold.id);
            }
        }
        self.vacated.insert(
            namespace.into(),
            Vacated {
                host: host.into(),
                at: now,
                machines,
                reclaimed_at: None,
            },
        );
        if self.namespaces.remove(namespace).is_some() {
            self.note_namespace_create(namespace);
        }
        self.pinned_at.remove(namespace);
        tracing::info!(namespace, host, "namespace vacated");
    }

    /// The tombstones of `host` that its machines have not been deleted for yet.
    pub fn unreclaimed(&self, host: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .vacated
            .iter()
            .filter(|(_, v)| v.host == host && v.reclaimed_at.is_none())
            .map(|(namespace, _)| namespace.clone())
            .collect();
        out.sort();
        out
    }

    /// Whether the tombstone `namespace` has now is the one made at `generation` for `host`, not
    /// yet cleaned: a clean checks it right before each delete, so one that outlived its
    /// tombstone (cleaned by another, dropped, the host forgotten) deletes nothing.
    pub fn reclaim_current(&self, namespace: &str, host: &str, generation: DateTime<Utc>) -> bool {
        self.vacated
            .get(namespace)
            .is_some_and(|v| v.host == host && v.at == generation && v.reclaimed_at.is_none())
    }

    /// Notes that the fleet deleted `namespace`'s machines and the namespace itself on `host`.
    pub fn reclaimed(
        &mut self,
        namespace: &str,
        host: &str,
        generation: DateTime<Utc>,
        now: DateTime<Utc>,
    ) {
        if self.reclaim_current(namespace, host, generation) {
            if let Some(v) = self.vacated.get_mut(namespace) {
                v.reclaimed_at = Some(now);
            }
        }
    }

    /// Starts the clean of `namespace`'s tombstone when none runs and none started within
    /// `within`: the tombstone's generation to clean for. One at a time per namespace, whatever
    /// a clean's duration.
    pub fn start_reclaim(
        &mut self,
        namespace: &str,
        within: std::time::Duration,
    ) -> Option<DateTime<Utc>> {
        let generation = self.vacated.get(namespace)?.at;
        let now = std::time::Instant::now();
        let due = !self.reclaiming.contains(namespace)
            && self
                .reclaim_started
                .get(namespace)
                .is_none_or(|at| now.duration_since(*at) >= within);
        due.then(|| {
            self.reclaiming.insert(namespace.into());
            self.reclaim_started.insert(namespace.into(), now);
            generation
        })
    }

    /// The clean of `namespace` is over, whatever it came to.
    pub fn end_reclaim(&mut self, namespace: &str) {
        self.reclaiming.remove(namespace);
    }

    /// What a report from `host`, received at `at`, says of its tombstones. A namespace it still
    /// lists after the clean is back (a create that reached the host late): the clean is owed
    /// again. One it omits ends the tombstone, once the tombstone is `TOMBSTONE_FLOOR` old: a
    /// create blocked on the host for a pull may still land, and a retry of the caller's may
    /// still ask for the machine.
    pub(super) fn settle_vacated(&mut self, host: &str, listed: &[String], at: DateTime<Utc>) {
        self.vacated.retain(|namespace, v| {
            if v.host != host {
                return true;
            }
            let cleaned = v.reclaimed_at.is_some_and(|done| done < at);
            if cleaned && listed.contains(namespace) {
                v.reclaimed_at = None;
            }
            !cleaned || listed.contains(namespace) || at - v.at < TOMBSTONE_FLOOR
        });
        let vacated = &self.vacated;
        self.reclaim_started
            .retain(|namespace, _| vacated.contains_key(namespace));
    }

    /// Forgets a first create no later than `window` old, and a tombstone of a host that is gone.
    pub(super) fn expire_vacate(&mut self, now: DateTime<Utc>, window: Duration) {
        self.first_creates.retain(|_, f| now - f.at <= window);
        let hosts = &self.hosts;
        self.vacated.retain(|_, v| hosts.contains_key(&v.host));
    }
}
