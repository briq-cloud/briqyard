//! The hosts the fleet knows, where each namespace lives, and the decisions made from that:
//! placement, and when to add or release a host. Pure logic, tested without a network.

use briqyard_api::{self as api, Capacity, Condition, DaemonStart, Host};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

mod admission_holds;
mod backup_view;
mod fence;
mod shared;
mod tokens;
mod vacate;
pub use fence::*;
pub use shared::*;
pub use tokens::*;

/// What a registry or host record holds that this fleet does not know, kept as it was and
/// written back: a fleet older than its registry (a rollback) loses nothing at its next write.
pub type Unknown = BTreeMap<String, serde_json::Value>;

/// A host's pool key (ADR 0026): 32 random bytes as 64 hex digits, ZFS's `hex` key format.
/// Never printed: its `Debug` shows nothing of it.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PoolKey(String);

impl PoolKey {
    fn random() -> PoolKey {
        use rand::RngCore;
        let mut b = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut b);
        PoolKey(b.iter().map(|x| format!("{x:02x}")).collect())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The key itself, for the one answer that carries it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for PoolKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_empty() {
            "PoolKey(none)"
        } else {
            "PoolKey(..)"
        })
    }
}

/// A host as the fleet keeps it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HostRec {
    #[serde(default)]
    pub egress_siblings_v1: bool,
    #[serde(default)]
    pub named_memory_fork_v1: bool,
    #[serde(default)]
    pub volume_lineage_v1: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named_memory_profiles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warm_pool_profiles: Vec<String>,
    /// The runtime classes it serves besides `default`, as its last heartbeat said (ADR 0088).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_classes: Vec<api::RuntimeClassInfo>,
    pub id: String,
    pub url: String,
    /// The address the bootstrap reaches the server at over SSH, when it is not the API's
    /// (a host added with its API on a private network, ADR 0028); empty: the API's.
    #[serde(default)]
    pub ssh: String,
    /// The host's API token: what the fleet forwards with, and what the host's heartbeats
    /// present. Made at `host add` (the bootstrap writes it into the host) or set by `hosts:`.
    #[serde(default)]
    pub token: String,
    /// The SHA-256 of the host's API certificate: the only certificate the fleet accepts from
    /// it, and the one its heartbeats must report. Set by the bootstrap or by `hosts:`; empty
    /// for a host on plain HTTP (ADR 0020).
    #[serde(default)]
    pub tls_fingerprint: String,
    #[serde(default)]
    pub region: String,
    /// How the host came: `static` (`hosts:`), `manual` (`host add`) or `join` (a join token).
    #[serde(default)]
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment: Option<crate::enrollment::Enrollment>,
    /// ready, draining, retiring, upgrading, down, provisioning, bootstrapped, joining, failed
    pub state: String,
    #[serde(default)]
    pub capacity: Capacity,
    /// What the host reported last, plus what its holds took since (ADR 0044).
    #[serde(default)]
    pub used: Capacity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_policy: Option<api::MemoryPolicy>,
    #[serde(default)]
    pub machines: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_move_custody: Option<bool>,
    #[serde(default)]
    #[serde(alias = "tenants")]
    pub namespaces: Vec<String>,
    pub last_seen: DateTime<Utc>,
    #[serde(skip)]
    pub peer_replies: u64,
    #[serde(skip)]
    pub retirement_observation: Option<RetirementObservation>,
    #[serde(default)]
    pub version: String,
    /// Free space for disks, in MB, from the last report, less what its holds took since.
    /// `None`: the host reports no figure and is not held to one; `Some(0)` is a full pool. A
    /// record saved by a fleet that kept 0 for "no figure" loads as `None` until the next report.
    #[serde(
        default,
        deserialize_with = "saved_disk_free",
        skip_serializing_if = "Option::is_none"
    )]
    pub disk_free_mb: Option<u64>,
    /// The boot gate's size, from the last report (ADR 0129); `None` from a daemon older than
    /// ADR 0130, which is never held to a queue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boots_at_once: Option<u32>,
    /// Boots the host had accepted and not let out of the gate, by its last report (ADR 0130).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_queue: Option<u32>,
    /// The host's CPUs, by its last report (ADR 0216). In memory only: a restarted fleet has
    /// none until the next report.
    #[serde(skip)]
    pub cpu: Option<api::HostCpu>,
    /// The CPU of each hold made in the last `JUST_PLACED`, and when, by hold id: kept when a
    /// report lists the create, since its busy figure does not show it yet (ADR 0216). In memory
    /// only.
    #[serde(skip)]
    pub just_placed: BTreeMap<u64, (u32, DateTime<Utc>)>,
    /// The last thing the bootstrap or an upgrade said.
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub bootstrap_attempts: u32,
    /// `PUBLIC_TCP_PORTS` for this host's bootstrap (ADR 0028): what its public interface takes
    /// besides SSH, and its machines reach on it. Set when the fleet adds it, from the request or
    /// `bootstrap.public_tcp_ports`, so a later change of either leaves
    /// it; absent (a record from before): that fleet-wide value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_tcp_ports: Option<Vec<u16>>,
    /// Memory and disk pressure, from the last heartbeat (ADR 0021).
    #[serde(default)]
    pub conditions: Vec<Condition>,
    /// The labels of the join token the host came with (ADR 0059).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// The id of the join token the host came with (ADR 0059); empty: it did not join.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub join_token: String,
    /// The key of the host's pool (ADR 0026), made the first time the host asks for it and
    /// served to that host alone; never in `to_api`, gone with the record.
    #[serde(default, skip_serializing_if = "PoolKey::is_empty")]
    pub pool_key: PoolKey,
    /// Fields this fleet does not know, written back as they were.
    #[serde(flatten)]
    pub unknown: Unknown,
    /// The daemon's last start, from the last heartbeat (ADR 0027).
    #[serde(default)]
    pub started: Option<DaemonStart>,
    /// What placement counted on the host that its last report did not (ADR 0044). In memory
    /// only: the next report after a restart is the truth.
    #[serde(skip)]
    pub holds: Vec<Hold>,
    /// The fleet could not reach the host lately (a read or a forward that got no answer): a
    /// preference against placing a new namespace there, never a refusal (ADR 0169). In memory
    /// only; the host's next heartbeat or answered read clears it.
    #[serde(skip)]
    pub suspect: bool,
    /// What the last report that said it listed as counted in `used` (ADR 0214); `None`: no
    /// daemon of this host has said. In memory only, as the holds are.
    #[serde(skip)]
    pub counted: Option<api::Counted>,
    /// When the report `counted` comes from was applied.
    #[serde(skip)]
    pub counted_at: DateTime<Utc>,
    /// The daemon process and `seq` of the last heartbeat or poll applied: an older one of that
    /// process is ignored whole. A status probe reads the figures alone and is not one.
    #[serde(skip)]
    pub whole_report: Option<(String, u64)>,
}

#[derive(Clone, Copy, Debug)]
pub struct RetirementObservation {
    pub started: std::time::Instant,
    pub empty: bool,
}

/// How long past its answer a create's hold waits for a report to list it, before the report's
/// figure is taken to include it (ADR 0214).
const SETTLE: Duration = Duration::seconds(60);
/// How long after a daemon process was last heard a report of an earlier one is taken as late
/// (ADR 0214). Past it, any process is heard: a clock set back never silences a host for good.
const LATE: Duration = Duration::seconds(60);

/// How long a create's CPU counts on its host besides what the host reports busy (ADR 0216).
const JUST_PLACED: Duration = Duration::seconds(60);
/// How much a host's idle CPU counts against its free memory: memory has priority (ADR 0216).
const COMPUTE_WEIGHT: f64 = 1.5;
/// What a ready seed adds to a host's score (ADR 0216).
const SEED_BONUS: f64 = 0.25;

/// What one decision for a new namespace asks of the hosts it ranks.
pub struct Choice<'a> {
    pub second_choice: &'a [String],
    /// `placement.balance_cpu` (ADR 0216).
    pub balance_cpu: bool,
    pub all_default: bool,
    /// For a request that spills, the waves from which a host is deep (ADR 0130).
    pub spill: Option<u32>,
    pub cpu_millis: u32,
}

/// What memory and CPU say of a host for a new namespace (ADR 0216).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Score {
    pub score: f64,
    pub room: f64,
    pub compute: f64,
    pub seeded: bool,
}

/// How a host was chosen with `placement.balance_cpu` on.
#[derive(Clone, Debug, PartialEq)]
pub enum Ranked {
    Score(Score),
    /// By memory alone, since `lacking` reports no CPU figures.
    Memory {
        lacking: String,
    },
}

impl Ranked {
    pub fn log(&self, namespace: &str, host: &str) {
        match self {
            Ranked::Score(s) => tracing::info!(
                namespace,
                host,
                rank = "score",
                score = s.score,
                room = s.room,
                compute = s.compute,
                seeded = s.seeded,
                "namespace placed"
            ),
            Ranked::Memory { lacking } => tracing::info!(
                namespace,
                host,
                rank = "memory",
                lacking,
                "namespace placed"
            ),
        }
    }
}

/// The host a new namespace takes among `candidates`, each able to take it: a host the fleet
/// could reach lately first (ADR 0169), then a host with a validated seed, then a default machine
/// away from a host with a hypervisor of its own (ADR 0088), then, for a request that spills,
/// fewer whole waves, then `HostRec::load_order`. A deep host loses the seed and the hypervisor
/// preference (ADR 0130).
///
/// With `balance_cpu` on and CPU figures from every candidate, the share of memory used gives way
/// to a score of memory and CPU, and the seed is a part of that score instead of a key of its own
/// (ADR 0216). `need_mb` is what the machine reserves on a host.
pub fn choose<'h>(
    candidates: &[&'h HostRec],
    choice: &Choice,
    seeded: impl Fn(&HostRec) -> bool,
    need_mb: impl Fn(&HostRec) -> u32,
    now: DateTime<Utc>,
) -> Option<(&'h HostRec, Option<Ranked>)> {
    let lacking = candidates
        .iter()
        .filter(|h| h.cpu.is_none_or(|c| c.threads == 0))
        .map(|h| &h.id)
        .min()
        .filter(|_| choice.balance_cpu);
    let by_score = choice.balance_cpu && lacking.is_none();
    let top_mhz = candidates
        .iter()
        .map(|h| h.cpu.and_then(|c| c.max_mhz).filter(|mhz| *mhz > 0))
        .collect::<Option<Vec<_>>>()
        .and_then(|all| all.into_iter().max());
    // Free memory is compared in MB, against the largest candidate: a wake needs its memory on
    // its own host, however large that host is.
    let top_memory = candidates.iter().map(|h| h.capacity.memory_mb).max();
    let top_memory = f64::from(top_memory.unwrap_or(0).max(1));
    let deep = |h: &HostRec| choice.spill.is_some_and(|n| h.waves() >= n);
    let scored = |h: &HostRec| {
        let cpu = h.cpu.filter(|_| by_score)?;
        let seeded = seeded(h) && !deep(h);
        let free_mb =
            f64::from(h.capacity.memory_mb) - f64::from(h.used.memory_mb) - f64::from(need_mb(h));
        let room = free_mb / top_memory;
        let speed = top_mhz
            .zip(cpu.max_mhz)
            .map_or(1.0, |(top, mhz)| f64::from(mhz) / f64::from(top));
        let threads = f64::from(cpu.threads) * 1000.0;
        let taken = f64::from(cpu.busy_millis)
            + h.just_placed_millis(now) as f64
            + f64::from(choice.cpu_millis);
        let free = (threads - taken) / threads;
        // A slower host ranks below a faster one with the same share, saturated or not.
        let compute = if free >= 0.0 {
            free * speed
        } else {
            free / speed
        };
        let bonus = if seeded { SEED_BONUS } else { 0.0 };
        Some(Score {
            score: room.min(COMPUTE_WEIGHT * compute) + bonus,
            room,
            compute,
            seeded,
        })
    };
    let key = |h: &HostRec| {
        (
            !h.suspect,
            !by_score && seeded(h) && !deep(h),
            !(choice.all_default && h.serves_nested()) && !deep(h),
            std::cmp::Reverse(choice.spill.map_or(0, |_| h.waves())),
        )
    };
    let preferred = |h: &HostRec| !choice.second_choice.contains(&h.id);
    let (best, score) = candidates
        .iter()
        .map(|h| (*h, scored(h)))
        .max_by(|(a, x), (b, y)| {
            key(a).cmp(&key(b)).then_with(|| match (x, y) {
                (Some(x), Some(y)) => (!a.avoided())
                    .cmp(&!b.avoided())
                    .then_with(|| preferred(a).cmp(&preferred(b)))
                    .then_with(|| x.score.total_cmp(&y.score))
                    .then_with(|| x.room.total_cmp(&y.room))
                    .then_with(|| b.id.cmp(&a.id)),
                _ => a.load_order(b, choice.second_choice),
            })
        })?;
    let ranked = match lacking {
        Some(lacking) => Some(Ranked::Memory {
            lacking: lacking.clone(),
        }),
        None => score.map(Ranked::Score),
    };
    Some((best, ranked))
}

/// What the fleet takes of a report (ADR 0214).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reported {
    Taken,
    /// The same process has said something newer of its figures: they are kept, the rest of
    /// the report is taken.
    Superseded,
    /// Out of order or from an earlier process: nothing of it is taken.
    Late,
}

/// A create (or a gateway) placed on a host, counted in its `used` and `disk_free_mb` until a
/// report counts it instead (ADR 0044, ADR 0214).
#[derive(Clone, Debug, Default)]
pub struct Hold {
    pub(crate) id: u64,
    namespace: String,
    memory_mb: u32,
    memory_policy: Option<api::MemoryPolicy>,
    cpu_millis: u32,
    disk_mb: u64,
    /// What it took from `disk_free_mb`: less than `disk_mb` when the host had less.
    took_disk_mb: u64,
    /// When the host answered the create: a report received after that counts the machine.
    made: Option<DateTime<Utc>>,
    /// The placement admission requirement this holds capacity for (ADR 0128); `None`: a create.
    owner: Option<String>,
    /// When an admission's hold is given back if no dispatch has taken it over; the heartbeat
    /// prunes it.
    deadline: Option<DateTime<Utc>>,
    /// The token the host was sent, which its report lists once `used` includes the create (ADR
    /// 0214); `None`: the host is not asked to.
    token: Option<String>,
    /// The last report lists it: its memory and CPU are in `used` already, and only its disk is
    /// held.
    listed: bool,
}

/// Reads a saved `disk_free_mb`: the number a fleet before this one wrote, where 0 stood for "no
/// figure", is `None`.
fn saved_disk_free<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    use serde::Deserialize;
    Ok(Option::<u64>::deserialize(d)?.filter(|free| *free != 0))
}

/// Whether a host in this state serves its machines. Placement takes only `ready`; a host
/// `draining` (taking nothing new), `retiring` (forgotten once empty) or `upgrading` (ADR
/// 0027) still answers for what it has.
pub fn serving(state: &str) -> bool {
    matches!(state, "ready" | "draining" | "retiring" | "upgrading")
}

/// The host part of a URL (`http://10.0.0.5:7420` → `10.0.0.5`).
pub fn url_host(url: &str) -> &str {
    let rest = url.split("://").nth(1).unwrap_or(url);
    let rest = rest.split('/').next().unwrap_or(rest);
    rest.rsplit_once(':').map(|(h, _)| h).unwrap_or(rest)
}

impl HostRec {
    pub fn observe_retirement(&mut self, observation: RetirementObservation) {
        if self.retirement_observation.is_none_or(|current| {
            observation.started > current.started
                || (observation.started == current.started && !observation.empty)
        }) {
            self.retirement_observation = Some(observation);
        }
    }

    /// Heartbeat usage is already physical. Only a new hold adds this host's allowance.
    pub fn reservation_mb(&self, guest_mb: u32) -> Option<u32> {
        if guest_mb == 0 {
            return Some(0);
        }
        match self.memory_policy {
            None => Some(guest_mb),
            Some(p) => p.reservation(guest_mb),
        }
    }

    pub fn memory_policy_unresolved(&self) -> bool {
        self.memory_policy
            .is_some_and(|p| p != api::MemoryPolicy::CURRENT)
            || self
                .holds
                .iter()
                // A decision waiting for its dispatch is not a create in flight (ADR 0128).
                .any(|hold| hold.owner.is_none() && hold.memory_policy != self.memory_policy)
    }

    pub fn free_memory_mb(&self) -> u32 {
        self.capacity.memory_mb.saturating_sub(self.used.memory_mb)
    }

    /// Whether a probed service of the host is down (ADR 0133): a new namespace goes elsewhere
    /// when another host can take it. Not a refusal: `takes_new_namespaces` ignores it.
    pub fn avoided(&self) -> bool {
        api::avoided(&self.conditions)
    }

    /// Which of two hosts a new namespace prefers once the other keys tie (ADR
    /// 0132, 0133, 0169, 0184): `Greater` is the host to pick. The host that is not suspect, then
    /// the one that is not avoided, then the one not in `second_choice`
    /// (`placement.second_choice_hosts`), then the lower share of memory
    /// used, compared exactly by cross-multiplication (holds are in `used`), then the more free
    /// memory, then the lower id. A host without memory capacity counts as full.
    pub fn load_order(&self, other: &HostRec, second_choice: &[String]) -> std::cmp::Ordering {
        let preferred = |h: &HostRec| !second_choice.contains(&h.id);
        let share = |h: &HostRec| match h.capacity.memory_mb {
            0 => (1u64, 1u64),
            cap => (u64::from(h.used.memory_mb), u64::from(cap)),
        };
        let ((used_a, cap_a), (used_b, cap_b)) = (share(self), share(other));
        // used_a / cap_a < used_b / cap_b: self is the emptier.
        (!self.suspect)
            .cmp(&!other.suspect)
            .then_with(|| (!self.avoided()).cmp(&!other.avoided()))
            .then_with(|| preferred(self).cmp(&preferred(other)))
            .then_with(|| {
                (u128::from(used_b) * u128::from(cap_a))
                    .cmp(&(u128::from(used_a) * u128::from(cap_b)))
            })
            .then_with(|| self.free_memory_mb().cmp(&other.free_memory_mb()))
            .then_with(|| other.id.cmp(&self.id))
    }

    /// Boots queued on the host (ADR 0130): those its last report counts, and the creates and
    /// admissions placed since, which `report` leaves in `holds`. `None`: it reports no queue.
    pub fn queued(&self) -> Option<u32> {
        let (_, queue) = self.boots_at_once.zip(self.boot_queue)?;
        Some(queue.saturating_add(self.holds.len() as u32))
    }

    /// Whole boot waves queued on the host: `queued` over the gate's size. 0 when the host
    /// reports no queue, so it is never read as busy.
    pub fn waves(&self) -> u32 {
        match (self.queued(), self.boots_at_once) {
            (Some(queued), Some(gate)) => queued.checked_div(gate).unwrap_or(0),
            _ => 0,
        }
    }

    pub fn free_cpu_millis(&self) -> u32 {
        self.capacity
            .cpu_millis()
            .saturating_sub(self.used.cpu_millis())
    }

    pub fn has_cpu(&self, need: u32) -> bool {
        self.capacity.cpu_millis.is_some() && self.free_cpu_millis() >= need
    }

    /// The CPU of the holds made in the last `JUST_PLACED`, in millis.
    pub fn just_placed_millis(&self, now: DateTime<Utc>) -> u64 {
        self.just_placed
            .values()
            .filter(|(_, at)| now - *at < JUST_PLACED)
            .map(|(cpu, _)| u64::from(*cpu))
            .sum()
    }

    fn prune_just_placed(&mut self, now: DateTime<Utc>) {
        self.just_placed
            .retain(|_, (_, at)| now - *at < JUST_PLACED);
    }

    /// Takes what a hold asks from the host's figures and keeps it.
    fn take(&mut self, mut hold: Hold) {
        if !hold.listed {
            self.used.cpu_millis = Some(self.used.cpu_millis().saturating_add(hold.cpu_millis));
            self.used.memory_mb = self.used.memory_mb.saturating_add(hold.memory_mb);
        }
        if let Some(free) = self.disk_free_mb.as_mut() {
            hold.took_disk_mb = hold.disk_mb.min(*free);
            *free -= hold.took_disk_mb;
        }
        self.holds.push(hold);
    }

    /// Removes hold `i` and gives back what it took.
    fn give_back(&mut self, i: usize) -> Hold {
        let hold = self.holds.remove(i);
        if !hold.listed {
            self.used.cpu_millis = Some(self.used.cpu_millis().saturating_sub(hold.cpu_millis));
            self.used.memory_mb = self.used.memory_mb.saturating_sub(hold.memory_mb);
        }
        if let Some(free) = self.disk_free_mb.as_mut() {
            *free += hold.took_disk_mb;
        }
        hold
    }

    /// The host's own figures, received at `at`: they replace what the fleet had, and the holds
    /// they do not count yet are taken from them again, each create counted once (ADR 0214).
    /// A report older than one the fleet has, by the daemon's own count or from an earlier
    /// process, changes no figure.
    ///
    /// A create the report lists is in `used`: its hold keeps only its disk, which a pool's free
    /// space does not show for a thin volume, and goes once the create is answered. One it does
    /// not list is added, until `SETTLE` past its answer. A daemon that lists none (older), or a
    /// hold it was not asked about (a quota), goes at the first report after its answer.
    pub fn report(
        &mut self,
        used: Capacity,
        disk_free_mb: Option<u64>,
        counted: Option<api::Counted>,
        at: DateTime<Utc>,
    ) -> Reported {
        if let (Some(new), Some(last)) = (&counted, &self.counted) {
            if new.epoch == last.epoch && new.seq < last.seq {
                return Reported::Superseded;
            }
            if new.epoch != last.epoch && new.since < last.since && at - self.counted_at < LATE {
                return Reported::Late;
            }
        }
        self.used = used;
        self.disk_free_mb = disk_free_mb;
        let tokens: Option<HashSet<&str>> = counted
            .as_ref()
            .map(|c| c.tokens.iter().map(String::as_str).collect());
        for mut hold in std::mem::take(&mut self.holds) {
            let asked = tokens.as_ref().zip(hold.token.as_deref());
            hold.listed = asked.is_some_and(|(tokens, token)| tokens.contains(token));
            let settled = hold.made.is_some_and(|made| {
                hold.listed
                    || match asked {
                        Some(_) => at - made >= SETTLE,
                        None => made <= at,
                    }
            });
            if !settled {
                self.take(hold);
            }
        }
        if counted.is_some() {
            self.counted = counted;
            self.counted_at = at;
        }
        Reported::Taken
    }

    pub fn fill(&self) -> f64 {
        if self.capacity.memory_mb == 0 {
            return 1.0;
        }
        self.used.memory_mb as f64 / self.capacity.memory_mb as f64
    }

    pub fn to_api(&self) -> Host {
        let mut conditions = self.conditions.clone();
        if self.memory_policy_unresolved() {
            conditions.push(api::Condition {
                kind: api::condition::MEMORY_ACCOUNTING.into(),
                status: true,
                since: self.last_seen,
                message: "host memory accounting policy or pending holds unresolved".into(),
                effect: None,
            });
        }

        Host {
            memory_policy: self.memory_policy,
            egress_siblings_v1: self.egress_siblings_v1,
            named_memory_fork_v1: self.named_memory_fork_v1,
            volume_lineage_v1: self.volume_lineage_v1,
            named_memory_profiles: self.named_memory_profiles.clone(),
            warm_pool_profiles: self.warm_pool_profiles.clone(),
            runtime_classes: self.runtime_classes.clone(),
            id: self.id.clone(),
            url: self.url.clone(),
            ssh: self.ssh.clone(),
            region: self.region.clone(),
            provider: self.provider.clone(),
            state: self.placement_state().to_string(),
            capacity: self.capacity,
            used: self.used,
            // 0 is "reports none", as in `has_disk`.
            disk_free_mb: self.disk_free_mb,
            boots_at_once: self.boots_at_once,
            boot_queue: self.boot_queue,
            cpu: self.cpu,
            machines: self.machines,
            namespaces: self.namespaces.clone(),
            last_seen: self.last_seen,
            version: self.version.clone(),
            note: self.note.clone(),
            tls_fingerprint: self.tls_fingerprint.clone(),
            labels: self.labels.clone(),
            public_tcp_ports: self.public_tcp_ports.clone().unwrap_or_default(),
            conditions,
            started: self.started,
        }
    }

    /// Why the host takes nothing new: a condition that is true (ADR 0021).
    pub fn pressure(&self) -> Option<String> {
        if self.memory_policy_unresolved() {
            return Some("host memory accounting policy or pending holds unresolved".into());
        }
        api::under_pressure(&self.conditions)
            .map(|c| format!("host {} is under {}: {}", self.id, c.kind, c.message))
    }

    /// Why a machine asked in `region` cannot join `namespace` on this host: a namespace never spans
    /// regions (ADR 0025). No region asked: any.
    pub fn outside(&self, namespace: &str, region: &str) -> Option<String> {
        (!region.is_empty() && self.region != region).then(|| {
            format!(
                "namespace {namespace} is in region {:?} (host {}), not {region:?}: a namespace never spans regions",
                self.region, self.id
            )
        })
    }

    /// Why a machine of runtime class `class` cannot join `namespace` on this host: it does not
    /// serve the class (ADR 0088). The default class is on every host.
    pub fn without_class(&self, namespace: &str, class: &str) -> Option<String> {
        (!api::serves_class(&self.runtime_classes, class)).then(|| {
            format!(
                "namespace {namespace} is on host {}, which does not serve runtime class {class}",
                self.id
            )
        })
    }

    /// Whether its machines may see the CPU's virtualization extensions (ADR 0088).
    pub fn serves_nested(&self) -> bool {
        self.runtime_classes.iter().any(|c| c.nested)
    }

    /// Whether a new namespace may be placed here: ready, under the ceiling, no pressure.
    pub fn takes_new_namespaces(&self, policy: &Policy) -> bool {
        self.has_memory_for_namespaces(policy) && self.pressure().is_none()
    }

    /// Ready and under the fill ceiling: what `takes_new_namespaces` asks but the conditions.
    pub fn has_memory_for_namespaces(&self, policy: &Policy) -> bool {
        self.placement_state() == "ready" && self.fill() < policy.fill_ceiling
    }

    /// Whether the host offers what `policy` requires of a placement: the egress sibling
    /// capability, the named-memory profile, the runtime class.
    pub fn has_capabilities(&self, policy: &Policy) -> bool {
        (!policy.require_volume_lineage || self.volume_lineage_v1)
            && (!policy.require_egress_siblings || self.egress_siblings_v1)
            && (!policy.require_named_memory
                || (self.named_memory_fork_v1
                    && self
                        .named_memory_profiles
                        .iter()
                        .any(|p| p == &policy.named_memory_profile)))
            && api::serves_class(&self.runtime_classes, &policy.runtime_class)
    }

    /// Whether `physical_mb` of memory, `need_disk_mb` of disk and `need_cpu_millis` of CPU are
    /// free on the host.
    pub fn has_room(&self, physical_mb: u32, need_disk_mb: u64, need_cpu_millis: u32) -> bool {
        self.free_memory_mb() >= physical_mb
            && self.has_disk(need_disk_mb)
            && self.has_cpu(need_cpu_millis)
    }

    /// Whether `need_disk_mb` fits in its pool: a host that reports no disk figure is not held
    /// to it.
    pub fn has_disk(&self, need_disk_mb: u64) -> bool {
        self.disk_free_mb.is_none_or(|free| free >= need_disk_mb)
    }
}

/// Whether a heartbeat's TLS is what the host's record pinned: the same fingerprint (both
/// empty for a host on plain HTTP), and an `https://` URL exactly when there is one. A host on
/// TLS with nothing pinned is refused: the pin comes from the bootstrap or the operator, never
/// from the heartbeat itself.
pub fn tls_matches(pinned: &str, reported: &str, url: &str) -> Result<(), String> {
    if reported != pinned {
        return Err(if pinned.is_empty() {
            format!(
                "the host serves TLS (certificate {reported}) and no fingerprint is pinned for it: \
                 the bootstrap pins it (a host that joined, at its first heartbeat), or hosts[].tls_fingerprint"
            )
        } else if reported.is_empty() {
            format!("the host serves plain HTTP and certificate {pinned} is pinned for it")
        } else {
            format!(
                "certificate {reported} is not the one pinned ({pinned}): another machine at \
                 this address, or a new certificate to pin"
            )
        });
    }
    if url.starts_with("https://") == pinned.is_empty() {
        return Err(format!(
            "{url}: a host {} must advertise {}",
            if pinned.is_empty() {
                "on plain HTTP"
            } else {
                "with a pinned certificate"
            },
            if pinned.is_empty() {
                "http://"
            } else {
                "https://"
            }
        ));
    }
    Ok(())
}

/// Placement settings.
#[derive(Clone, Debug)]
pub struct Policy {
    /// This placement requires the explicit namespace sibling capability.
    pub require_egress_siblings: bool,
    pub require_named_memory: bool,
    pub require_volume_lineage: bool,
    pub named_memory_profile: String,
    /// The runtime class the placement serves (ADR 0088); empty: `default`.
    pub runtime_class: String,
    /// A host above this share of its memory takes no new namespace.
    pub fill_ceiling: f64,
    /// Hosts a new namespace takes after the others (ADR 0184).
    pub second_choice_hosts: Vec<String>,
    /// New namespaces are ranked by memory and CPU together (ADR 0216).
    pub balance_cpu: bool,
    /// A host silent for this long is down.
    pub down_after: Duration,
    /// How long a placement admission holds capacity for a requirement not dispatched yet (ADR
    /// 0128).
    pub admission_hold: Duration,
    /// Waves of queued boots from which a region is busy for a request that spills (ADR 0130);
    /// 0: no spill.
    pub spill_waves: u32,
    /// How long after a plain first create its namespace can be vacated (ADR 0173).
    pub vacate_window: Duration,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            require_egress_siblings: false,
            require_named_memory: false,
            require_volume_lineage: false,
            named_memory_profile: "init-ready-v1".into(),
            runtime_class: String::new(),
            fill_ceiling: 0.85,
            second_choice_hosts: Vec::new(),
            balance_cpu: false,
            down_after: Duration::seconds(60),
            admission_hold: Duration::minutes(4),
            spill_waves: 2,
            vacate_window: Duration::seconds(600),
        }
    }
}

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
pub struct Registry {
    pub hosts: HashMap<String, HostRec>,
    /// namespace → host id. A namespace's machines share a host, so its network needs no overlay.
    #[serde(alias = "tenants")]
    pub namespaces: HashMap<String, String>,
    /// Dispatch intents survive network cleanup and host removal without holding resources.
    #[serde(default)]
    pub sandbox_requests: HashMap<String, crate::create_replay::SandboxRoute>,
    #[serde(default)]
    pub sandbox_admissions: HashMap<String, crate::sandbox_admissions::Admission>,
    #[serde(default)]
    pub namespace_moves: HashMap<String, crate::moves::MoveFence>,
    #[serde(default)]
    pub namespace_versions: HashMap<String, u64>,
    /// At least every version `prune` dropped: a namespace without an entry starts above it, so a
    /// create never gets a version a stale answer once held (ADR 0119).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub namespace_version_floor: u64,
    /// machine id → host id, learned from creates and listings.
    pub machines: HashMap<String, String>,
    /// endpoint id → host id, learned the same way.
    #[serde(default)]
    pub endpoints: HashMap<String, String>,
    /// When each namespace was pinned by a placement (not by a heartbeat).
    #[serde(default)]
    pub pinned_at: HashMap<String, DateTime<Utc>>,
    /// The pool keys of forgotten hosts (ADR 0035): a host's backups are encrypted under its
    /// key, so the key outlives the record, for a restore on another host.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_keys: Vec<RetiredKey>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub retirements: HashMap<String, crate::retirement::Tombstone>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub peer_losses: HashMap<String, crate::peer_loss::LossIntent>,
    /// The join tokens (ADR 0059): their hashes, never a secret.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub join_tokens: Vec<JoinTokenRec>,
    /// The plain first create of a namespace, while it can still be vacated (ADR 0173).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub first_creates: HashMap<String, FirstCreate>,
    /// namespace → the host it was vacated from and may not be placed on again (ADR 0173).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub vacated: HashMap<String, Vacated>,
    /// The moves of a stopped machine between hosts, by machine (ADR 0187). This version reads
    /// them; none starts here.
    #[serde(default, skip_serializing_if = "FencedMoves::is_empty")]
    pub fenced_moves: FencedMoves,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::move_floor::deserialize_decisions"
    )]
    pub stopped_move_decisions: BTreeMap<String, crate::move_floor::NormalDecision>,
    /// Fields this fleet does not know, written back as they were.
    #[serde(flatten)]
    pub unknown: Unknown,
    /// The id of the last hold made (ADR 0044).
    #[serde(skip)]
    last_hold: u64,
    /// Drawn when the first token is made, so that no token of this run is one of an earlier
    /// fleet's that a daemon still lists (ADR 0214).
    #[serde(skip)]
    run: u64,
    /// Hosts that became suspects and stopped being one since the fleet started, by `(to, cause)`
    /// (ADR 0169): `to` is `suspect` or `clear`, `cause` what showed it.
    #[serde(skip)]
    pub suspect_transitions: BTreeMap<(&'static str, &'static str), u64>,
    /// Reads of every host by the probe since the fleet started, by `result` (ADR 0173):
    /// `answered` or `failed`.
    #[serde(skip)]
    pub probes: BTreeMap<&'static str, u64>,
    /// Hosts whose probe is in flight.
    #[serde(skip)]
    pub probing: std::collections::HashSet<String>,
    /// Vacated namespaces whose host is being cleaned now, and when each clean last started.
    #[serde(skip)]
    pub reclaiming: std::collections::HashSet<String>,
    #[serde(skip)]
    pub reclaim_started: HashMap<String, std::time::Instant>,
}

/// A plain first create (no admission, seed, lineage, enrollment, gateway, source or move), kept
/// for `placement.vacate_window_sec` (ADR 0173).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FirstCreate {
    pub host: String,
    /// The namespace's placement version once the create had pinned it: a later change of the
    /// namespace advances it.
    pub version: u64,
    pub at: DateTime<Utc>,
    /// The machine the host answered with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
}

/// A namespace taken from a host the fleet could not reach (ADR 0173): nothing places it there
/// again, nothing of it there is listed or learned, until the host has been cleaned and reports
/// the namespace gone.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Vacated {
    pub host: String,
    pub at: DateTime<Utc>,
    /// The machines the fleet knew of the namespace on the host.
    #[serde(default)]
    pub machines: Vec<String>,
    /// When the fleet had deleted the namespace's machines and the namespace on the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclaimed_at: Option<DateTime<Utc>>,
}

/// Why a namespace cannot be vacated from a host (ADR 0173).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VacateRefusal {
    NotVacatable,
    VacatedElsewhere,
}

/// What `Registry::vacatable` found.
#[derive(Debug, PartialEq, Eq)]
pub enum Vacatable {
    /// The namespace was vacated from the host already.
    Done,
    /// It can be, once the host is proven unreachable.
    Now,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// How long a settled request's record is kept for a retry of the same request (ADR 0119).
pub const REPLAY_WINDOW: Duration = Duration::hours(24);

/// A forgotten host's pool key, kept for its backups.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RetiredKey {
    pub host: String,
    pub key: PoolKey,
    pub retired_at: DateTime<Utc>,
}

/// How far above every version it held a restored registry puts its floor. A backup lags the
/// fleet it restores by the churn refresh (`backup::CHURN_REFRESH`) at best, by hours or days if
/// the store failed or an older object is named; a million is more creates than any of those
/// takes, so no create after a restore gets a version a stale answer once held.
const RESTORE_VERSION_MARGIN: u64 = 1_000_000;

impl Registry {
    /// A restored registry may lag the fleet it replaces in the versions its creates advanced:
    /// the floor goes past every version it holds, by a margin larger than that lag (ADR 0119:
    /// only the order matters, never the number).
    pub fn raise_floor_after_restore(&mut self) {
        let held = self.namespace_versions.values().copied().max().unwrap_or(0);
        self.namespace_version_floor = self
            .namespace_version_floor
            .max(held)
            .saturating_add(RESTORE_VERSION_MARGIN);
    }

    /// The registry in `path`; none yet is an empty one. A file that cannot be read or parsed
    /// is an error, never an empty registry: the next write would replace every host's token
    /// and pool key with nothing (ADR 0026). Fields it does not know are kept (`unknown`).
    pub fn load(path: &std::path::Path) -> anyhow::Result<Registry> {
        use anyhow::Context;
        match std::fs::read(path) {
            Ok(data) => serde_json::from_slice(&data)
                .with_context(|| format!("read the registry {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Registry::default()),
            Err(e) => Err(e).with_context(|| format!("read the registry {}", path.display())),
        }
    }

    /// The record a heartbeat from `url` belongs to: the one host at that address.
    pub fn expecting(&self, url: &str) -> Option<&HostRec> {
        self.hosts.values().find(|h| {
            !h.url.is_empty()
                && url_host(&h.url) == url_host(url)
                && !self.retirements.contains_key(&h.id)
        })
    }

    /// Applies a heartbeat (or a poll's answer) to the record of its id, added as ready when
    /// the fleet did not have it. What the host reports replaces what placement reserved.
    pub fn heartbeat(&mut self, h: HostRec, now: DateTime<Utc>) {
        if self.retirements.contains_key(&h.id) {
            return;
        }
        let entry = self.hosts.entry(h.id.clone()).or_insert_with(|| HostRec {
            state: "ready".into(),
            counted: None,
            ..h.clone()
        });
        let whole = h.counted.as_ref().map(|c| (c.epoch.clone(), c.seq));
        let overtaken = whole
            .as_ref()
            .zip(entry.whole_report.as_ref())
            .is_some_and(|((epoch, seq), (last, past))| epoch == last && seq < past);
        let reported = match overtaken {
            true => Reported::Late,
            false => entry.report(h.used, h.disk_free_mb, h.counted, now),
        };
        if reported == Reported::Late {
            // The address answered: nothing else of it is taken.
            entry.last_seen = now;
            return;
        }
        entry.url = h.url;
        if !h.token.is_empty() {
            entry.token = h.token;
        }
        if !h.tls_fingerprint.is_empty() {
            entry.tls_fingerprint = h.tls_fingerprint;
        }
        if !h.region.is_empty() {
            entry.region = h.region;
        }
        entry.capacity = h.capacity;
        entry.memory_policy = h.memory_policy;
        entry.boots_at_once = h.boots_at_once;
        if reported == Reported::Taken {
            entry.boot_queue = h.boot_queue;
            entry.cpu = h.cpu;
        }
        if whole.is_some() {
            entry.whole_report = whole;
        }
        entry.machines = h.machines;
        if h.stopped_move_custody == Some(true) {
            entry.stopped_move_custody = Some(true);
        }
        entry.namespaces = h.namespaces.clone();
        entry.version = h.version;
        entry.egress_siblings_v1 = h.egress_siblings_v1;
        entry.named_memory_fork_v1 = h.named_memory_fork_v1;
        entry.named_memory_profiles = h.named_memory_profiles;
        entry.warm_pool_profiles = h.warm_pool_profiles;
        entry.runtime_classes = h.runtime_classes;
        entry.conditions = h.conditions.clone();
        entry.started = h.started;
        entry.last_seen = now;
        if let Some(observation) = h.retirement_observation {
            entry.observe_retirement(observation);
        }
        // A host that answers is ready, whatever it was (down, added, failed to bootstrap);
        // only what an operator asked is kept: a drain, a retire, an upgrade under way.
        if !serving(&entry.state) {
            entry.state = "ready".into();
        }
        // The host's list is the truth for the namespaces pinned to it: a pin whose namespace the host
        // no longer has (removed on the host, or a leftover) goes, so the name can be placed again.
        // A pin made at placement is younger than the machine it placed: the host lists the
        // namespace only once the create has landed, so a fresh pin is kept whatever the host says.
        let id = entry.id.clone();
        let previous_namespaces: Vec<_> = self.namespaces.keys().cloned().collect();
        let pinned_at = &self.pinned_at;
        let routes = &self.sandbox_requests;
        let admissions = &self.sandbox_admissions;
        let moves = &self.namespace_moves;
        let unresolved = entry.enrollment.as_ref().map(|e| &e.dispatches);
        self.namespaces.retain(|t, host| {
            moves.values().any(|m| m.namespace == *t)
                || unresolved
                    .is_some_and(|ds| ds.values().any(|d| d.unresolved_namespace() == Some(t)))
                || admissions
                    .values()
                    .any(|a| a.namespace == *t && a.pending())
                || routes
                    .values()
                    .any(|route| route.namespace == *t && route.unresolved())
                || *host != id
                || h.namespaces.contains(t)
                || pinned_at
                    .get(t)
                    .map(|at| now - *at < Duration::minutes(10))
                    .unwrap_or(false)
        });
        for t in previous_namespaces {
            if !self.namespaces.contains_key(&t) {
                self.note_namespace_create(&t);
            }
        }
        for t in &h.namespaces {
            if !self.namespaces.contains_key(t)
                && !self.vacated_on(t, &id)
                && self.learnable(t, &id)
            {
                self.namespaces.insert(t.clone(), id.clone());
                self.note_namespace_create(t);
            }
        }
        self.settle_vacated(&id, &h.namespaces, now);
        self.pinned_at
            .retain(|t, _| self.namespaces.contains_key(t));
        self.mark_heard(&id, "heartbeat");
        self.prune(now);
    }

    /// Forgets what nothing can ask for any more (ADR 0119): the records of requests settled
    /// longer ago than `REPLAY_WINDOW`, and the placement version of a namespace pinned nowhere
    /// that no unsettled request, move or admission names. Idempotent; the heartbeat runs it, and
    /// so does the start, on the registry as loaded.
    pub fn prune(&mut self, now: DateTime<Utc>) {
        self.settle_fences();
        crate::sandbox_admissions::expire(self, now, REPLAY_WINDOW);
        self.expire_holds(now);
        crate::create_replay::prune(self, now, REPLAY_WINDOW);
        crate::sandbox_admissions::prune(self, now, REPLAY_WINDOW);
        let named: std::collections::HashSet<&str> = self
            .namespace_moves
            .values()
            .map(|m| m.namespace.as_str())
            .chain(
                self.hosts
                    .values()
                    .filter_map(|h| h.enrollment.as_ref())
                    .flat_map(|e| {
                        e.dispatches
                            .values()
                            .filter_map(|d| d.unresolved_namespace())
                    }),
            )
            .chain(
                self.sandbox_admissions
                    .values()
                    .filter(|a| a.pending())
                    .map(|a| a.namespace.as_str()),
            )
            .chain(
                self.sandbox_requests
                    .values()
                    .filter(|r| r.unresolved())
                    .map(|r| r.namespace.as_str()),
            )
            .collect();
        let pinned = &self.namespaces;
        let mut floor = self.namespace_version_floor;
        self.namespace_versions.retain(|t, v| {
            let kept = pinned.contains_key(t) || named.contains(t.as_str());
            if !kept {
                floor = floor.max(*v);
            }
            kept
        });
        self.namespace_version_floor = floor;
        self.pinned_at.retain(|t, _| pinned.contains_key(t));
    }

    /// The pool key of a host, made now when it has none (`true` then): the caller writes the
    /// registry before it hands a new key out, so a key in use is never one only memory held.
    pub fn pool_key(&mut self, id: &str) -> Option<(PoolKey, bool)> {
        let h = self.hosts.get_mut(id)?;
        let made = h.pool_key.is_empty();
        if made {
            h.pool_key = PoolKey::random();
        }
        Some((h.pool_key.clone(), made))
    }

    /// The pool key of id `key_id` (`briqyard_api::poolkey::id`), a host's or a forgotten
    /// host's, with whose it is: the key a backup is encrypted under (ADR 0035).
    pub fn key_by_id(&self, key_id: &str) -> Option<(String, PoolKey)> {
        let live = self.hosts.values().map(|h| (&h.id, &h.pool_key));
        let retired = self.retired_keys.iter().map(|r| (&r.host, &r.key));
        live.chain(retired)
            .find(|(_, k)| briqyard_api::poolkey::id(k.expose()).as_deref() == Some(key_id))
            .map(|(h, k)| (h.clone(), k.clone()))
    }

    /// Drops a host and everything indexed to it but its pool key, kept as a retired key: its
    /// backups stay readable (ADR 0035).
    pub fn forget(&mut self, id: &str) {
        if self.holds_stopped_move_custody(id) || crate::create_replay::host_unresolved(self, id) {
            return;
        }
        self.forget_peer_loss(id);
    }

    /// Drops a host only after explicit participant-loss settlement has already written its
    /// move outcomes. The ordinary custody guard intentionally refuses this transition.
    pub fn forget_peer_loss(&mut self, id: &str) {
        if crate::create_replay::host_unresolved(self, id) {
            return;
        }
        if let Some(h) = self.hosts.remove(id).filter(|h| !h.pool_key.is_empty()) {
            self.retired_keys.push(RetiredKey {
                host: h.id,
                key: h.pool_key,
                retired_at: Utc::now(),
            });
        }
        let removed: Vec<_> = self
            .namespaces
            .iter()
            .filter(|(_, h)| *h == id)
            .map(|(n, _)| n.clone())
            .collect();
        self.namespaces.retain(|_, h| h != id);
        for namespace in removed {
            self.note_namespace_create(&namespace);
        }
        self.machines.retain(|_, h| h != id);
        self.endpoints.retain(|_, h| h != id);
        self.vacated.retain(|_, v| v.host != id);
        self.pinned_at
            .retain(|t, _| self.namespaces.contains_key(t));
    }

    /// Retiring hosts that have nothing left on them: ready to be forgotten. A drained host
    /// stays drained, whoever gave it (ADR 0027).
    pub fn retirable(&self) -> Vec<HostRec> {
        self.hosts
            .values()
            .filter(|h| {
                h.state == "retiring"
                    && h.machines == 0
                    && h.namespaces.is_empty()
                    && !self.peer_loss_pending(&h.id)
                    && !self.holds_stopped_move_custody(&h.id)
            })
            .cloned()
            .collect()
    }

    /// Notes that the fleet could not reach `host` (`cause`: `read`, `probe` or `forward`): new namespaces
    /// prefer another host until it answers (ADR 0169).
    pub fn mark_suspect(&mut self, host: &str, cause: &'static str) {
        self.set_suspect(host, true, cause);
    }

    pub fn record_peer_reply(&mut self, request_host: &HostRec) {
        if let Some(current) = self.hosts.get_mut(&request_host.id).filter(|current| {
            current.url == request_host.url
                && current.tls_fingerprint == request_host.tls_fingerprint
                && current.token == request_host.token
                && current.enrollment.as_ref().map(|e| e.id())
                    == request_host.enrollment.as_ref().map(|e| e.id())
        }) {
            current.peer_replies = current.peer_replies.wrapping_add(1);
        }
    }

    /// Notes that `host` answered the fleet (`cause`: `read`, `probe`, `forward` or `heartbeat`).
    pub fn mark_heard(&mut self, host: &str, cause: &'static str) {
        self.set_suspect(host, false, cause);
    }

    fn set_suspect(&mut self, host: &str, suspect: bool, cause: &'static str) {
        let Some(h) = self.hosts.get_mut(host) else {
            return;
        };
        if std::mem::replace(&mut h.suspect, suspect) == suspect {
            return;
        }
        let to = if suspect { "suspect" } else { "clear" };
        *self.suspect_transitions.entry((to, cause)).or_default() += 1;
        tracing::info!(host, to, cause, "host suspect state");
    }

    /// Marks silent hosts down.
    pub fn sweep(&mut self, policy: &Policy, now: DateTime<Utc>) {
        for h in self.hosts.values_mut() {
            if h.state == "ready" && now - h.last_seen > policy.down_after {
                h.state = "down".into();
            }
        }
        self.expire_vacate(now, policy.vacate_window);
    }

    /// The host of a namespace, or the best host for a new one: of `region` when one is asked
    /// (ADR 0025), serving `class` (ADR 0088), the readiest with the lowest share of memory used under the ceiling and no pressure,
    /// with room for `need_mb` of memory and `need_disk_mb` of disk (a host that reports no
    /// disk figure is not held to it). The caller then holds the need on the host (`hold`),
    /// so a burst of creates does not all land on the host the last report showed emptiest.
    /// A pinned namespace's host under pressure or in another region is the caller's to refuse
    /// (`HostRec::pressure`, `other_region`).
    pub fn place(
        &mut self,
        namespace: &str,
        region: &str,
        need_mb: u32,
        need_disk_mb: u64,
        need_cpu_millis: u32,
        policy: &Policy,
    ) -> Option<String> {
        let id = match self.namespaces.get(namespace) {
            Some(h) => {
                let host = self.hosts.get(h)?;
                if self.peer_loss_pending(h) || host.withdrawn() || host.memory_policy_unresolved()
                {
                    return None;
                }
                h.clone()
            }
            None => {
                let candidates: Vec<&HostRec> = self
                    .hosts
                    .values()
                    .filter(|h| {
                        !self.vacated_on(namespace, &h.id)
                            && !self.peer_loss_pending(&h.id)
                            && h.takes_new_namespaces(policy)
                            && h.has_capabilities(policy)
                            && (region.is_empty() || h.region == region)
                            && h.reservation_mb(need_mb)
                                .is_some_and(|need| h.has_room(need, need_disk_mb, need_cpu_millis))
                    })
                    .collect();
                let choice = Choice {
                    second_choice: &policy.second_choice_hosts,
                    balance_cpu: policy.balance_cpu,
                    all_default: api::class_name(&policy.runtime_class) == api::DEFAULT_CLASS,
                    spill: None,
                    cpu_millis: need_cpu_millis,
                };
                let (best, ranked) = choose(
                    &candidates,
                    &choice,
                    |_| false,
                    |h| h.reservation_mb(need_mb).unwrap_or(need_mb),
                    Utc::now(),
                )?;
                let id = best.id.clone();
                if let Some(ranked) = ranked {
                    ranked.log(namespace, &id);
                }
                self.namespaces.insert(namespace.to_string(), id.clone());
                self.pinned_at.insert(namespace.to_string(), Utc::now());
                id
            }
        };
        Some(id)
    }

    /// Counts a machine about to be created on a host as used (ADR 0044): its id, for the
    /// caller to `made` once the host made it, or to `release` when it did not. 0: no such
    /// host, nothing held.
    pub fn hold(
        &mut self,
        host: &str,
        need_mb: u32,
        need_disk_mb: u64,
        need_cpu_millis: u32,
    ) -> u64 {
        if self.peer_loss_pending(host) {
            return 0;
        }
        let Some(h) = self.hosts.get_mut(host) else {
            return 0;
        };
        self.last_hold += 1;
        let now = Utc::now();
        h.prune_just_placed(now);
        h.just_placed.insert(self.last_hold, (need_cpu_millis, now));
        h.take(Hold {
            id: self.last_hold,
            memory_mb: need_mb,
            memory_policy: h.memory_policy,
            cpu_millis: need_cpu_millis,
            disk_mb: need_disk_mb,
            ..Default::default()
        });
        self.last_hold
    }

    /// The token to send with the create of hold `id`, which the host's reports list once their
    /// `used` includes it (ADR 0214). `None`: no such hold.
    pub fn count_token(&mut self, host: &str, id: u64) -> Option<String> {
        if self.run == 0 {
            self.run = rand::random::<u64>() | 1;
        }
        let token = format!("{:x}-{id:x}", self.run);
        let hold = self
            .hosts
            .get_mut(host)?
            .holds
            .iter_mut()
            .find(|hold| hold.id == id)?;
        hold.token = Some(token.clone());
        Some(token)
    }

    pub fn bind_hold_namespace(&mut self, host: &str, id: u64, namespace: &str) {
        if let Some(hold) = self
            .hosts
            .get_mut(host)
            .and_then(|h| h.holds.iter_mut().find(|hold| hold.id == id))
        {
            hold.namespace = namespace.into();
            self.note_namespace_create(namespace);
        }
    }
    pub fn namespace_inflight(&self, namespace: &str) -> bool {
        crate::create_replay::namespace_unresolved(self, namespace)
            || self.hosts.values().any(|host| {
                host.holds
                    .iter()
                    .any(|hold| hold.namespace == namespace && hold.made.is_none())
            })
    }
    /// The host made what hold `id` held, at `at`: the next report received after that counts
    /// it, and the hold goes then.
    pub fn made(&mut self, host: &str, id: u64, at: DateTime<Utc>) {
        if let Some(hold) = self
            .hosts
            .get_mut(host)
            .and_then(|h| h.holds.iter_mut().find(|x| x.id == id))
        {
            hold.made = Some(at);
        }
    }

    /// The host did not make what hold `id` held (it refused, or did not answer): what it took
    /// is given back at once.
    pub fn release(&mut self, host: &str, id: u64) {
        let Some(h) = self.hosts.get_mut(host) else {
            return;
        };
        h.just_placed.remove(&id);
        let Some(i) = h.holds.iter().position(|x| x.id == id) else {
            return;
        };
        h.give_back(i);
    }

    /// Pins a namespace to a host that holds it now, when it has no pin: a namespace made on a
    /// host without a placement (a move or a fork into a new one, ADR 0056). Kept at least as
    /// long as a placement's, until the host lists the namespace.
    pub fn pin(&mut self, namespace: &str, host: &str) {
        if !self.namespaces.contains_key(namespace)
            && !self.vacated_on(namespace, host)
            && self.learnable(namespace, host)
        {
            self.namespaces.insert(namespace.into(), host.into());
            self.note_namespace_create(namespace);
            self.pinned_at.insert(namespace.into(), Utc::now());
        }
    }

    /// Releases a namespace from its host: its next machine is placed afresh. The host's next
    /// heartbeat pins it again if the namespace still has machines there.
    pub fn unpin(&mut self, namespace: &str) {
        if !matches!(self.fence_namespace(namespace), Fence::Clear)
            || crate::create_replay::namespace_unresolved(self, namespace)
        {
            return;
        }
        if self.namespaces.remove(namespace).is_some() {
            self.note_namespace_create(namespace);
        }
        self.pinned_at.remove(namespace);
        self.first_creates.remove(namespace);
    }

    /// Advance placement identity on every admitted create, including an existing network.
    pub fn note_namespace_create(&mut self, namespace: &str) {
        self.first_creates.remove(namespace);
        let floor = self.namespace_version_floor;
        let version = self.namespace_versions.entry(namespace.into()).or_default();
        *version = (*version).max(floor).saturating_add(1);
    }
    pub fn namespace_version(&self, namespace: &str) -> u64 {
        *self
            .namespace_versions
            .get(namespace)
            .unwrap_or(&self.namespace_version_floor)
    }
    pub fn host_of_namespace(&self, namespace: &str) -> Option<&HostRec> {
        match self.fence_namespace(namespace) {
            Fence::Clear => self
                .namespaces
                .get(namespace)
                .and_then(|id| self.hosts.get(id)),
            Fence::Owner(owner) => self.hosts.get(owner),
            Fence::Unavailable(_) | Fence::Lost(_) => None,
        }
    }

    /// A namespace's region: its host's. No second record of it, so the two cannot disagree.
    pub fn region_of(&self, namespace: &str) -> Option<&str> {
        self.host_of_namespace(namespace).map(|h| h.region.as_str())
    }

    pub fn host_of_machine(&self, machine: &str) -> Option<&HostRec> {
        match self.fence_machine(machine) {
            Fence::Clear => self.machines.get(machine).and_then(|id| self.hosts.get(id)),
            Fence::Owner(owner) => self.hosts.get(owner),
            Fence::Unavailable(_) | Fence::Lost(_) => None,
        }
    }

    /// Hosts that answer requests.
    pub fn ready(&self) -> Vec<HostRec> {
        self.sorted(|h| serving(&h.state))
    }

    /// Hosts a listing must ask: every one that may hold machines, down ones included, since
    /// a listing that cannot ask one of them fails rather than leaving its machines out.
    pub fn listed(&self) -> Vec<HostRec> {
        self.sorted(|h| serving(&h.state) || h.state == "down")
    }

    fn sorted(&self, keep: impl Fn(&HostRec) -> bool) -> Vec<HostRec> {
        let mut v: Vec<HostRec> = self.hosts.values().filter(|h| keep(h)).cloned().collect();
        v.sort_by(|a, b| a.id.cmp(&b.id));
        v
    }

    /// What one host lacks for an ask by the fleet's own figures: `None` when it shows room
    /// for all three (a refusal then came from something else, such as a namespace's quota or
    /// a used-up address or port).
    pub fn host_shortage(
        &self,
        host: &str,
        need_mb: u32,
        need_disk_mb: u64,
        need_cpu_millis: u32,
    ) -> Option<Resource> {
        let h = self.hosts.get(host)?;
        if h.reservation_mb(need_mb)
            .is_none_or(|need| h.free_memory_mb() < need)
        {
            Some(Resource::Memory)
        } else if !h.has_cpu(need_cpu_millis) {
            Some(Resource::Cpu)
        } else if !h.has_disk(need_disk_mb) {
            Some(Resource::Disk)
        } else {
            None
        }
    }

    /// What ran out when `place` found no host for a new namespace's machine: memory when no host
    /// of the region is ready and under its ceiling with `need_mb` free; else disk when none of
    /// those has `need_disk_mb`; else (those that have both are under a condition) what the
    /// condition of the one with the most memory free says: disk for `disk_pressure`, memory
    /// otherwise. Never `Pressure`: a new host fixes each of these.
    pub fn shortage(
        &self,
        region: &str,
        need_mb: u32,
        need_disk_mb: u64,
        need_cpu_millis: u32,
        policy: &Policy,
    ) -> Resource {
        let roomy: Vec<&HostRec> = self
            .hosts
            .values()
            .filter(|h| {
                h.has_memory_for_namespaces(policy)
                    && (region.is_empty() || h.region == region)
                    && h.reservation_mb(need_mb)
                        .is_some_and(|need| h.free_memory_mb() >= need)
            })
            .collect();
        if roomy.is_empty() {
            return Resource::Memory;
        }
        let cpu_room: Vec<_> = roomy
            .into_iter()
            .filter(|h| h.has_cpu(need_cpu_millis))
            .collect();
        if cpu_room.is_empty() {
            return Resource::Cpu;
        }
        let Some(pressed) = cpu_room
            .iter()
            .filter(|h| h.has_disk(need_disk_mb))
            .max_by_key(|h| h.free_memory_mb())
        else {
            return Resource::Disk;
        };
        match api::under_pressure(&pressed.conditions) {
            Some(c) if c.kind == api::condition::DISK_PRESSURE => Resource::Disk,
            _ => Resource::Memory,
        }
    }

    /// Each region a host is in, with what its hosts that take a new namespace have free: the
    /// sum, and the most on one host (`(free, largest_slot)`). A host that reports no disk
    /// figure adds none.
    pub fn room(&self, policy: &Policy) -> BTreeMap<String, (api::Room, api::Room)> {
        let mut out: BTreeMap<String, (api::Room, api::Room)> = BTreeMap::new();
        for h in self.hosts.values() {
            let (free, largest) = out.entry(h.region.clone()).or_default();
            if self.peer_loss_pending(&h.id) || !h.takes_new_namespaces(policy) {
                continue;
            }
            let (memory, disk) = (h.free_memory_mb() as u64, h.disk_free_mb.unwrap_or(0));
            free.memory_mb += memory;
            free.disk_mb += disk;
            largest.memory_mb = largest.memory_mb.max(memory);
            largest.disk_mb = largest.disk_mb.max(disk);
        }
        out
    }
}

/// What a create found missing when no host took it (ADR 0042).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Resource {
    Memory,
    Cpu,
    Disk,
    /// The host the create is bound to (a pinned namespace's, a fork's source's) is under a
    /// condition (ADR 0021): a new host does not fix it.
    Pressure,
}

impl Resource {
    pub const ALL: [Resource; 4] = [
        Resource::Memory,
        Resource::Cpu,
        Resource::Disk,
        Resource::Pressure,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Resource::Memory => "memory",
            Resource::Cpu => "cpu",
            Resource::Disk => "disk",
            Resource::Pressure => "pressure",
        }
    }
}

#[cfg(test)]
mod tests;
