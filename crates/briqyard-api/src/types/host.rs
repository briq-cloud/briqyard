//! The host: its images, capacity, conditions, status, registration and errors.

use super::*;

/// An image built on a host.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Image {
    pub key: String,
    #[serde(rename = "ref")]
    pub reference: String,
    pub digest: String,
    pub size_gb: u32,
    pub built_at: DateTime<Utc>,
    /// Machines whose root disk clones it.
    pub machines: usize,
}

/// Compute a host has or uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capacity {
    pub memory_mb: u32,
    pub vcpus: u32,
    /// CPU budget in millicores; legacy records use vcpus × 1000.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_millis: Option<u32>,
}

impl Capacity {
    pub fn cpu_millis(&self) -> u32 {
        self.cpu_millis
            .unwrap_or_else(|| self.vcpus.saturating_mul(1000))
    }
}

/// Host condition types (ADR 0021), as Kubernetes's node conditions. Each is a pressure:
/// true is trouble, and the fleet places nothing new on the host while one is.
pub mod condition {
    /// Committed memory over `conditions.memory_pct` of capacity.
    pub const MEMORY_PRESSURE: &str = "memory_pressure";
    /// The pool's free space under `conditions.disk_free_pct` of its size.
    pub const DISK_PRESSURE: &str = "disk_pressure";
    /// A `zfs` command of the daemon's running for over a minute: the pool may be hung.
    pub const STORAGE_STALLED: &str = "storage_stalled";
    /// The kernel recorded an oops, a machine check or a bad page since the host booted (ADR 0179).
    pub const KERNEL_FAULT: &str = "kernel_fault";
    pub const MEMORY_PROTECTION: &str = "memory_protection";
    pub const MEMORY_ACCOUNTING: &str = "memory_accounting";
    pub const ALL: &[&str] = &[
        MEMORY_PRESSURE,
        DISK_PRESSURE,
        STORAGE_STALLED,
        KERNEL_FAULT,
        MEMORY_PROTECTION,
        MEMORY_ACCOUNTING,
    ];
}

/// A host condition as the daemon's tick last found it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Condition {
    /// One of `condition::ALL`, or the name of a `conditions.probes` entry.
    #[serde(rename = "type")]
    pub kind: String,
    pub status: bool,
    /// When `status` last changed (the daemon's start, until it does).
    pub since: DateTime<Utc>,
    /// The figures it was decided on.
    pub message: String,
    /// What a true condition asks of placement; absent is a pressure: nothing new is placed
    /// on the host (ADR 0021).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<ConditionEffect>,
}

/// The effect of a true condition on placement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionEffect {
    /// A new namespace prefers another host, and still lands here when none is better (ADR 0133).
    Avoid,
}

impl Condition {
    pub fn is_avoid(&self) -> bool {
        self.effect == Some(ConditionEffect::Avoid)
    }
}

/// The first condition that is true and a pressure, if any: an `avoid` condition is not.
pub fn under_pressure(conditions: &[Condition]) -> Option<&Condition> {
    conditions.iter().find(|c| c.status && !c.is_avoid())
}

/// Whether a true condition asks that new namespaces go elsewhere when they can (ADR 0133).
pub fn avoided(conditions: &[Condition]) -> bool {
    conditions.iter().any(|c| c.status && c.is_avoid())
}

/// A running machine's use over the tick's last window (ADR 0021). `GET /v1/top`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TopMachine {
    pub machine_id: String,
    #[serde(alias = "tenant")]
    pub namespace: String,
    pub name: String,
    /// `gateway` for a namespace's gateway; absent for the namespace's machines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// CPU time over the window, in percent of one CPU.
    pub cpu_percent: f64,
    pub memory_bytes: u64,
    /// Its size's memory.
    pub memory_limit_bytes: u64,
    pub disk_used_bytes: u64,
    pub internet_in_bytes_per_sec: f64,
    pub internet_out_bytes_per_sec: f64,
    pub ingress_in_bytes_per_sec: f64,
    pub ingress_out_bytes_per_sec: f64,
    /// The seconds between the two measures the rates are taken from; 0 until there are two.
    pub window_sec: f64,
    /// The host it runs on (fleet).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
}

/// A briqyardd as the fleet sees it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Host {
    /// Supports explicit via-mode access to pinned namespace siblings (ADR 0064).
    #[serde(default, skip_serializing_if = "super::limits::is_false")]
    pub egress_siblings_v1: bool,
    #[serde(default, skip_serializing_if = "super::limits::is_false")]
    pub named_memory_fork_v1: bool,
    #[serde(default, skip_serializing_if = "super::limits::is_false")]
    pub volume_lineage_v1: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named_memory_profiles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warm_pool_profiles: Vec<String>,
    /// The runtime classes it serves besides `default` (ADR 0088).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_classes: Vec<RuntimeClassInfo>,
    pub id: String,
    pub url: String,
    /// Where the fleet reaches the server over SSH, when not at the API's address (a host
    /// whose API is on a private network, added with `POST /v1/hosts`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ssh: String,
    #[serde(default)]
    pub region: String,
    /// How the host came: `static` (the fleet's `hosts:`), `manual` (`POST /v1/hosts`) or
    /// `join` (`POST /v1/hosts/join`).
    #[serde(default)]
    pub provider: String,
    /// ready, draining, retiring, upgrading, down, provisioning, bootstrapped, joining, failed;
    /// `retired` in the answer to a retire that forgot it
    pub state: String,
    pub capacity: Capacity,
    pub used: Capacity,
    /// Free space in the host's disk pool, in MB, as placement sees it: the host's last report
    /// less what the fleet placed since; absent when the host reports none (fleet only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_free_mb: Option<u64>,
    /// How many boots the host runs at once (ADR 0129); absent from a daemon older than ADR 0130.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boots_at_once: Option<u32>,
    /// Boots the host accepted and has not let out of that gate, by its last report (ADR 0130);
    /// absent from a daemon older than that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_queue: Option<u32>,
    /// The host's CPUs by its last report (ADR 0216); absent from a daemon older than that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<HostCpu>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_policy: Option<MemoryPolicy>,
    pub machines: usize,
    #[serde(default, alias = "tenants")]
    pub namespaces: Vec<String>,
    pub last_seen: DateTime<Utc>,
    #[serde(default)]
    pub version: String,
    /// The last thing the bootstrap or an upgrade said about this host.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// The SHA-256 of the host's API certificate, pinned by the fleet; empty for a host on
    /// plain HTTP (ADR 0020).
    #[serde(default)]
    pub tls_fingerprint: String,
    /// The labels of the token it joined with (ADR 0059).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// The ports its public interface takes besides SSH, from its bootstrap (ADR 0028).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_tcp_ports: Vec<u16>,
    /// What its last heartbeat said (ADR 0021).
    #[serde(default)]
    pub conditions: Vec<Condition>,
    /// Its daemon's last start, from its heartbeat; absent from a daemon older than ADR 0027.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started: Option<DaemonStart>,
}

/// A host's CPUs, as its daemon reports them (ADR 0216).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCpu {
    /// Hardware threads the host runs on.
    pub threads: u32,
    /// Busy hardware threads x 1000, averaged over the last minute.
    pub busy_millis: u32,
    /// The highest clock of the CPU, in MHz; absent when the host does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_mhz: Option<u32>,
}

/// When a daemon started and what it did with the machines the previous one left running
/// (ADR 0027): an upgrade waits for a start after its install, and fails one that stopped a
/// machine instead of taking it over. Each one stopped is booted again when its sleep window
/// had not run out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStart {
    pub at: DateTime<Utc>,
    /// Left running and taken over.
    pub adopted: usize,
    /// Left running, its process still there but not answering for it: ended and marked
    /// stopped. What an upgrade fails on.
    pub stopped: usize,
    /// Left running and found without its process (it exited while no daemon ran): marked
    /// stopped.
    #[serde(default)]
    pub gone: usize,
}

/// POST /v1/hosts/{id}/upgrade (fleet only, ADR 0027).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UpgradeHostRequest {
    /// A release URL (where `briqyardd-linux-<arch>` and its siblings are), or a version
    /// (`0.2.0`, `v0.2.0`) of the project's releases.
    pub release: String,
    /// Runtime classes (ADR 0088) the host serves from this upgrade on, besides the ones it
    /// already reports: the upgrade enables a class on a host that is running. Absent or
    /// empty: the host's classes as they are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_classes: Vec<String>,
    /// Keep draining after success for external verification (ADR 0136). Requires the
    /// fleet's prepared_upgrade_v1 capability; absent or false restores the original state.
    #[serde(default, skip_serializing_if = "super::limits::is_false")]
    pub stay_draining: bool,
    /// Refuse unless ready when the upgrade takes ownership. Requires prepared_upgrade_v1.
    #[serde(default, skip_serializing_if = "super::limits::is_false")]
    pub require_ready: bool,
}

/// GET or POST /v1/hosts/{id}/retirement (fleet only, ADR 0165).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRetirement {
    pub host_id: String,
    pub retirement_id: String,
    pub retired_at: DateTime<Utc>,
    /// The pinned host API certificate, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_fingerprint: Option<String>,
    /// Always false in a positive receipt.
    pub member: bool,
}

impl HostRetirement {
    pub fn valid_retirement_id(id: &str) -> bool {
        valid_host_operation_id(id)
    }
}

/// GET /v1/hosts/{id}/retirement/floor: the serving fleet loaded this pair in its configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRetirementFloor {
    #[serde(flatten)]
    pub receipt: HostRetirement,
    pub retirement_floor_version: u8,
}

/// POST /v1/hosts (fleet only): a server bought by hand, for the fleet to bootstrap.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AddHostRequest {
    /// The server's address for SSH (its public address).
    pub ssh: String,
    /// The API's address, an IP: on the fleet's private network when the server has one (its
    /// vRack address). Empty: the SSH address.
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub region: String,
    /// The host's id; empty: `h_` and the address.
    #[serde(default)]
    pub id: String,
    /// Ports its public interface takes besides SSH (an edge's on it); absent: the fleet's
    /// `bootstrap.public_tcp_ports`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_tcp_ports: Option<Vec<u16>>,
}

impl AddHostRequest {
    pub fn default_id(ip: std::net::Ipv4Addr) -> String {
        format!("h_{}", ip.to_string().replace('.', "-"))
    }
}

/// The stock manual add with an operator-owned placement withdrawal from the first record.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AddWithdrawnHostRequest {
    #[serde(flatten)]
    pub host: AddHostRequest,
    pub enrollment_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadmitHostRequest {
    pub enrollment_id: String,
}

/// Durable enrollment state. The operation ID correlates operator intent; it is not a credential.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostEnrollment {
    pub host_id: String,
    pub enrollment_id: String,
    pub withdrawn: bool,
}

/// The public 128-bit operation identity in a host retirement or enrollment.
pub fn valid_host_operation_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A create or gateway `PUT` whose sender wants to know when the host's figures include it (ADR
/// 0214): an opaque token of its own, listed in [`Counted`] once `used` does.
pub const COUNT_TOKEN_HEADER: &str = "x-briqyard-count-token";

/// Whether a host lists this token: 1 to 64 of `0-9`, `a-f` and `-`. Any other is ignored.
pub fn valid_count_token(token: &str) -> bool {
    (1..=64).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-')
}

/// Which requests the `used` figures beside it include (ADR 0214).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counted {
    /// The daemon process: a new one is a new epoch.
    pub epoch: String,
    /// When that process started: it orders the reports of two processes.
    pub since: DateTime<Utc>,
    /// Rises with every report of the epoch: a lower one is older.
    pub seq: u64,
    /// The [`COUNT_TOKEN_HEADER`] of each request counted, while it runs and for a minute after.
    pub tokens: Vec<String>,
}

/// What a daemon sends the fleet every 15 s, with its own API token as the bearer: the fleet
/// accepts it for the host record that expects that token at that address.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterHostRequest {
    /// Supports explicit via-mode access to pinned namespace siblings (ADR 0064).
    #[serde(default, skip_serializing_if = "super::limits::is_false")]
    pub egress_siblings_v1: bool,
    #[serde(default, skip_serializing_if = "super::limits::is_false")]
    pub named_memory_fork_v1: bool,
    #[serde(default, skip_serializing_if = "super::limits::is_false")]
    pub volume_lineage_v1: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named_memory_profiles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warm_pool_profiles: Vec<String>,
    /// The runtime classes it serves besides `default` (ADR 0088).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_classes: Vec<RuntimeClassInfo>,
    /// The daemon's own id, for the fleet's log; the fleet keeps the host under its own.
    pub id: String,
    pub url: String,
    #[serde(default)]
    pub region: String,
    pub capacity: Capacity,
    pub used: Capacity,
    /// Absent from a daemon older than ADR 0214.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counted: Option<Counted>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_policy: Option<MemoryPolicy>,
    pub machines: usize,
    /// Unsettled stopped-move custody, independent of the serving inventory (ADR 0184).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_move_custody: Option<bool>,
    #[serde(
        default,
        alias = "tenants",
        deserialize_with = "super::spec::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub namespaces: Option<Vec<String>>,
    #[serde(default)]
    pub version: String,
    /// Free space for disks, in MB; absent when the host cannot read its pool (0 is a full
    /// one, and an older host that sends 0 for both reads as full).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_free_mb: Option<u64>,
    /// The boot gate's size (ADR 0129); absent from a daemon older than ADR 0130.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boots_at_once: Option<u32>,
    /// Boots accepted and not yet out of the gate (ADR 0130); absent from a daemon older than that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_queue: Option<u32>,
    /// What the host's CPUs are and how busy (ADR 0216); absent from a daemon older than that,
    /// and from one that cannot tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<HostCpu>,
    /// The SHA-256 of the API's certificate; empty when the API is plain HTTP. The fleet
    /// refuses a heartbeat whose fingerprint is not the one it pinned (ADR 0020).
    #[serde(default)]
    pub tls_fingerprint: String,
    /// The host's conditions (ADR 0021): the fleet places nothing new while one is true.
    #[serde(default)]
    pub conditions: Vec<Condition>,
    /// The daemon's start; absent from a daemon older than ADR 0027.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started: Option<DaemonStart>,
}

/// `POST /v1/hosts/key` (fleet only): a host asks for its pool's key, with its own API token
/// as the bearer, for the record at the address it advertises (ADR 0026). With `key_id` and
/// `restore`, the key of that id instead, whichever host's it is or was: the key a backup's
/// streams are encrypted under, for a restore the fleet forwarded to the host (ADR 0035).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostKeyRequest {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// With `key_id`: the restore the key is for, as the fleet forwarded it to this host; a
    /// backup's key is served only for one, once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore: Option<RestoreSpec>,
}

/// The answer: a pool's key, 64 hex digits (ZFS's `hex` key format).
#[derive(Clone, Serialize, Deserialize)]
pub struct HostKey {
    pub key: String,
}

/// Never printed: a `{:?}` of it would put the key in a log.
impl std::fmt::Debug for HostKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HostKey { .. }")
    }
}

/// GET /v1/status.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Status {
    /// Fleet with embedded bootstrap: preparation retains admission; completion and ready preconditions are honored.
    #[serde(default, skip_serializing_if = "super::limits::is_false")]
    pub prepared_upgrade_v1: bool,
    /// Serving daemon or central-fleet identity; absent on older runtimes or unresolved daemon recovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation: Option<RuntimeObservation>,
    /// Supports explicit via-mode access to pinned namespace siblings (ADR 0064).
    #[serde(default, skip_serializing_if = "super::limits::is_false")]
    pub egress_siblings_v1: bool,
    /// Reads a gateway's loaded policy back and fences bound machines on it (ADR 0143); absent
    /// is false, never inferred from a version.
    #[serde(default, skip_serializing_if = "super::limits::is_false")]
    pub gateway_policy_v1: bool,
    /// Serves `PUT /v1/namespaces/{id}/gateway/at/{generation}` and reads the generation back in
    /// `GatewayView` (ADR 0180); absent is false. The route, not a body field, carries the
    /// generation: a caller MUST read true before sending to it, and a rolled-back host answers an
    /// unknown route and writes nothing.
    #[serde(default, skip_serializing_if = "super::limits::is_false")]
    pub gateway_generation_v1: bool,
    /// Admits a disk fork of a policy-bound machine on its equivalence proof (ADR 0176); absent
    /// is false. Off by configuration until rollout.
    #[serde(default, skip_serializing_if = "super::limits::is_false")]
    pub policy_fork_v1: bool,
    /// Reads the stopped-move journal (ADR 0184). Does not advertise an enabled writer.
    #[serde(default, skip_serializing_if = "super::limits::is_false")]
    pub stopped_move_reader_v1: bool,
    /// Unsettled stopped-move custody, independent of the serving inventory (ADR 0184).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_move_custody: Option<bool>,
    /// Daemon-local address reservations retained by stopped moves (ADR 0187).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_move_address_holds: Option<StoppedMoveAddressHolds>,
    /// Serves `PUT /v1/namespaces/{id}/quota/at/{version}` and returns a version with the quota
    /// (ADR 0161). Absent means unsupported; never infer support from the host version.
    #[serde(default, skip_serializing_if = "super::limits::is_false")]
    pub quota_version_v1: bool,
    #[serde(default, skip_serializing_if = "super::limits::is_false")]
    pub named_memory_fork_v1: bool,
    #[serde(default, skip_serializing_if = "super::limits::is_false")]
    pub volume_lineage_v1: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named_memory_profiles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warm_pool_profiles: Vec<String>,
    /// The runtime classes it serves besides `default` (ADR 0088).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_classes: Vec<RuntimeClassInfo>,
    pub version: String,
    pub host_id: String,
    pub capacity: Capacity,
    pub used: Capacity,
    /// Absent from a daemon older than ADR 0214, and from a fleet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counted: Option<Counted>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_policy: Option<MemoryPolicy>,
    pub machines: usize,
    pub running: usize,
    /// Free space for disks, in MB; absent when the host cannot read its pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_free_mb: Option<u64>,
    /// The boot gate's size (ADR 0129); absent from a daemon older than ADR 0130.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boots_at_once: Option<u32>,
    /// Boots accepted and not yet out of the gate (ADR 0130); absent from a daemon older than that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_queue: Option<u32>,
    /// What the host's CPUs are and how busy (ADR 0216); absent from a daemon older than that,
    /// and from one that cannot tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<HostCpu>,
    /// The SHA-256 of the API's certificate; empty when the API is plain HTTP (ADR 0020).
    #[serde(default)]
    pub tls_fingerprint: String,
    /// Memory and disk pressure, as the tick last found them (ADR 0021).
    #[serde(default)]
    pub conditions: Vec<Condition>,
    /// The daemon's start; absent from a daemon older than ADR 0027.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started: Option<DaemonStart>,
    /// What a machine booted now runs under: Firecracker's version and the host kernel's
    /// release (ADR 0027).
    #[serde(default)]
    pub vmm_version: String,
    /// A fleet's only: the room in each region, what an external scaler reads (ADR 0042).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub regions: Vec<RegionRoom>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StoppedMoveAddressHolds {
    pub tcp_ports: StoppedMoveHoldBudget,
    pub http_labels: StoppedMoveHoldBudget,
    pub subnets: StoppedMoveHoldBudget,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StoppedMoveHoldBudget {
    /// Distinct held addresses. Null when the daemon cannot account for all reservations.
    pub held: Option<usize>,
    /// Upper bound for admitting new source moves. Existing holds can exceed it.
    pub limit: usize,
}

/// A region's room, as a fleet sees it (ADR 0042). Free space counts the hosts that take a new
/// namespace: `ready`, under the fill ceiling, no condition true.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionRoom {
    /// The hosts' `region`; empty for hosts with none, and for refusals of creates that asked
    /// for none. `other` counts refusals in a region no host is in.
    pub region: String,
    /// Free on those hosts, summed. Absent for a region no host is in (`other`, or empty when
    /// every host has a region): it has refusals only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free: Option<Room>,
    /// The most free on one of them: the largest machine (memory) or volume plus headroom
    /// (disk) the region still takes. Absent as `free` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub largest_slot: Option<Room>,
    /// Creates refused 503 `capacity` since the fleet started, by what ran out.
    pub unschedulable: Unschedulable,
}

/// Memory and disk, in MB.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Room {
    pub memory_mb: u64,
    pub disk_mb: u64,
}

/// Creates refused for want of room, by what ran out (ADR 0042).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unschedulable {
    /// No host of the region had the memory free under its fill ceiling, or those that had it
    /// and the disk are under `memory_pressure`. A new host fixes it.
    pub memory: u64,
    /// Hosts had the memory, none the disk, or those that had both are under `disk_pressure`.
    /// A new host fixes it.
    pub disk: u64,
    /// The host the create is bound to (the namespace's, a fork's source's) is under a condition
    /// (ADR 0021). A new host does not fix it: that host must be freed.
    pub pressure: u64,
    #[serde(default, skip_serializing_if = "zero_cpu_refusals")]
    pub cpu: u64,
}

fn zero_cpu_refusals(n: &u64) -> bool {
    *n == 0
}

/// Every error response's body.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiError {
    pub error: String,
    pub code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request_id: String,
    /// With `boot_failed`: the machine, in state `error`, kept so the caller can read its
    /// console and destroy it. With `conflict` on a stale `If-Match`, and with `not_ready` from
    /// a `/wait`: the machine as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<Box<Machine>>,
    /// With `gone`: the oldest event seq the host still keeps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest: Option<u64>,
    /// With `conflict` when the version in a quota `PUT` path is stale: the quota as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<Box<NamespaceQuota>>,
}

/// Durable upgrade observations. A phase without a terminal observation is ambiguous.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "event",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum UpgradeTimingEvent {
    Attempt {
        schema_version: u32,
        attempt: String,
        host: String,
        from_version: String,
        release: String,
        at: chrono::DateTime<chrono::Utc>,
    },
    Phase {
        phase: String,
        outcome: String,
        elapsed_ms: Option<u64>,
        at: chrono::DateTime<chrono::Utc>,
    },
}
