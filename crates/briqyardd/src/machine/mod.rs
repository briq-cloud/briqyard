//! Machines: their records, disks, network and Firecracker processes, and every lifecycle
//! transition. One `Manager` per daemon.

use crate::conditions::{self, Conditions};
use crate::config::Config;
use crate::console;
use crate::events::{self, Ev, Events};
use crate::fc;
use crate::guestc;
use crate::image::{self, Builder, ImageConfig, Removal};
use crate::metrics;
use crate::netw::{self, dns::Resolver, host, nft, nft::Ruleset, Range, Subnet};
use crate::store::Store;
use crate::usage::{self, Ledger, Meter, Traffic};
use crate::zfs::Zfs;
use anyhow::{anyhow, bail, Context, Result};
use briqyard_api::guest;
use briqyard_api::{self as api, reason, state, stop};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{broadcast, Notify};

mod assignments;
mod backups;
mod boot_queue;
mod classes;
mod consistency;
mod counted;
mod create;
mod disk_cache;
mod egress;
mod endpoints;
mod exec;
mod execution_fence;
pub(crate) use execution_fence::NamespaceProtected;
mod execution_mutations;
mod execution_resources;
mod gateway;
mod gateway_policy;
mod handover_witness;
mod policy_fork;
pub use counted::Counting;
pub use handover_witness::HandoverFence;
mod idle_protection;
mod launch_identity;
mod leaves;
mod lineage_publish;
mod lineage_tidy;
mod lineages;
mod logpage;
mod maintenance;
mod memory;
mod memory_host;
mod moves;
mod namespaces;
mod network;
mod observe;
mod scoped_exec;
pub use execution_resources::ExecutionResourceScope;
use memory::host_memory;
pub use scoped_exec::{
    ExecutionProtectionReceipt, ExecutionProtectionRequest, RenewableDispatch, ScopedCredentials,
    ScopedExecutionContext,
};
mod persist;
mod probes;
mod quotas;
mod resuspend;
mod shutdown;
mod snapshots;
mod start;
mod startup;
mod stopped_moves;
pub use stopped_moves::StoppedMoveStartRefusal;
pub use stopped_moves::{SourceManifest, SourceOffer};
mod stopped_update;
mod templates;
#[cfg(test)]
pub(crate) mod tests;
mod tick;
mod update;
mod views;
mod warm;

use backups::{Backups, Schedule, Turn};
use create::*;
use endpoints::*;
pub use leaves::Leaves;
pub use logpage::{LogAt, DEFAULT_LIMIT as LOG_DEFAULT_LIMIT, MAX_LIMIT as LOG_MAX_LIMIT};
pub(crate) use observe::host_capacity;
pub use observe::Until;
use observe::*;
use quotas::*;
use snapshots::SnapshotRec;
use startup::*;
use tick::*;
use update::*;

/// What the API maps to statuses.
#[derive(Debug, thiserror::Error)]
pub enum MError {
    #[error("no compatible ready slot is available")]
    PoolEmpty,
    #[error("running guest does not support exec_stream_v1")]
    ExecStreamUnsupported,
    #[error("machine not found")]
    NotFound,
    #[error("stopped move ownership is not available here")]
    MoveUnresolved,
    #[error("backup {0} not found")]
    NoBackup(String),
    /// The key a backup is under is not held by the fleet or was refused (the backup's id).
    #[error("the key of backup {0} is not available")]
    KeyUnavailable(String),
    /// The fleet that holds the key could not be reached (the backup's id).
    #[error("the key of backup {0} could not be fetched: the fleet did not answer")]
    KeyUnreachable(String),
    #[error("snapshot {0} not found")]
    NoSnapshot(String),
    #[error("invalid request: {0}")]
    Invalid(String),
    /// The guest refused a file transfer because of the caller's path (the guest's message):
    /// 422 `path_refused`, not a failure of the host.
    #[error("{0}")]
    PathRefused(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Unclean(String),
    /// A create of a name the namespace has: the machine of that name, for a caller sending the
    /// same create again to find the one it made (ADR 0048).
    #[error("a machine with that name exists in the namespace: {}", .0.id)]
    NameTaken(Box<api::Machine>),
    #[error("machine is not running: {0}")]
    NotRunning(String),
    #[error("machine is busy: {0}")]
    BadState(String),
    /// The machine's runtime class does not do what was asked (ADR 0088): a memory snapshot of
    /// a nested machine.
    #[error("{0}")]
    Refused(String),
    #[error("the host is full: {0}")]
    Capacity(String),
    #[error("the host is full: {0}")]
    HostMemoryRefused(String),
    /// Past a limit of the namespace's quota (ADR 0025).
    #[error("{0}")]
    Quota(String),
    /// A quota `PUT` whose `If-Match` is not the quota's version: the quota as it is.
    #[error("the quota is at version {}, not the one asked", .0.version)]
    QuotaMoved(Box<api::NamespaceQuota>),
    /// A quota revision whose directory sync did not succeed (yet): it is not certified, to a
    /// reader or a writer, until a later sync does. Retry.
    #[error("the quota's last revision is not durable yet: {0}")]
    QuotaUnsynced(String),
    #[error("the namespace still has machines")]
    NamespaceInUse,
    #[error("a machine of the namespace runs through its gateway")]
    GatewayInUse,
    /// The gateway's loaded policy was not proven for its current process (ADR 0143): the
    /// message names the reason and never carries what the guest said.
    #[error("{0}")]
    GatewayPolicy(String),
    /// A policy fork's proof does not match its source or its target (ADR 0176).
    #[error("{0}")]
    PolicyFork(String),
    /// A capability this host's configuration leaves off.
    #[error("{0}")]
    Unsupported(String),
    /// A call that would change or run something in a namespace's gateway through the machine
    /// routes: the namespace's route owns it.
    #[error("the namespace's gateway: use /v1/namespaces/{0}/gateway")]
    Gateway(String),
    /// The guest never came up or exited while booting: the image's fault, not the host's.
    /// The machine stays, in state `error`, with the console tail in its `error`.
    #[error("boot failed: {}", .0.error)]
    BootFailed(Box<api::Machine>),
    /// Its create could not pull its image (ADR 0048): the machine, in `error`, no disks.
    #[error("pull failed: {}", .0.error)]
    PullFailed(Box<api::Machine>),
    /// Its create could not make its disks or start it (ADR 0048): the machine, in `error`.
    #[error("create failed: {}", .0.error)]
    CreateFailed(Box<api::Machine>),
    /// A `/wait` ran out while the machine is on its way: creating, starting, a restart
    /// waiting, or running while its probes say it does not serve yet (ADR 0022, 0048). The
    /// machine, its probes' last results in it.
    #[error("machine {} is {}", .0.id, not_ready_state(.0))]
    NotReady(Box<api::Machine>),
    /// `If-Match` named a version the machine has moved past (ADR 0019): the machine as it is.
    #[error("machine {} is at version {}: read it again", .0.id, .0.version)]
    Moved(Box<api::Machine>),
    /// An event cursor the log cannot answer from, with the oldest seq it keeps.
    #[error("{message}")]
    Gone { oldest: u64, message: String },
    /// A command granted through the namespace may still run: its network cannot change
    /// until the protection ends. 409 `namespace_protected`, `Retry-After` in seconds.
    #[error("namespace protected through command deadline: retry in {} ms", .0.retry_after_ms)]
    NamespaceProtected(NamespaceProtected),
    #[error(transparent)]
    Other(anyhow::Error),
}

/// A name a failed rename left unresolved, refused until a restart: 503 `quota_unsynced`.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(super) struct UnresolvedRename(String);

impl From<UnresolvedRename> for MError {
    fn from(fenced: UnresolvedRename) -> Self {
        MError::QuotaUnsynced(fenced.0)
    }
}

impl From<anyhow::Error> for MError {
    fn from(e: anyhow::Error) -> Self {
        if matches!(e.downcast_ref::<MError>(), Some(MError::MoveUnresolved)) {
            return MError::MoveUnresolved;
        }
        let e = match e.downcast::<UnresolvedRename>() {
            Ok(fenced) => return fenced.into(),
            Err(e) => e,
        };
        match e.downcast::<NamespaceProtected>() {
            Ok(p) => MError::NamespaceProtected(p),
            Err(e) => MError::Other(e),
        }
    }
}

fn invalid(msg: impl Into<String>) -> MError {
    MError::Invalid(msg.into())
}

/// A volume asked smaller than the one it has or comes from (ADR 0040).
fn never_shrinks(asked: u32, held: u32) -> MError {
    invalid(format!(
        "volume: {asked} GB asked, {held} GB held: a volume never shrinks"
    ))
}

/// A namespace id is checked before it names a file.
fn check_namespace_id(id: &str) -> Result<(), MError> {
    match api::valid_id(id) {
        true => Ok(()),
        false => Err(invalid(
            "namespace must be a-z, 0-9, _ or -, at most 64 characters",
        )),
    }
}

/// `via: "gateway"` in a namespace that has none.
fn no_gateway(namespace: &str) -> MError {
    invalid(format!(
        "namespace has no gateway: PUT /v1/namespaces/{namespace}/gateway first"
    ))
}

/// What a machine is to its namespace when it is not one of the namespace's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// The namespace's gateway (ADR 0016): run by the daemon, absent from the namespace's machines.
    Gateway,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// A machine as the daemon keeps it: the API view plus what running it needs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Record {
    pub id: String,
    #[serde(alias = "tenant")]
    pub namespace: String,
    /// None for the namespace's own machines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    pub name: String,
    pub image: String,
    pub image_key: String,
    pub image_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub image_config_digest: String,
    pub image_config: ImageConfig,
    /// The image the root disk was made from: when it is not `image_key`, the next start
    /// makes the root disk again (ADR 0024).
    #[serde(default)]
    pub root_key: String,
    #[serde(default)]
    pub entrypoint: Option<Vec<String>>,
    #[serde(default)]
    pub cmd: Option<Vec<String>>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub files: Vec<api::File>,
    pub size: api::Size,
    /// The runtime class it boots under (ADR 0088); empty: `default`. Fixed for its life.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub runtime_class: String,
    #[serde(default)]
    pub volume: Option<api::VolumeSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_from: Option<Box<api::VolumeFrom>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publishing: Option<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub sleep: String,
    pub restart: api::RestartPolicy,
    /// Its startup, readiness and liveness probes (ADR 0022).
    #[serde(default)]
    pub probes: api::Probes,
    /// Where its traffic may go (ADR 0015); a record from before has none: open.
    #[serde(default)]
    pub egress: api::Egress,
    /// A gateway's loaded policy (ADR 0143), fixed for its life; absent: a legacy gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_policy: Option<api::GatewayPolicyBinding>,
    /// A gateway's highest put generation (ADR 0180); 0: none was put at one.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub gateway_generation: u64,
    /// When a policy gateway's current run was first read back and verified: its start grace
    /// counts from here (ADR 0177).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_verified_at: Option<DateTime<Utc>>,
    /// Its own limits on its internet traffic, over the host's (ADR 0018).
    #[serde(default)]
    pub limits: api::EgressLimits,
    /// The conntrack tag of this start (ADR 0161); retired when the machine stops.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_tag: Option<u32>,
    /// Its own limits on each of its disks, over the host's for its size (ADR 0030).
    #[serde(default)]
    pub disk_limits: api::DiskLimits,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    pub state: String,
    #[serde(default)]
    pub stopped_reason: String,
    #[serde(default)]
    pub exit: Option<api::Exit>,
    #[serde(default)]
    pub error: String,
    /// The event that put it in `error` (`api::Machine::error_reason`).
    #[serde(default)]
    pub error_reason: String,
    /// While `creating`: its create starts it once its disks are made, and its memory is
    /// taken from the record on (ADR 0048).
    #[serde(default)]
    pub start: bool,
    /// While `creating`: its disks come from a fork's source or a backup, which the record does
    /// not name, so a restart of the daemon cannot take its create up again (ADR 0048).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub from_source: bool,
    pub subnet_index: u32,
    pub host_num: u8,
    pub ip: String,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub restarts: u32,
    /// Restarts since the last run that lasted `RESET_AFTER`: the backoff's step (ADR 0022).
    #[serde(default)]
    pub recent_restarts: u32,
    /// When the restart policy starts it again, while it waits to.
    #[serde(default)]
    pub restarting_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub boots: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// When `state` last changed; written only by `Entry::set_state`.
    #[serde(default)]
    pub state_changed_at: DateTime<Utc>,
    #[serde(default)]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub stopped_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_used_at: Option<DateTime<Utc>>,
    /// Where the current boot's console output starts.
    #[serde(default)]
    pub console_offset: u64,
    /// Stopped with a memory snapshot: the next start resumes where it was.
    #[serde(default)]
    pub suspended: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suspend_synced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resuspend_intent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork: Option<api::ForkOrigin>,
    /// Made by a policy-bound disk fork (ADR 0176): written with the first `creating` record,
    /// fixed for its life.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_fork: Option<Box<policy_fork::PolicyForkOrigin>>,
    /// What this machine's backups take in the store.
    #[serde(default)]
    pub backup_bytes: u64,
    /// Its backup schedule (ADR 0023).
    #[serde(default)]
    pub backup: Schedule,
    /// The seq of the last event about it (ADR 0019); written only by `Entry::note_locked`.
    #[serde(default)]
    pub version: u64,
    /// What a PATCH changes at the next start, and since when (ADR 0024).
    #[serde(default)]
    pub pending: Option<api::SpecChange>,
    #[serde(default)]
    pub pending_since: Option<DateTime<Utc>>,
    /// Its snapshots, oldest first (ADR 0031).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snapshots: Vec<SnapshotRec>,
    /// The snapshot its disks are going back to, until the restore is done (ADR 0031).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restoring: Option<String>,
    /// What the init said at the last boot (ADR 0027).
    #[serde(default)]
    pub init_version: String,
    /// What ran the last boot (`Vmm::version`): a memory snapshot resumes only under it.
    #[serde(default)]
    pub vmm_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_identity: Option<fc::BootIdentity>,
    /// Strong provenance is bound to this actual running process after launch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_incarnation: Option<fc::Incarnation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_birth: Option<templates::TemplateBirth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone_origin: Option<templates::CloneOrigin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_slot: Option<warm::Slot>,
    /// Host identity stays fixed when an unbound slot changes tenant ownership.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_identity: Option<launch_identity::LaunchIdentity>,
    /// Current assigned-run authority; creation provenance remains on clone_origin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_run: Option<assignments::runs::RunRef>,
    /// Accepted nonces remain reserved after their receipt becomes stale.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub stopped_updates: BTreeMap<String, stopped_update::Accepted>,
    /// What a newer daemon wrote and this one does not know: kept as it is, so a rollback that
    /// rewrites the record does not drop it (ADR 0027).
    #[serde(flatten)]
    pub rest: BTreeMap<String, serde_json::Value>,
}

impl Record {
    fn resuspend_class(&self) -> bool {
        !self.is_gateway()
            && self.template_birth.is_none()
            && self.warm_slot.is_none()
            && self.launch_identity.is_none()
            && self.assigned_run.is_none()
    }

    fn resuspend_scope(&self) -> bool {
        self.resuspend_class()
            // A clone still restoring from its seed has no memory of its own to suspend.
            && self
                .clone_origin
                .as_ref()
                .is_none_or(|origin| origin.stage == templates::CloneStage::Active)
    }

    fn live_network(&self) -> bool {
        self.state == state::RUNNING
            || (self.state == state::STOPPING && self.resuspend_intent.is_some() && !self.suspended)
    }

    /// One of the namespace's own machines: what the namespace's listing, counts and removal see.
    fn is_namespaces(&self) -> bool {
        self.role.is_none()
    }
    fn is_gateway(&self) -> bool {
        self.role == Some(Role::Gateway)
    }
    pub fn hostname(&self) -> String {
        format!("{}.internal", self.name)
    }
    pub fn machine_host(&self) -> String {
        format!("{}.vm.internal", self.id)
    }
    pub fn dataset(&self) -> String {
        format!("m/{}", self.id)
    }
    pub fn root_dataset(&self) -> String {
        format!("m/{}/root", self.id)
    }
    pub fn data_dataset(&self) -> String {
        format!("m/{}/data", self.id)
    }
    /// The dataset of a disk in use: `root` or `data`.
    pub fn disk_dataset(&self, disk: &str) -> String {
        format!("m/{}/{disk}", self.id)
    }
    /// Whether its next start makes the root disk again: a new image pending, or one applied
    /// whose root disk is not made yet (ADR 0024).
    fn remakes_root(&self) -> bool {
        self.root_key != self.image_key || self.pending.as_ref().is_some_and(|p| p.image.is_some())
    }
    pub fn sleep_window(&self) -> Option<Duration> {
        api::parse_sleep(&self.sleep).ok().flatten()
    }
    /// Its disks exist: not while its create runs, nor after one that failed (ADR 0048).
    fn has_disks(&self) -> bool {
        match self.state.as_str() {
            state::CREATING => false,
            state::ERROR => !matches!(
                self.error_reason.as_str(),
                reason::PULL_FAILED | reason::CREATE_FAILED
            ),
            _ => true,
        }
    }

    /// Brings a record written by an earlier daemon to the current shape: `sleep` was `""`
    /// for never, `state_changed_at` did not exist (its best stand-in is `updated_at`), nor
    /// `root_key` (the root disk was always made from the record's image).
    fn migrate(&mut self) {
        self.sleep = sleep_setting(&self.sleep);
        if self.state_changed_at == DateTime::<Utc>::default() {
            self.state_changed_at = self.updated_at;
        }
        if self.root_key.is_empty() {
            self.root_key = self.image_key.clone();
        }
    }
}

/// The one way a sleep window is stored: what the API said, with "" (never) as "never".
fn sleep_setting(s: &str) -> String {
    let s = s.trim();
    if s.is_empty() {
        "never".into()
    } else {
        s.into()
    }
}

/// Whether a machine in this state holds the memory it was given: from the reservation at
/// `starting` until its process is gone.
/// What a call that needs its disks answers on a machine whose create has not made them, or
/// failed (ADR 0048).
fn made_never(r: &Record) -> MError {
    MError::BadState(match r.state.as_str() {
        state::CREATING => "creating".into(),
        _ => format!(
            "{} ({}): its create failed; destroy it and create it again",
            r.state, r.error_reason
        ),
    })
}

/// A guest call's error: `not_running` when the guest cannot be reached (a machine whose guest
/// exits as the call comes), else as it is.
pub(crate) fn not_running_if_unreachable(err: anyhow::Error) -> MError {
    if err.is::<guestc::Closed>() {
        return MError::NotRunning("the machine went down during the call".into());
    }
    match err.downcast::<guestc::Unreachable>() {
        Ok(u) => MError::NotRunning(u.to_string()),
        Err(err) => MError::Other(err),
    }
}

fn holds_memory(state: &str) -> bool {
    matches!(
        state,
        state::STARTING | state::RUNNING | state::STOPPING | state::WARM
    )
}

/// Whether the host counts this machine's memory as taken: it holds it, or its create will
/// start it (ADR 0048: room is taken when the machine is recorded, not when it boots).
fn commits_memory(r: &Record) -> bool {
    if let Some(run) = &r.assigned_run {
        return run.schema != 3 || run.phase != assignments::runs::Phase::Settled;
    }
    holds_memory(&r.state)
        || r.warm_slot
            .as_ref()
            .is_some_and(|slot| slot.claimed.is_none())
        || (r.state == state::CREATING && r.start)
        || r.clone_origin.as_ref().is_some_and(|origin| {
            r.state == state::DESTROYING
                // A clone whose resume hook failed holds nothing once its VMM exited; its
                // backing stays for the caller to read and destroy.
                || (origin.stage != templates::CloneStage::Reserved
                    && !(r.error_reason == reason::CLONE_HOOK_FAILED && origin.mapping_exited)
                    && (origin.stage != templates::CloneStage::Active || !origin.mapping_exited))
        })
}

/// What a machine in this record's state holds, for its usage.
fn held(r: &Record) -> usage::Held {
    usage::Held {
        running: holds_memory(&r.state),
        suspended: r.state == state::STOPPED && r.suspended,
        memory_mb: r.size.memory_mb,
    }
}

/// A role as the API names it.
fn role_name(role: Option<Role>) -> Option<String> {
    role.map(|role| match role {
        Role::Gateway => "gateway".to_string(),
    })
}

/// Who a usage bucket is about, as the record says now.
fn usage_identity(r: &Record) -> api::UsageBucket {
    api::UsageBucket {
        machine_id: r.id.clone(),
        namespace: r.namespace.clone(),
        role: role_name(r.role),
        metadata: r.metadata.clone(),
        size: r.size,
        ..Default::default()
    }
}

/// What each machine's datasets take, from the pool's listing under `m`: the allocated sizes
/// of its root and data volumes, and what `m/<id>` and everything under it hold.
fn disks_by_machine(spaces: &[crate::zfs::Space]) -> HashMap<String, usage::Disks> {
    let mut out: HashMap<String, usage::Disks> = HashMap::new();
    for s in spaces {
        let mut parts = s.name.split('/');
        let (Some("m"), Some(id)) = (parts.next(), parts.next()) else {
            continue;
        };
        let d = out.entry(id.to_string()).or_default();
        match parts.next() {
            Some("root") => d.root = s.volsize,
            Some("data") => d.volume = s.volsize,
            _ => {}
        }
        d.used += s.data;
        d.snapshots += s.snapshots;
    }
    out
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NamespaceRec {
    pub id: String,
    pub subnet_index: u32,
    pub created_at: DateTime<Utc>,
    /// What the namespace may hold (ADR 0025); none set: no limit.
    #[serde(default)]
    pub quota: api::Quota,
    /// What a quota `PUT`'s `If-Match` compares: it starts at a random number when the
    /// namespace is made, so a version read before a delete never matches the namespace made
    /// again, and goes one up with every write. 0 on a record that had none.
    #[serde(default)]
    pub quota_version: u64,
}

/// A namespace as the manager holds it: its record and the subnet its index names, checked
/// against `network.range` when the record was loaded or made.
#[derive(Clone)]
struct Namespace {
    rec: NamespaceRec,
    subnet: Subnet,
    /// The namespace's lock: held while its gateway is started, put, removed or put to sleep,
    /// and by a machine that needs the gateway until that machine is `starting`, so the
    /// sleeper never stops a gateway a start is about to use.
    lock: Arc<tokio::sync::Mutex<()>>,
}

type GatewayTurn = Arc<tokio::sync::OwnedMutexGuard<()>>;

impl Namespace {
    fn new(rec: NamespaceRec, subnet: Subnet) -> Self {
        Self {
            rec,
            subnet,
            lock: Default::default(),
        }
    }
}

/// The gateway's name in its namespace: `gateway.internal`.
const GATEWAY_NAME: &str = "gateway";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EndpointRec {
    pub id: String,
    pub machine_id: String,
    #[serde(alias = "tenant")]
    pub namespace: String,
    pub port: u16,
    pub protocol: String,
    #[serde(default)]
    pub host_port: Option<u16>,
    #[serde(default)]
    pub host: String,
    pub created_at: DateTime<Utc>,
}

/// Idle machines the sleeper stops at once.
const SLEEPS_AT_ONCE: usize = 8;

/// Makes an id: a prefix and 12 hex characters.
pub fn new_id(prefix: &str) -> String {
    use rand::RngCore;
    let mut b = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut b);
    format!("{prefix}_{}", hex::encode(b))
}

struct Entry {
    /// Serializes lifecycle operations on one machine; owned by a hand-over (ADR 0027).
    lock: Arc<tokio::sync::Mutex<()>>,
    rec: Mutex<Record>,
    /// A stopped target was renamed but its directory sync has not succeeded yet.
    stopped_update_unsynced: AtomicBool,
    resuspend_unsynced: AtomicBool,
    live: Mutex<Option<fc::Vm>>,
    memory_protection: Mutex<Option<fc::MemoryProtection>>,
    launch_pending: AtomicBool,
    /// Holds a place in the host's boot queue (`boot_queue`).
    boot_queued: AtomicBool,
    /// A boot that failed without proof its VMM never started: its charge is unknown.
    launch_unproven: AtomicBool,
    pending_adoption: Mutex<Option<(fc::Vm, bool)>>,
    /// Confirmed for this daemon's live handle; never inferred from an old record alone.
    identity_trusted: AtomicBool,
    /// The reason set before asking the guest to stop; `None` when it ends on its own.
    stop_req: Mutex<Option<String>>,
    /// Signalled on every state change: what `wait` and a stop wait on.
    changed: Notify,
    /// A use since the record was last written; read and written under `rec`'s lock.
    unsaved_use: AtomicBool,
    /// Commands running in it for a caller, exec sessions included (ADR 0029): in use, it does
    /// not go to sleep.
    in_flight: AtomicUsize,
    /// Its usage since the tick last took it (ADR 0017); locked after `rec`, never before.
    meter: Mutex<Meter>,
    /// Bytes through its endpoints, added by the ingress as they pass.
    traffic: Arc<Traffic>,
    /// Whether a connection to its address may be held, false from the revocation of its
    /// network membership until it is plugged in again. Each held connection subscribes, and
    /// the revocation waits for them (ADR 0196).
    connections: tokio::sync::watch::Sender<bool>,
    /// What its disks did, added from Firecracker's metrics (ADR 0030).
    disk_io: Arc<fc::DiskIo>,
    /// The host's event log: what an event about it goes to.
    events: Events,
    /// One mark per entry. Only an owned attachment authorizes revocation.
    egress_attachment: Mutex<egress::Attachment>,
    /// Held by each backup and deletion of its backups.
    backup_turn: Turn,
    /// While a stop that released the lock is under way: by when it has settled (ADR 0031).
    stop_deadline: Mutex<Option<tokio::time::Instant>>,
    /// What its probes found in the current run (ADR 0022); locked before `rec`, never after.
    probe: Mutex<probes::Run>,
    /// The task running its probes, while one runs.
    prober: Mutex<Option<tokio::task::AbortHandle>>,
    /// Out of the manager: its record deleted by its destroy, or never written (a create that
    /// failed). Every write of the record checks it under this lock, which the deletion holds.
    removed: Mutex<bool>,
    /// A gateway's loaded policy as read back from its current process (ADR 0143); cleared
    /// whenever a new process is booted for it.
    gateway_proof: Mutex<Option<gateway_policy::GatewayProof>>,
    gateway_isolating: AtomicBool,
}

impl Entry {
    fn new(rec: Record, events: Events) -> Arc<Self> {
        // A recovered acceptance needs its directory boundary re-established before
        // any recovery writer or lifecycle can replace the loaded record.
        let stopped_update_unsynced = !rec.stopped_updates.is_empty();
        Arc::new(Self {
            lock: Default::default(),
            rec: Mutex::new(rec),
            stopped_update_unsynced: AtomicBool::new(stopped_update_unsynced),
            resuspend_unsynced: AtomicBool::new(false),
            live: Mutex::new(None),
            memory_protection: Mutex::new(None),
            launch_pending: AtomicBool::new(false),
            boot_queued: AtomicBool::new(false),
            launch_unproven: AtomicBool::new(false),
            pending_adoption: Mutex::new(None),
            identity_trusted: AtomicBool::new(false),
            stop_req: Mutex::new(None),
            changed: Notify::new(),
            unsaved_use: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            meter: Mutex::new(Meter::new(Utc::now())),
            traffic: Arc::default(),
            connections: tokio::sync::watch::Sender::new(true),
            disk_io: Arc::default(),
            events,
            egress_attachment: Mutex::default(),
            backup_turn: Turn::default(),
            stop_deadline: Mutex::new(None),
            probe: Mutex::default(),
            prober: Mutex::new(None),
            removed: Mutex::new(false),
            gateway_proof: Mutex::new(None),
            gateway_isolating: AtomicBool::new(false),
        })
    }

    fn snapshot(&self) -> Record {
        self.rec.lock().unwrap().clone()
    }

    /// Its backup turn, then its lock: what anything that replaces a disk holds, in the
    /// order a backup takes them, so no backup sends a disk while it is replaced.
    async fn lock_with_turn(
        &self,
    ) -> (
        tokio::sync::OwnedMutexGuard<()>,
        tokio::sync::MutexGuard<'_, ()>,
    ) {
        let turn = self.backup_turn.clone().lock_owned().await;
        (turn, self.lock.lock().await)
    }

    /// Its lock for a start, with its backup turn when that start replaces a disk: a new
    /// image's root disk (ADR 0024), or a restore to finish (ADR 0031). Whether it will is
    /// read again under the lock: a change in between takes the turn on the next round.
    async fn lock_for_start(
        &self,
    ) -> (
        Option<tokio::sync::OwnedMutexGuard<()>>,
        tokio::sync::MutexGuard<'_, ()>,
    ) {
        let swaps = |r: Record| r.remakes_root() || r.restoring.is_some();
        loop {
            if swaps(self.snapshot()) {
                let (turn, guard) = self.lock_with_turn().await;
                return (Some(turn), guard);
            }
            let guard = self.lock.lock().await;
            if !swaps(self.snapshot()) {
                return (None, guard);
            }
        }
    }

    /// `lock_for_start` (with the turn always when `turn`, as a restore takes it), once a
    /// stop under way (the sleeper's, a caller's) has settled: a start, a wake or a restore
    /// arriving meanwhile goes on after it rather than failing on `stopping`. A stop that has
    /// not settled by the deadline it set is the caller's to refuse.
    async fn lock_once_stopped(
        &self,
        turn: bool,
    ) -> (
        Option<tokio::sync::OwnedMutexGuard<()>>,
        tokio::sync::MutexGuard<'_, ()>,
    ) {
        loop {
            let turns = match turn {
                true => {
                    let (t, g) = self.lock_with_turn().await;
                    (Some(t), g)
                }
                false => self.lock_for_start().await,
            };
            let deadline = *self.stop_deadline.lock().unwrap();
            let deadline = match deadline {
                Some(d) if self.snapshot().state == state::STOPPING => d,
                _ => return turns,
            };
            if tokio::time::Instant::now() > deadline {
                return turns;
            }
            // Registered before the lock goes: the settle that follows wakes it.
            let settled = self.changed.notified();
            tokio::pin!(settled);
            settled.as_mut().enable();
            drop(turns);
            let _ = tokio::time::timeout_at(deadline, settled).await;
        }
    }

    /// Its lock, once no stop is under way: a stop holds the lock to begin, then leaves it to
    /// the watcher, which settles the state under it once the guest has ended (ADR 0027's
    /// hand-over waits for that).
    async fn settled_lock(&self) -> tokio::sync::OwnedMutexGuard<()> {
        loop {
            let guard = self.lock.clone().lock_owned().await;
            if self.snapshot().state != state::STOPPING {
                return guard;
            }
            let settled = self.changed.notified();
            tokio::pin!(settled);
            settled.as_mut().enable();
            drop(guard);
            settled.await;
        }
    }

    /// Marks a use now. In memory only: the sleeper reads it here, and the record on disk
    /// catches up with the next write or the sleeper's tick, so a busy machine does not
    /// rewrite its record on every connection.
    fn touch(&self) {
        let mut r = self.rec.lock().unwrap();
        r.last_used_at = Some(Utc::now());
        self.unsaved_use.store(true, Relaxed);
    }

    /// The one place `state` is written: the time in the old state is accrued to the meter,
    /// `state_changed_at` follows it and whoever waits on the machine is woken. `f` edits the
    /// rest of the record under the same lock and says what happened: that event is logged
    /// and becomes the machine's version (ADR 0019).
    fn set_state(&self, state: &str, f: impl FnOnce(&mut Record) -> Option<Ev>) {
        self.set_state_when(state, |_| true, f);
    }

    /// Evaluate admission and commit the state under the same record lock. Activity
    /// fast paths take this lock too, without acquiring the lifecycle turn.
    fn set_state_when(
        &self,
        state: &str,
        admit: impl FnOnce(&Record) -> bool,
        f: impl FnOnce(&mut Record) -> Option<Ev>,
    ) -> bool {
        let (id, terminal, retired_tag) = {
            let mut r = self.rec.lock().unwrap();
            if !admit(&r) {
                return false;
            }
            if r.state != state {
                let now = Utc::now();
                let mut m = self.meter.lock().unwrap();
                m.advance(now, held(&r));
                if r.state == state::STARTING && state == state::RUNNING {
                    let took = now - r.state_changed_at;
                    m.boot_seconds = Some(took.num_microseconds().unwrap_or(0) as f64 / 1e6);
                }
                drop(m);
                r.state = state.into();
                r.state_changed_at = now;
            }
            if let Some(ev) = f(&mut r) {
                self.note_locked(&mut r, ev);
            }
            let retired_tag = r.egress_tag;
            if matches!(state, state::STOPPED | state::ERROR) {
                r.egress_tag = None;
                let mut attachment = self.egress_attachment.lock().unwrap();
                if matches!(*attachment, egress::Attachment::Restorable(_)) {
                    *attachment = egress::Attachment::None;
                }
            }
            (
                r.id.clone(),
                matches!(state, state::STOPPED | state::ERROR | state::DESTROYING),
                retired_tag,
            )
        };
        self.changed.notify_waiters();
        if terminal {
            self.events.clear_egress_machine(&id, retired_tag);
        }
        true
    }

    /// Resolves once the machine is no longer in `state`.
    async fn left(&self, state: &str) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.rec.lock().unwrap().state != state {
                return;
            }
            changed.await;
        }
    }

    /// Logs an event about the machine, which becomes its version. The caller writes the record.
    fn note(&self, ev: Ev) {
        let mut r = self.rec.lock().unwrap();
        self.note_locked(&mut r, ev);
    }

    /// A repeat folded with no seq (a use, a refusal: nothing changed) keeps the version.
    fn note_locked(&self, r: &mut Record, ev: Ev) {
        if let Some(seq) = self.events.emit(ev.of(&r.id, &r.namespace)) {
            r.version = seq;
        }
    }
}

/// An open exec session (ADR 0029): the command's connection to the init, which ends the
/// command when it closes, and the machine held in use.
pub struct Session {
    pub conn: Box<dyn guestc::Conn>,
    pub machine: String,
    pub in_use: InUse,
}

/// A machine in use while this lives: it does not go to sleep, and its last use is when this
/// began and when it ended.
pub struct InUse(Arc<Entry>);

impl InUse {
    fn new(e: Arc<Entry>) -> Self {
        e.in_flight.fetch_add(1, Relaxed);
        e.touch();
        Self(e)
    }
}

impl Drop for InUse {
    fn drop(&mut self) {
        self.0.touch();
        self.0.in_flight.fetch_sub(1, Relaxed);
    }
}

/// Counters since the daemon started, for /metrics.
#[derive(Default)]
pub struct Stats {
    pub copies: Mutex<metrics::copies::Copies>,
    pub warm: Mutex<metrics::warm::Operations>,
    pub boots: std::sync::atomic::AtomicU64,
    pub resumes: std::sync::atomic::AtomicU64,
    pub suspends: std::sync::atomic::AtomicU64,
    pub execs: std::sync::atomic::AtomicU64,
    pub starts_failed: std::sync::atomic::AtomicU64,
    pub backups: std::sync::atomic::AtomicU64,
    /// Idle VMM cgroup leaves removed, and refused, since the daemon started (ADR 0099).
    pub leaves_retired: std::sync::atomic::AtomicU64,
    pub leaves_retire_failed: std::sync::atomic::AtomicU64,
    /// The last pass's count; none until one could read the cgroups.
    pub leaves: Mutex<Option<leaves::Leaves>>,
    /// The machines whose leaf was refused at the last pass that looked at them.
    pub leaves_failing: Mutex<std::collections::HashSet<String>>,
    /// The host's cache of the guests' disks being dropped (ADR 0215).
    pub disk_cache: Arc<disk_cache::DiskCacheStats>,
}

struct Inner {
    observation_incarnation: String,
    stats: Stats,
    warm_lock: tokio::sync::RwLock<()>,
    host_health: Arc<crate::host_health::Monitor>,
    sandbox_create_lock: tokio::sync::RwLock<()>,
    /// Creates and lookups of one sandbox request, one at a time (`templates::sandbox::Turns`).
    sandbox_turns: templates::sandbox::Turns,
    warm_names: Mutex<HashMap<(String, String), String>>,
    assignments: Mutex<assignments::State>,
    // Validated operator configuration; requests may change only pool desired counts.
    warm_policy: Mutex<crate::config::WarmPolicy>,
    warm_sample: Mutex<Option<warm::Sample>>,
    warm_pool_cache: Mutex<Option<BTreeMap<String, warm::Pool>>>,
    #[cfg(test)]
    warm_probe_override: Mutex<Option<Option<warm::Sample>>>,
    verified_templates: Mutex<std::collections::HashSet<(String, String, String)>>,
    /// True while the startup hashing of the memory templates runs (templates.rs): until it
    /// ends, a template missing from `verified_templates` is unverified, not corrupt.
    template_verification: AtomicBool,
    template_flights: Mutex<HashMap<templates::TemplateKey, templates::TemplateFlight>>,
    #[cfg(test)]
    template_hashes: AtomicUsize,
    /// Set when the process starts to stop: the hashing ends at its next chunk (ADR 0157).
    template_verification_stop: AtomicBool,
    #[cfg(test)]
    template_verification_hold: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    cfg: Config,
    store: Store,
    idle_protection: Mutex<idle_protection::Protection>,
    execution_fence: Mutex<execution_fence::ExecutionFence>,
    zfs: Zfs,
    lineages: std::sync::Mutex<lineages::Lineages>,
    images: Builder,
    dns: Resolver,
    /// The host behind the manager: its VMM, the guests, its network. Mocks in tests.
    vmm: Arc<dyn fc::Vmm>,
    guest: Arc<dyn guestc::Guest>,
    net: Arc<dyn host::Net>,
    range: Range,
    egress: String,
    host_id: String,
    /// The address TCP endpoints are reported at, resolved once.
    advertise: String,
    machines: Mutex<HashMap<String, Arc<Entry>>>,
    stopped_moves: Mutex<stopped_moves::MoveReaders>,
    stopped_move_compute: Mutex<HashMap<String, api::Size>>,
    requests: Mutex<counted::Requests>,
    stopped_move_turns: Mutex<std::collections::HashSet<String>>,
    stopped_move_io: Arc<tokio::sync::Mutex<()>>,
    /// Destination slots reserved by moves before their record commits. Allocated under machines.
    address_holds: Mutex<std::collections::HashSet<(u32, u8)>>,
    launch_holds: Mutex<BTreeMap<String, launch_identity::LaunchIdentity>>,
    /// Why a stop of the daemon left a machine running, by machine (see `close`).
    left_at_close: Mutex<BTreeMap<String, String>>,
    namespaces: Mutex<HashMap<String, Namespace>>,
    endpoints: Mutex<HashMap<String, EndpointRec>>,
    endpoint_events: broadcast::Sender<(EndpointRec, bool)>,
    /// The egress policy the tables hold for each machine, with its namespace's gateway: what a
    /// stop takes out, even once the gateway machine it names is gone.
    policies: Mutex<HashMap<String, (Ipv4Addr, nft::Policy)>>,
    /// The never-recycled conntrack tags handed to starts (ADR 0161).
    egress_tags: Mutex<egress::Tags>,
    /// Completed egress detector windows and their sustain state.
    egress_observation: Mutex<egress::Observation>,
    /// Held while a namespace is looked up, given its subnet index and reserved, or renamed, see
    /// `ensure_namespace`. Never held over the bridge or the durable record.
    namespace_create: tokio::sync::Mutex<()>,
    /// The subnet index of each namespace being made, taken under `namespace_create` and kept
    /// until the namespace is in `namespaces` or its making failed.
    namespace_reserved: Mutex<HashMap<String, u32>>,
    /// One turn per namespace being made: a second create of it waits, then finds it made.
    namespace_turns: templates::sandbox::Turns,
    /// Readers admit machines or change namespaces; deletion owns the write guard through teardown.
    namespace_lifecycle: tokio::sync::RwLock<()>,
    /// One quota write at a time: its version is compared, the record written and the version
    /// returned under it, so two writers of one version never both succeed.
    quota_writes: tokio::sync::Mutex<()>,
    /// The namespaces whose last quota revision was published before its directory sync
    /// succeeded: they answer QuotaUnsynced until one does.
    quota_unsynced: Mutex<std::collections::HashSet<String>>,
    /// The two names of a rename whose records could not all be written: they answer
    /// QuotaUnsynced until the daemon restarts, which resolves which one holds the quota.
    /// Never cleared by a sync.
    rename_unresolved: Mutex<std::collections::HashSet<String>>,
    /// The backup store, the gate of scheduled backups, the holders (ADR 0023).
    backups: Backups,
    /// Boots run at once; see `boots_at_once`.
    boot_gate: tokio::sync::Semaphore,
    /// The gate's size, as the heartbeat reports it.
    boots_at_once: u32,
    /// Boots accepted and not yet out of the gate (`boot_queue`, ADR 0130).
    boot_queue: AtomicU32,
    /// The samples behind `Manager::cpu` (ADR 0216).
    cpu: Mutex<crate::host_cpu::Samples>,
    /// Probe executions run at once (ADR 0022).
    probe_gate: tokio::sync::Semaphore,
    /// When this daemon started: a probe that starts within its period of it spreads its
    /// first run (`probes::first_run`).
    began: tokio::time::Instant,
    /// Where in a period a spread first run lands, 0 to 1 (`probes::first_run`): random in
    /// production, a fixed sequence in tests.
    probe_spread: Box<dyn Fn() -> f64 + Send + Sync>,
    /// The hours of usage not closed yet.
    usage: Mutex<Ledger>,
    /// What happened on the host (ADR 0019).
    events: Events,
    /// The pool's space as the tick last read it, and the conditions it decided (ADR 0021).
    pool: Mutex<Option<crate::zfs::Pool>>,
    conditions: Mutex<Conditions>,
    memory_host: Mutex<Option<&'static str>>,
    /// Why startup recovery stopped short: the spawn gate stays closed, no machine is started,
    /// stopped or reconciled, and the host says so in its `memory_protection` condition.
    recovery_fault: Mutex<Option<&'static str>>,
    memory_condition: Mutex<Option<api::Condition>>,
    /// This daemon's start and what it did with what the previous one left (ADR 0027).
    started: Mutex<api::DaemonStart>,
}

#[derive(Clone)]
pub struct Manager {
    inner: Arc<Inner>,
}

/// What a create makes the machine's disks from (ADR 0048).
enum Make {
    /// Ownership is durable; the existing assigned binder owns all remaining publication.
    Assigned,
    /// Identical accepted sandbox request; never launch a second worker.
    Existing,
    /// Its image, pulled when the host has not seen it.
    Image,
    /// A fresh image root and a clone of a lineage generation, already reserved.
    Lineage,
    /// Snapshots of another machine's disks, taken now.
    Fork(Arc<Entry>, api::ForkSpec),
    /// A backup, and the key its streams are under.
    Restore(Box<api::Backup>, Option<String>),
}

/// A read the log refused as `gone` (ADR 0019), or what else went wrong.
pub fn gone(err: anyhow::Error) -> MError {
    match err.downcast::<events::Gone>() {
        Ok(g) => MError::Gone {
            oldest: g.oldest,
            message: g.message,
        },
        Err(err) => MError::Other(err),
    }
}

/// Runs a transition in a task of its own and waits for it: a client that hangs up drops
/// the wait, never the transition, so no machine is left half-moved.
pub async fn detached<T, F>(fut: F) -> Result<T, MError>
where
    T: Send + 'static,
    F: std::future::Future<Output = Result<T, MError>> + Send + 'static,
{
    match tokio::spawn(fut).await {
        Ok(r) => r,
        Err(err) => Err(MError::Other(anyhow!("transition task: {err}"))),
    }
}

/// Guarded execution coordinator. It is not part of the ordinary host HTTP dispatch path.
pub mod guarded_exec;
