//! A machine: its create request, its record, its endpoints, exec, files and logs.

use super::*;

/// Makes a machine: recorded at once in `creating`, its image pulled (when the host has not
/// seen it), its disks made and its start done in the background (ADR 0048).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CreateMachineRequest {
    /// Owns the machine and its network; any string, a team id for briq.
    #[serde(alias = "tenant")]
    pub namespace: String,
    /// A DNS label, unique in the namespace: `<name>.internal` resolves to the machine.
    pub name: String,
    #[serde(default)]
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmd: Option<Vec<String>>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub files: Vec<File>,
    /// Absent or all-zero: inherit a named memory template's or backup's size.
    /// An ordinary create still requires a valid size.
    #[serde(default)]
    pub size: Size,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<VolumeSpec>,
    #[serde(default)]
    pub ports: Vec<u16>,
    /// How long without use before the machine stops: "30m", "2h", "7d", or "never"/"".
    #[serde(default)]
    pub sleep: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart: Option<RestartPolicy>,
    /// Kept and returned as is (a briq id, a stack name); the labels `?label=` selects on.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    /// Through a fleet: a new namespace is placed on a host of this region, and a namespace's
    /// machines stay in its host's (ADR 0025). Empty: any region. A daemon ignores it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub region: String,
    /// The runtime class it runs under (ADR 0088); absent: `default`. A host serves the
    /// classes its configuration lists; a fork and a restore take their source's.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub runtime_class: String,
    /// Where its traffic may go; absent is `open` (a restore takes the backup's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<Egress>,
    /// Limits on its internet traffic, over the host's defaults (a restore takes the backup's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<EgressLimits>,
    /// Limits on each of its disks, over the host's defaults for its size (a restore takes
    /// the backup's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_limits: Option<DiskLimits>,
    /// Its backup schedule: absent is the host's default (none unless configured), `null` none.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub backup: Option<Option<BackupPolicy>>,
    /// Startup, readiness and liveness checks (ADR 0022); a restore takes the backup's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probes: Option<Probes>,
    /// Start right after creating (default true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<bool>,
    /// Make the disks from a snapshot of another machine, taken now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork: Option<ForkSpec>,
    /// Make the machine from a backup instead of an image: its disks as they were, its
    /// image, command, env, files, size and volume as the backed-up machine had them unless
    /// the request sets them. The backup may come from another host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore: Option<RestoreSpec>,
    /// Reviewed pre-main builder; never promotes an ordinary machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_build: Option<String>,
    /// Park and resume hooks of a `service-ready-v1` template build; refused without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone_hooks: Option<crate::guest::CloneHooks>,
    /// Operator-produced pristine sandbox seed; never a configured warm slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_seed: Option<SandboxSeed>,
    /// Daemon-internal, never on the wire: the loaded policy a namespace's gateway is made
    /// with (ADR 0143), set by `PUT /v1/namespaces/{id}/gateway` alone.
    #[serde(skip)]
    pub gateway_policy: Option<GatewayPolicyBinding>,
    /// The daemon's own: the generation a gateway put gave the gateway it makes (ADR 0180), so
    /// its first record carries it. Never read from or written to the wire.
    #[serde(skip)]
    pub gateway_generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxSeed {
    pub machine_id: String,
    pub snapshot: String,
    pub generation: String,
    pub request_id: String,
}

impl CreateMachineRequest {
    pub fn check_sandbox_seed(&self) -> Result<(), &'static str> {
        let Some(seed) = &self.sandbox_seed else {
            return Ok(());
        };
        if !super::valid_id(&seed.machine_id)
            || !super::valid_id(&seed.snapshot)
            || !super::valid_id(&seed.generation)
            || !valid_sandbox_request_id(&seed.request_id)
        {
            return Err("invalid sandbox seed selector or request id");
        }
        if self.fork.is_some()
            || self.restore.is_some()
            || self.template_build.is_some()
            || self.start != Some(true)
            || self
                .volume
                .as_ref()
                .is_some_and(|v| v.mount != "/work" || v.size_gb == 0)
        {
            return Err(
                "sandbox seed requires exclusive selection, start:true and no volume or a fresh /work volume",
            );
        }
        Ok(())
    }

    /// What it runs, as `SpecChange::check` reads it: the image when it names one.
    pub fn spec(&self) -> SpecChange {
        SpecChange {
            image: (!self.image.is_empty()).then(|| self.image.clone()),
            entrypoint: self.entrypoint.clone(),
            cmd: self.cmd.clone(),
            env: Some(self.env.clone()),
            files: Some(self.files.clone()),
            size: Some(self.size),
            ports: Some(self.ports.clone()),
            restart: self.restart.clone(),
            volume: self
                .volume
                .as_ref()
                .map(|v| VolumeSize { size_gb: v.size_gb }),
        }
    }
}

/// The source of a fork.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ForkSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistency: Option<CopyConsistencyRequest>,
    pub machine_id: String,
    /// "disk" (both disks, the default) or "config" (nothing: a fresh image).
    #[serde(default)]
    pub copy: String,
    /// A sealed named memory snapshot; strict restore, without cold fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    /// A disk fork of a machine bound to a gateway loaded policy, into a namespace whose own
    /// gateway carries the same rules (ADR 0176).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_proof: Option<Box<PolicyForkProof>>,
}

/// Last process exit: 255 when no guest report confirms it or the host forced termination.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Exit {
    pub code: i32,
    /// The guest's kernel killed the workload (the init's report).
    pub oom_killed: bool,
    /// The host's kernel killed the VMM over its cgroup's memory ceiling, and the init sent
    /// no report. Distinct from `oom_killed`, which is the guest's own word (ADR 0096).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub vmm_oom_killed: bool,
    pub at: DateTime<Utc>,
    pub restarting: bool,
}

/// Machine states.
pub mod state {
    /// Recorded, its spec checked, its name, address and (when it starts) memory taken: its
    /// image pulled and its disks made in the background, then started (ADR 0048).
    pub const CREATING: &str = "creating";
    pub const CREATED: &str = "created";
    pub const STARTING: &str = "starting";
    pub const RUNNING: &str = "running";
    /// Internal pool slot: identity configured, workload not started, VMM confirmed paused.
    pub const WARM: &str = "warm";
    pub const STOPPING: &str = "stopping";
    pub const STOPPED: &str = "stopped";
    pub const DESTROYING: &str = "destroying";
    pub const ERROR: &str = "error";
}

/// Why a machine is stopped.
pub mod stop {
    /// Asked through the API.
    pub const USER: &str = "user";
    /// The sleep window ran out.
    pub const IDLE: &str = "idle";
    /// Its process ended and the restart policy let it.
    pub const EXIT: &str = "exit";
    /// The daemon stopped it on its own: a shutdown, or a previous daemon's leftover found
    /// at start. Wakeable, like `idle`.
    pub const HOST: &str = "host";
}

/// The actual memory-restore and identity barrier reached by a named clone.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemoryOrigin {
    pub source_machine: String,
    pub snapshot: String,
    pub source_host: String,
    pub ram_marker: String,
    pub generation: String,
    pub stage: String,
    pub identity: Option<crate::guest::CloneIdentity>,
}

/// A machine as the API returns it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Machine {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_origin: Option<MemoryOrigin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_profile: Option<String>,
    pub id: String,
    #[serde(alias = "tenant")]
    pub namespace: String,
    pub name: String,
    pub image: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub image_digest: String,
    /// OCI config digest; image_digest names the requested manifest or index.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub image_config_digest: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stopped_reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<Exit>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// Why it is in `error`, the event that put it there: `pull_failed` or `create_failed`
    /// (its create, ADR 0048), `boot_failed`, `start_failed`. Empty for a record from before.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error_reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    pub hostname: String,
    pub machine_host: String,
    pub size: Size,
    /// The runtime class it runs under: `default`, or one the host's configuration names
    /// (ADR 0088). Fixed for its life.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub runtime_class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<VolumeSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_from: Option<VolumeFrom>,
    #[serde(default)]
    pub ports: Vec<u16>,
    pub sleep: String,
    pub restart: RestartPolicy,
    /// Restarts in a row by the restart policy.
    #[serde(default)]
    pub restarts: u32,
    /// When the restart policy starts it again, while it waits to (ADR 0022's backoff).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restarting_at: Option<DateTime<Utc>>,
    /// Running, and its probes say it serves: true without a startup or readiness probe.
    #[serde(default)]
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Probes::is_empty")]
    pub probes: Probes,
    /// The last result of each probe in the current run.
    #[serde(default, skip_serializing_if = "ProbesStatus::is_empty")]
    pub probes_status: ProbesStatus,
    #[serde(default)]
    pub egress: Egress,
    /// The limits in force: the machine's own values over the host's.
    #[serde(default)]
    pub limits: EgressLimits,
    #[serde(default)]
    pub egress_drops: EgressDrops,
    /// The limits on each of its disks in force: its own values over the host's for its size.
    #[serde(default, skip_serializing_if = "DiskLimits::is_empty")]
    pub disk_limits: DiskLimits,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    #[serde(default)]
    pub endpoints: Vec<Endpoint>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// When `state` last changed. `updated_at` moves on every write (a touch, a metadata
    /// change); this moves only with the state.
    pub state_changed_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<DateTime<Utc>>,
    /// When the machine stops if nothing uses it; absent when running with no window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sleeps_at: Option<DateTime<Utc>>,
    /// Stopped with a memory snapshot: the next start resumes where it was.
    #[serde(default)]
    pub suspended: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork: Option<ForkOrigin>,
    /// Made by a policy-bound disk fork (ADR 0176): its source and the source's binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_fork: Option<PolicyFork>,
    /// Its backup schedule (ADR 0023); absent: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_backup_at: Option<DateTime<Utc>>,
    /// When the daemon backs it up next, with a schedule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_backup_at: Option<DateTime<Utc>>,
    /// The seq of the last event about it (ADR 0019): what `If-Match` compares.
    #[serde(default)]
    pub version: u64,
    /// What a PATCH changes at its next start (ADR 0024).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Pending>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_since: Option<DateTime<Utc>>,
    /// The guest version of the init its root disk carries, as it said at the last boot (ADR
    /// 0027, 0101): a release at or after every gate the daemon checks; empty before its first boot,
    /// or from an init older than the report.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub init_version: String,
    /// What ran it at its last boot: Firecracker's version and the host kernel's release,
    /// `v1.17.0/6.8.0-45-generic`. A memory snapshot resumes only under the same (ADR 0027).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vmm_version: String,
    /// The briqyardd that runs it (set by the fleet).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
}

/// A way in from outside the namespace's network.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Endpoint {
    pub id: String,
    pub machine_id: String,
    /// Port inside the machine.
    pub port: u16,
    /// "tcp" or "http".
    pub protocol: String,
    /// The host port a TCP endpoint listens on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_port: Option<u16>,
    /// The HTTP endpoint's host name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    /// Where to connect: "<ip>:<host_port>" or "http://<host>".
    pub address: String,
    pub created_at: DateTime<Utc>,
}

/// Opens a port of a machine to the outside.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CreateEndpointRequest {
    pub port: u16,
    #[serde(default)]
    pub protocol: String,
    /// For http endpoints: the label before the domain; random when empty.
    #[serde(default)]
    pub host: String,
}

/// Runs a command inside a machine.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExecRequest {
    pub cmd: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub stdin: String,
    #[serde(default)]
    pub timeout_ms: u64,
    /// Wake a sleeping machine for the command (the default); `false` answers 409 when it is
    /// not running.
    #[serde(default = "default_true")]
    pub wake: bool,
}

fn default_true() -> bool {
    true
}

/// The command's output.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExecResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub timed_out: bool,
}

/// Writes a file into a running machine.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PutFileRequest {
    pub path: String,
    pub base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

/// A file read from a machine.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileResponse {
    pub path: String,
    pub base64: String,
}

/// Which of a console's lines a read returns (ADR 0115). Every line belongs to exactly one:
/// what the customer's program printed, or what the runtime printed about the machine (the
/// kernel, the guest's init, Firecracker and its jailer).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogView {
    #[default]
    App,
    Runtime,
}

impl std::str::FromStr for LogView {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "app" => Ok(Self::App),
            "runtime" => Ok(Self::Runtime),
            other => Err(format!("view must be app or runtime, not {other:?}")),
        }
    }
}

impl LogView {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Runtime => "runtime",
        }
    }
}

/// One line of the serial console.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogLine {
    pub ts: DateTime<Utc>,
    pub line: String,
}

/// A page of the console log (ADR 0116), oldest line first. `before` and `after` are cursors
/// to give back as `?before=` and `?after=`: opaque, covering every byte the page scanned.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogsResponse {
    pub lines: Vec<LogLine>,
    #[serde(default)]
    pub before: String,
    #[serde(default)]
    pub after: String,
    #[serde(default)]
    pub has_older: bool,
    #[serde(default)]
    pub has_newer: bool,
}
