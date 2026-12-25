//! briqyard is the CLI: it talks to a briqyardd or a briqyard-fleet over HTTP.

use anyhow::{anyhow, bail, Context, Result};
use briqyard_api as api;
use clap::{Args, Parser, Subcommand};
use std::collections::BTreeMap;
use std::io::Write;
use std::ops::ControlFlow;
use std::path::PathBuf;
use std::time::Duration;

mod client;
mod doctor;
mod helpers;
mod host_token;
mod run;
mod session;
mod tables;
mod warm;

use client::*;
use doctor::*;
use helpers::*;
use host_token::TokenCmd;
use run::*;
use tables::*;

#[derive(Parser)]
#[command(name = "briqyard", version = briqyard_version::VERSION, about = "Machines in Firecracker microVMs")]
struct Cli {
    /// The daemon or fleet to talk to.
    #[arg(
        long,
        env = "BRIQYARD_URL",
        default_value = "http://127.0.0.1:7420",
        global = true
    )]
    url: String,
    /// Bearer token.
    #[arg(long, env = "BRIQYARD_TOKEN", global = true, hide_env_values = true)]
    token: Option<String>,
    /// A daemon's API certificate (`tls_fingerprint` in its status, `briqyardd
    /// tls-fingerprint` on the host): trusted alone, no CA. Without it, an https URL is
    /// checked against the web PKI, as a fleet's is.
    #[arg(long, env = "BRIQYARD_TLS_FINGERPRINT", global = true, value_parser = fingerprint_arg)]
    tls_fingerprint: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Paused slots of an immutable qualified template (host-local).
    #[command(subcommand)]
    WarmPool(warm::WarmCmd),
    /// The host's status
    Status,
    /// Observe host-local warm-catalog maintenance eligibility (daemon only).
    WarmMaintenance,
    /// The API description
    Openapi,
    /// Machines
    #[command(subcommand, alias = "m")]
    Machine(Box<MachineCmd>),
    /// Host-local data-volume lineages
    #[command(subcommand)]
    Lineage(LineageCmd),
    /// Endpoints: ways in from outside
    #[command(subcommand, alias = "ep")]
    Endpoint(EndpointCmd),
    /// Namespaces: one private network each
    #[command(subcommand, alias = "tenant")]
    Namespace(NamespaceCmd),
    /// Images built on the host
    #[command(subcommand)]
    Image(ImageCmd),
    /// Hosts, when talking to a fleet
    #[command(subcommand)]
    Host(HostCmd),
    /// Backups in the store: delete one
    #[command(subcommand)]
    Backup(BackupCmd),
    /// Every backup of the host's machines, destroyed ones' included: briqyard backups [--namespace NAME] [--machine ID]
    Backups {
        #[arg(long, alias = "tenant")]
        namespace: Option<String>,
        #[arg(long)]
        machine: Option<String>,
    },
    /// What each machine used, per hour: briqyard usage --from 2026-10-20T14:00:00Z --to 2026-10-20T15:00:00Z
    Usage {
        /// The first hour, RFC 3339
        #[arg(long, value_parser = hour_arg)]
        from: chrono::DateTime<chrono::Utc>,
        /// The hour after the last (at most 31 days after --from)
        #[arg(long, value_parser = hour_arg)]
        to: chrono::DateTime<chrono::Utc>,
        #[arg(long, alias = "tenant")]
        namespace: Option<String>,
        /// Every field, as JSON
        #[arg(long)]
        json: bool,
    },
    /// What happened, oldest first: briqyard events [--namespace NAME] [--machine ID] [--reason A,B] [--host ID] [--since CURSOR] [--watch]
    Events {
        #[arg(long, alias = "tenant")]
        namespace: Option<String>,
        #[arg(long)]
        machine: Option<String>,
        /// Only these reasons, comma-separated
        #[arg(long)]
        reason: Option<String>,
        /// Through a fleet: that host's events, on its own cursor
        #[arg(long)]
        host: Option<String>,
        /// Read on from a previous read's cursor (printed at the end)
        #[arg(long)]
        since: Option<String>,
        /// Stay connected and print each new event
        #[arg(long)]
        watch: bool,
    },
    /// Running machines by CPU, over the daemon's last 15 s: briqyard top [--namespace NAME]
    Top {
        #[arg(long, alias = "tenant")]
        namespace: Option<String>,
        /// Every field, as JSON
        #[arg(long)]
        json: bool,
    },
    /// Check this machine as a briqyard host: KVM, ZFS, nftables, Firecracker, the kernel
    Doctor,
}

#[derive(Subcommand)]
enum LineageCmd {
    /// List lineages on every host.
    Ls {
        #[arg(long)]
        team: Option<String>,
    },
    /// Delete a lineage on its host.
    Rm {
        id: String,
        #[arg(long)]
        host: String,
    },
}

#[derive(Subcommand)]
enum MachineCmd {
    /// List machines: briqyard machine ls [--namespace NAME] [-l app=web] [-l tier]
    Ls {
        #[arg(long, alias = "tenant")]
        namespace: Option<String>,
        /// A label selector, repeatable, all ANDed: KEY=VALUE or KEY (has it)
        #[arg(short = 'l', long = "label")]
        labels: Vec<String>,
    },
    /// Create and start a machine
    Run(Box<RunArgs>),
    /// Show a machine
    Get {
        id: String,
    },
    /// A machine as a person reads it, with its last 20 events
    Describe {
        id: String,
    },
    Start {
        id: String,
    },
    /// Stop; with --suspend, keep a memory snapshot so the next start resumes
    Stop {
        #[arg(long)]
        suspend: bool,
        id: String,
    },
    /// Stop and start again: what `set` left pending applies now
    Restart {
        id: String,
    },
    Wake {
        id: String,
    },
    Touch {
        id: String,
    },
    /// Wait until ready (its probes pass), or until running with --for running
    Wait {
        #[arg(long = "for", default_value = "ready", value_parser = ["ready", "running"])]
        until: String,
        id: String,
    },
    /// Destroy a machine and its disks
    #[command(alias = "destroy")]
    Rm {
        id: String,
        /// Publish this machine's data volume as the lineage's new head.
        #[arg(long)]
        publish: Option<String>,
    },
    /// Run a command inside: briqyard machine exec [-it] ID -- cmd... (wakes a sleeping machine)
    Exec {
        /// Fail when the machine is not running instead of waking it
        #[arg(long)]
        no_wake: bool,
        /// The command's deadline: 5m by default, none for a session (-i, -t)
        #[arg(long)]
        timeout: Option<humantime::Duration>,
        /// A session: stdin streamed to the command as it comes
        #[arg(short, long)]
        interactive: bool,
        /// A session on a terminal: the local one raw, its size followed
        #[arg(short, long)]
        tty: bool,
        id: String,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// The serial console; with -f, stay connected and print each new line
    Logs {
        /// With -f, the cursor to follow from
        #[arg(long, requires = "follow")]
        since: Option<String>,
        /// Lines per page, 1 to 1000 (200 by default); the newest ones unless --before or --after
        #[arg(long, conflicts_with = "follow")]
        limit: Option<usize>,
        /// The page ending at this cursor, from a previous page
        #[arg(long, conflicts_with_all = ["after", "follow"])]
        before: Option<String>,
        /// The page starting at this cursor, from a previous page
        #[arg(long, conflicts_with = "follow")]
        after: Option<String>,
        #[arg(short, long)]
        follow: bool,
        /// app: what the program printed; runtime: what the runtime printed about the machine
        #[arg(long, default_value = "app")]
        view: briqyard_api::LogView,
        id: String,
    },
    /// A new machine from a snapshot of this one, taken now: briqyard machine fork ID [--name N] [--namespace T]
    Fork {
        /// Sealed named memory template (init-ready-v1 or service-ready-v1)
        #[arg(long)]
        snapshot: Option<String>,
        #[arg(long)]
        name: Option<String>,
        /// The namespace the copy joins: this machine's by default (made when it does not exist)
        #[arg(long)]
        namespace: Option<String>,
        /// A disk fork of a policy-bound machine (ADR 0176): a JSON file with the proof (the
        /// canonical hosts, the source's and the target's identities); needs --policy-digest
        #[arg(long, requires = "policy_digest")]
        policy_proof: Option<String>,
        /// With --policy-proof: the target's binding, sha256:HEX, which its namespace's gateway carries
        #[arg(long, requires = "policy_proof")]
        policy_digest: Option<String>,
        id: String,
    },
    /// Put the machine in another namespace: briqyard machine move ID --namespace T. Alone in its
    /// namespace and into a new one: the namespace is renamed, nothing restarts. Into one that
    /// exists: the machine restarts on its network, with a new address. Through a fleet, into
    /// a namespace on another host: refused (not supported yet)
    Move {
        #[arg(long)]
        namespace: String,
        id: String,
    },
    /// Write a local file into the machine
    Put {
        id: String,
        local: String,
        guest_path: String,
    },
    /// Read a file from the machine to stdout
    GetFile {
        id: String,
        guest_path: String,
    },
    /// Snapshots of both disks, kept on the host
    #[command(subcommand)]
    Snapshot(SnapshotCmd),
    /// CPU, memory and disk the machine uses now
    Stats {
        id: String,
    },
    /// Send the machine's disks to the backup store (whole, then what changed)
    Backup {
        id: String,
    },
    /// The backups of a machine id in the store, oldest first
    Backups {
        id: String,
    },
    /// A new machine from a backup: briqyard machine restore --from MACHINE_ID [--backup ID] --namespace T --name N
    Restore {
        #[arg(long)]
        from: String,
        #[arg(long, default_value = "latest")]
        backup: String,
        #[arg(long, alias = "tenant")]
        namespace: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "")]
        sleep: String,
    },
    /// Change what it runs, at its next start (restart to apply now): briqyard machine set ID --image python:3.13-alpine -e V=2 -- cmd...; --volume-gb grows the volume
    Set(Box<SetArgs>),
    /// Change the backup schedule: briqyard machine set-backup ID --every 6h --keep 4, or --off
    SetBackup {
        id: String,
        #[arg(long, requires = "keep", conflicts_with = "off")]
        every: Option<String>,
        #[arg(long, requires = "every")]
        keep: Option<u32>,
        /// No schedule; the backups made stay
        #[arg(long, required_unless_present = "every")]
        off: bool,
    },
    /// Change the sleep window: briqyard machine set-sleep ID 30m|never
    SetSleep {
        id: String,
        #[arg(value_parser = sleep_arg)]
        sleep: String,
    },
    /// Change where its traffic may go, at once: briqyard machine set-egress ID open|none|via:MACHINE_ID|via:gateway[+siblings]
    SetEgress {
        id: String,
        #[arg(value_parser = egress_arg)]
        egress: api::Egress,
    },
    /// Change the limits it names on its internet traffic, at once: briqyard machine set-limits ID --conn-per-min 0
    SetLimits {
        id: String,
        #[command(flatten)]
        limits: LimitArgs,
    },
    /// Change the limits it names on each of its disks, at once: briqyard machine set-disk-limits ID --disk-bw 8
    SetDiskLimits {
        id: String,
        #[command(flatten)]
        limits: DiskArgs,
    },
}

/// Limits on a machine's internet traffic; each one left out is the machine's (on a run, the
/// host's).
#[derive(Args)]
struct LimitArgs {
    /// A destination port refused, TCP and UDP, repeatable (the host's default: 25)
    #[arg(long = "block-port")]
    block_ports: Vec<u16>,
    /// New connections a minute; 0: no limit
    #[arg(long)]
    conn_per_min: Option<u32>,
    /// Mbit/s, in and out together; 0: no limit
    #[arg(long)]
    bandwidth: Option<u32>,
}

impl LimitArgs {
    /// The request's `limits`, checked as the daemon checks them; none when nothing is named.
    fn request(&self) -> Result<Option<api::EgressLimits>> {
        let l = api::EgressLimits {
            blocked_ports: (!self.block_ports.is_empty()).then(|| self.block_ports.clone()),
            new_connections_per_minute: self.conn_per_min,
            bandwidth_mbit: self.bandwidth,
        };
        if let Err(e) = l.check() {
            bail!("limits.{e}");
        }
        Ok((l != api::EgressLimits::default()).then_some(l))
    }
}

/// Limits on each of a machine's disks (the root disk and the volume); each one left out is
/// the machine's (on a run, the host's for its size).
#[derive(Args)]
struct DiskArgs {
    /// MB a second, reads and writes together; 0: no limit
    #[arg(long)]
    disk_bw: Option<u32>,
    /// Requests a second; 0: no limit
    #[arg(long)]
    disk_iops: Option<u32>,
    /// Seconds at the rates let through at full speed once, after a start or a change
    #[arg(long)]
    disk_burst: Option<u32>,
}

impl DiskArgs {
    /// The request's `disk_limits`, checked as the daemon checks them; none when nothing is
    /// named.
    fn request(&self) -> Result<Option<api::DiskLimits>> {
        let l = api::DiskLimits {
            bandwidth_mb: self.disk_bw,
            iops: self.disk_iops,
            burst_sec: self.disk_burst,
        };
        if let Err(e) = l.check() {
            bail!("disk_limits.{e}");
        }
        Ok((l != api::DiskLimits::default()).then_some(l))
    }
}

#[derive(Args)]
struct RunArgs {
    /// Template builder: init-ready-v1 (the pinned public recipe, 256 MB) or service-ready-v1
    /// (a running service with --clone-park and --clone-resume)
    #[arg(long, value_parser = ["init-ready-v1", "service-ready-v1"])]
    template_build: Option<String>,
    /// service-ready-v1: the park hook, an argv run before the seal; repeat for each argument
    #[arg(long = "clone-park", value_name = "ARG", requires = "clone_resume")]
    clone_park: Vec<String>,
    /// service-ready-v1: the resume hook, an argv run in each clone before its workload thaws
    #[arg(long = "clone-resume", value_name = "ARG", requires = "clone_park")]
    clone_resume: Vec<String>,
    /// service-ready-v1: seconds the park hook may run
    #[arg(long, default_value_t = 30)]
    clone_park_timeout: u32,
    /// service-ready-v1: seconds the resume hook may run
    #[arg(long, default_value_t = 30)]
    clone_resume_timeout: u32,
    #[arg(long)]
    image: String,
    /// A DNS label; made from the image when absent
    #[arg(long)]
    name: Option<String>,
    #[arg(long, alias = "tenant", default_value = "default")]
    namespace: String,
    /// Through a fleet: place a new namespace on a host of this region
    #[arg(long, default_value = "")]
    region: String,
    /// The runtime class it runs under: `default`, or one the host serves (`nested` has /dev/kvm)
    #[arg(long, default_value = "")]
    runtime_class: String,
    /// K=V, repeatable: its metadata, what `machine ls -l` selects on
    #[arg(short = 'l', long = "label")]
    labels: Vec<String>,
    #[arg(long, default_value_t = 1)]
    vcpus: u32,
    /// CPU reserved in millicores (placement and weight; idle CPU above it is usable); omitted
    /// is 1000 per guest vCPU
    #[arg(long)]
    cpu_millis: Option<u32>,
    /// Memory in MB
    #[arg(long, default_value_t = 512)]
    memory: u32,
    /// Sleep window: 30m, 2h, never
    #[arg(long, default_value = "", value_parser = sleep_arg)]
    sleep: String,
    /// Where its traffic may go: open (default), none (its namespace only), via:MACHINE_ID, via:gateway (the namespace's)
    #[arg(long, value_parser = egress_arg)]
    egress: Option<api::Egress>,
    #[command(flatten)]
    limits: LimitArgs,
    #[command(flatten)]
    disk: DiskArgs,
    #[command(flatten)]
    backup: BackupArgs,
    /// Checked before readiness and liveness run; failing, the boot fails: http:PORT[/PATH], tcp:PORT, exec:CMD ARGS
    #[arg(long, value_parser = probe_arg)]
    startup: Option<api::Probe>,
    /// Decides `ready`, which the ingress and `wait` follow: http:PORT[/PATH], tcp:PORT, exec:CMD ARGS
    #[arg(long, value_parser = probe_arg)]
    readiness: Option<api::Probe>,
    /// Failing, the machine is restarted under its restart policy: http:PORT[/PATH], tcp:PORT, exec:CMD ARGS
    #[arg(long, value_parser = probe_arg)]
    liveness: Option<api::Probe>,
    /// Data volume, SIZE:MOUNT (10G:/data)
    #[arg(long)]
    volume: Option<String>,
    /// K=V, repeatable
    #[arg(long = "env", short = 'e')]
    envs: Vec<String>,
    /// A port the image listens on, repeatable
    #[arg(long = "port", short = 'p')]
    ports: Vec<u16>,
    /// /guest/path=local/path, repeatable
    #[arg(long = "file")]
    files: Vec<String>,
    /// Entrypoint argv, repeatable
    #[arg(long = "entrypoint")]
    entrypoint: Vec<String>,
    #[arg(long)]
    no_start: bool,
    /// Answer once the machine is recorded (`creating`), without waiting for its image and boot
    #[arg(long)]
    detach: bool,
    /// The command, after --
    #[arg(last = true)]
    cmd: Vec<String>,
}

/// What `machine set` changes; each one left out stays as it is.
#[derive(Args)]
struct SetArgs {
    id: String,
    #[arg(long)]
    image: Option<String>,
    #[arg(long)]
    vcpus: Option<u32>,
    #[arg(long)]
    cpu_millis: Option<u32>,
    /// Memory in MB
    #[arg(long)]
    memory: Option<u32>,
    /// K=V, repeatable: the whole env, what it had replaced
    #[arg(long = "env", short = 'e')]
    envs: Vec<String>,
    /// /guest/path=local/path, repeatable: all the boot files, what it had replaced
    #[arg(long = "file")]
    files: Vec<String>,
    /// A port the image listens on, repeatable: all of them
    #[arg(long = "port", short = 'p')]
    ports: Vec<u16>,
    /// Entrypoint argv, repeatable
    #[arg(long = "entrypoint")]
    entrypoint: Vec<String>,
    /// no, always, on-failure or on-failure:MAX_RETRIES
    #[arg(long, value_parser = restart_arg)]
    restart: Option<api::RestartPolicy>,
    /// A larger volume, in GB: its disk at once, its filesystem at the next start
    #[arg(long)]
    volume_gb: Option<u32>,
    /// The command, after --
    #[arg(last = true)]
    cmd: Vec<String>,
}

impl SetArgs {
    /// The PATCH, checked as the daemon checks it. `size_now` fills the half of the size the
    /// flags leave out.
    fn request(&self, size_now: Option<api::Size>) -> Result<api::UpdateMachineRequest> {
        let size = if self.vcpus.is_none() && self.memory.is_none() && self.cpu_millis.is_none() {
            None
        } else {
            let vcpus = self
                .vcpus
                .or(size_now.map(|s| s.vcpus))
                .ok_or_else(|| anyhow!("--vcpus or --memory alone needs the machine's size"))?;
            let memory_mb = self
                .memory
                .or(size_now.map(|s| s.memory_mb))
                .ok_or_else(|| anyhow!("--vcpus or --memory alone needs the machine's size"))?;
            Some(api::Size {
                vcpus,
                memory_mb,
                cpu_millis: self.cpu_millis.or(size_now.and_then(|s| s.cpu_millis)),
            })
        };
        let spec = api::SpecChange {
            image: self.image.clone(),
            entrypoint: (!self.entrypoint.is_empty()).then(|| self.entrypoint.clone()),
            cmd: (!self.cmd.is_empty()).then(|| self.cmd.clone()),
            env: (!self.envs.is_empty())
                .then(|| env_args(&self.envs))
                .transpose()?,
            files: (!self.files.is_empty())
                .then(|| file_args(&self.files))
                .transpose()?,
            size,
            ports: (!self.ports.is_empty()).then(|| self.ports.clone()),
            restart: self.restart.clone(),
            volume: self.volume_gb.map(|size_gb| api::VolumeSize { size_gb }),
        };
        if spec.is_empty() {
            bail!("name a change: --image, --vcpus, --memory, -e, --file, -p, --entrypoint, --restart, --volume-gb or a command after --");
        }
        if let Err(e) = spec.check() {
            bail!("{e}");
        }
        Ok(api::UpdateMachineRequest {
            spec,
            ..Default::default()
        })
    }
}

#[derive(Subcommand)]
enum BackupCmd {
    /// Delete a backup; --chain also the backups that continue from it
    Rm {
        machine: String,
        backup: String,
        #[arg(long)]
        chain: bool,
        /// The machine's namespace, for a destroyed machine's backup through a fleet
        #[arg(long, alias = "tenant")]
        namespace: Option<String>,
    },
}

/// A backup schedule on a run: both or neither, checked as the daemon checks them.
#[derive(Args)]
struct BackupArgs {
    /// Back it up this often: 6h, 1d (at least 1h)
    #[arg(long, requires = "backup_keep")]
    backup_every: Option<String>,
    /// Backups kept, with what they continue from
    #[arg(long, requires = "backup_every")]
    backup_keep: Option<u32>,
    /// No schedule, whatever the host's default
    #[arg(long, conflicts_with = "backup_every")]
    no_backup: bool,
}

impl BackupArgs {
    /// The request's `backup`: absent for the host's default.
    fn request(&self) -> Result<Option<Option<api::BackupPolicy>>> {
        if self.no_backup {
            return Ok(Some(None));
        }
        policy(self.backup_every.as_deref(), self.backup_keep)
    }
}

/// `--every` and `--keep` as a policy, checked here before the request leaves.
fn policy(every: Option<&str>, keep: Option<u32>) -> Result<Option<Option<api::BackupPolicy>>> {
    let (Some(every), Some(keep)) = (every, keep) else {
        return Ok(None);
    };
    let p = api::BackupPolicy {
        every: every.to_string(),
        keep,
    };
    if let Err(e) = p.check() {
        bail!("backup.{e}");
    }
    Ok(Some(Some(p)))
}

#[derive(Subcommand)]
enum SnapshotCmd {
    /// Snapshot both disks now; --memory keeps a running machine's memory too
    Create {
        /// A name to find it by again (before-migration)
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        memory: bool,
        /// Seal a reviewed builder: a pre-main one, or a service-ready-v1 service (parked, then stopped)
        #[arg(long, requires = "memory")]
        template: bool,
        id: String,
    },
    /// List a machine's snapshots
    Ls { id: String },
    /// Inspect one exact sealed sandbox recipe on its daemon, without reserving a clone
    SandboxRecipe { id: String, snap: String },
    /// Take the disks back to a snapshot (an id or a name); a running machine boots again
    Restore { id: String, snap: String },
    /// Delete a snapshot (an id or a name)
    Rm { id: String, snap: String },
}

#[derive(Subcommand)]
enum EndpointCmd {
    /// Open a machine's port: briqyard endpoint add ID PORT
    Add {
        /// An HTTP endpoint on the shared listener
        #[arg(long)]
        http: bool,
        /// Host label for an HTTP endpoint
        #[arg(long)]
        host: Option<String>,
        id: String,
        port: u16,
    },
    Ls,
    Rm {
        id: String,
    },
}

#[derive(Subcommand)]
enum NamespaceCmd {
    Ls,
    /// Show a namespace, its gateway included
    Get {
        id: String,
    },
    Rm {
        id: String,
    },
    /// The namespace's gateway: a machine the daemon runs while a machine sends via:gateway
    #[command(subcommand)]
    Gateway(GatewayCmd),
    /// Release a namespace from its host (fleet): its next machine is placed afresh
    Unpin {
        id: String,
    },
    /// Show the namespace's quota and use; with a limit, put the quota, exactly those limits:
    /// briqyard namespace quota T [--machines N] [--memory-mb N] [--vcpus N] [--disk-gb N]
    Quota {
        id: String,
        #[arg(long)]
        machines: Option<u32>,
        #[arg(long)]
        memory_mb: Option<u32>,
        #[arg(long)]
        vcpus: Option<u32>,
        #[arg(long)]
        disk_gb: Option<u32>,
        /// Through a fleet: where to place a namespace that has no host yet
        #[arg(long)]
        region: Option<String>,
        #[arg(long)]
        cpu_millis: Option<u32>,
        /// Put only if the quota is still at this version (`version` of a read): a moved one
        /// is refused with the quota as it is, a namespace that does not exist is not made
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        if_match: Option<u64>,
    },
}

#[derive(Subcommand)]
enum GatewayCmd {
    /// Make or replace it: briqyard namespace gateway set NAMESPACE --image I --port P [-e K=V] [--file /path=local] [--start] [-- cmd...]
    Set(Box<GatewaySetArgs>),
    /// Stop and remove it, once no machine runs through it
    Rm { namespace: String },
    /// Read back the loaded policy of its running gateway for a fresh challenge (64 lowercase hex digits)
    PolicyStatus {
        namespace: String,
        #[arg(long)]
        challenge: String,
    },
}

/// What `namespace gateway set` puts.
#[derive(Args)]
struct GatewaySetArgs {
    namespace: String,
    #[arg(long)]
    vcpus: Option<u32>,
    #[arg(long)]
    memory: Option<u32>,
    #[arg(long)]
    cpu_millis: Option<u32>,
    /// Through a fleet: where to place a namespace that has no host yet
    #[arg(long)]
    region: Option<String>,
    /// Start it now and wait for its port (a running one is left as is)
    #[arg(long)]
    start: bool,
    #[arg(long)]
    image: String,
    /// The port its program listens on
    #[arg(long)]
    port: u16,
    /// A start that needs it waits for this probe instead of its port: http:PORT[/PATH], tcp:PORT, exec:CMD ARGS
    #[arg(long, value_parser = probe_arg)]
    readiness: Option<api::Probe>,
    /// The loaded policy it enforces, as sha256:HEX; fixed for the gateway's life
    #[arg(long)]
    policy_digest: Option<String>,
    /// Through a fleet: a policy fork's gateway, placed on this machine's host only (ADR 0176)
    #[arg(long, requires = "policy_digest")]
    source_machine: Option<String>,
    /// K=V, repeatable
    #[arg(long = "env", short = 'e')]
    envs: Vec<String>,
    /// /guest/path=local/path, repeatable
    #[arg(long = "file")]
    files: Vec<String>,
    /// The command, after --
    #[arg(last = true)]
    cmd: Vec<String>,
}

#[derive(Subcommand)]
enum ImageCmd {
    Ls,
    /// Remove an image no machine uses
    Rm {
        key: String,
    },
}

#[derive(Subcommand)]
enum HostCmd {
    Ls,
    /// Add a server bought by hand; the fleet bootstraps it over SSH and pins its keys:
    /// briqyard host add 51.68.1.2 --address 10.42.0.11 --region gra
    Add {
        /// The server's SSH address (its public one)
        ssh: String,
        /// The API's IPv4 address, on the fleet's private network (its vRack address); default: the SSH address
        #[arg(long, default_value = "")]
        address: String,
        #[arg(long, default_value = "")]
        region: String,
        /// The host's id; default: h_ and the address
        #[arg(long, default_value = "")]
        id: String,
        /// Ports its public interface takes besides SSH, comma-separated (an edge's on it:
        /// 80,443,5432,...), or none; default: the fleet's public_tcp_ports
        #[arg(long)]
        public_tcp_ports: Option<String>,
        /// Keep this host out of ordinary placement until readmission with this operation ID
        #[arg(long, value_name = "ENROLLMENT_ID", value_parser = enrollment_id_arg)]
        initially_withdrawn: Option<String>,
    },
    /// Read the committed placement withdrawal for a host
    Enrollment {
        #[arg(value_parser = enrollment_host_id_arg)]
        id: String,
    },
    /// Clear the initial withdrawal after external qualification
    Readmit {
        #[arg(value_parser = enrollment_host_id_arg)]
        id: String,
        #[arg(long, value_parser = enrollment_id_arg)]
        enrollment_id: String,
    },
    /// Join tokens: a server joins on its own with one (curl <fleet>/install.sh | sh)
    Token {
        #[command(subcommand)]
        cmd: TokenCmd,
    },
    /// Place no new namespace on a host
    Drain {
        id: String,
    },
    /// Place new namespaces on a drained or retiring host again
    Undrain {
        id: String,
    },
    /// Install another release on a host, its machines running: drained, installed, back
    /// once its daemon heartbeats with the new version (ADR 0027)
    Upgrade {
        /// The host; with --all, every ready or draining host, one at a time
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        id: Option<String>,
        #[arg(long)]
        all: bool,
        /// A release URL, or a version of the project's releases (0.2.0)
        #[arg(long)]
        release: String,
        /// Serve a runtime class from this upgrade on (nested), besides the host's own; repeat
        /// for several. One host only: a class is chosen per host
        #[arg(long = "runtime-class", conflicts_with = "all")]
        runtime_classes: Vec<String>,
        /// Keep the host draining after success until external checks and host undrain
        #[arg(long)]
        stay_draining: bool,
        /// Refuse if the host is no longer ready when the upgrade takes ownership
        #[arg(long)]
        require_ready: bool,
    },
    /// Take no new namespace on a host and forget it once nothing runs on it (the server is yours
    /// to give back)
    Retire {
        id: String,
        /// Permanently retire a recently seen, already empty host ID
        #[arg(long)]
        permanent: bool,
    },
    /// Read a committed permanent retirement receipt without changing the fleet
    Retirement {
        id: String,
    },
    /// Declare a permanent host loss after supplying the exact stopped-move identities
    DeclareLost {
        id: String,
        /// A JSON file containing the complete exact MoveIdentity array
        #[arg(long, value_name = "FILE")]
        operations: PathBuf,
        /// Expected canonical TLS pin; empty only with --expected-enrollment-id
        #[arg(long, default_value = "")]
        expected_tls_fingerprint: String,
        /// Expected enrollment identity when the host was enrolled
        #[arg(long, value_parser = enrollment_id_arg)]
        expected_enrollment_id: Option<String>,
        /// Explicitly acknowledge permanent loss and the irreversible ownerless outcome
        #[arg(long, action = clap::ArgAction::SetTrue)]
        acknowledge_permanent_loss: bool,
    },
    /// Read a committed permanent host-loss receipt without changing the fleet
    LossReceipt {
        id: String,
    },
    /// Forget a host (its machines are not touched). A host with a pool key is refused unless
    /// --force: the key leaves the record, kept only for its backups (ADR 0035), and its pool is
    /// unreadable at its next restart
    Rm {
        id: String,
        #[arg(long)]
        force: bool,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let http = match http_client(cli.tls_fingerprint.as_deref()) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(1);
        }
    };
    let c = Client {
        base: cli.url.trim_end_matches('/').to_string(),
        token: cli.token.clone(),
        http,
    };
    if let Err(e) = run(&c, cli.cmd).await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests;

/// A test binary ends with its parent, and in bounded time (briqyard-testing).
#[cfg(test)]
#[ctor::ctor(unsafe)]
fn exit_with_parent() {
    briqyard_testing::exit_with_parent();
}
