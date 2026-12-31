//! The mock host: a stand-in VMM, guest and network, with its processes on record.

use super::*;
mod clone_recovery;
mod guest_protocol;
mod warm;

/// How the next boots go: what the guest does once its process is up.
#[derive(Clone, Debug)]
pub(super) enum Boots {
    /// The init answers ping after the delay.
    Ready(Duration),
    /// The init never answers.
    Silent,
    /// The init fails before the main process starts (a missing program), with its report
    /// and its reason ("" as from an init older than the field).
    Exits(i32, &'static str),
    /// The main process starts and exits at once, the machine gone before the init answers.
    Runs(i32),
    /// The VMM panics: a bug in a transition.
    Panics,
    /// A positive no-spawn failure, with no child whose death needs proof.
    RefusedLaunch,
    /// The factory lost its launch reply/identity while an owned child survives.
    UnsettledLaunch(&'static str),
}

/// A process the mock host runs: a pid, the console the manager reads, how its guest
/// answers, and the `exited` watch the manager waits on.
pub(super) struct Proc {
    pub(super) pid: u32,
    /// Captured at launch; a later host reboot must not rewrite old process evidence.
    pub(super) incarnation: fc::Incarnation,
    pub(super) id: String,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) vsock: PathBuf,
    pub(super) console: PathBuf,
    pub(super) boots: Boots,
    pub(super) boot_identity: Option<fc::BootIdentity>,
    pub(super) exited: tokio::sync::watch::Sender<bool>,
    /// The init's report, sent by `exit`; dropped when the process is `gone`, so the
    /// manager's wait on it ends.
    pub(super) exit: Option<tokio::sync::watch::Sender<Option<guest::ExitReport>>>,
    /// The cgroup evidence of a VMM killed over its memory ceiling, shared with its `Vm`.
    pub(super) vmm_oom: fc::VmmOom,
}

type Attachment = (String, String, Option<nft::Policy>);

/// What the mock gateway's helper does with one challenge: its output, how it exits, and the
/// signals a test uses to hold the answer while the world changes under it.
#[derive(Clone, Default)]
pub(super) struct PolicyReply {
    pub(super) stdout: Vec<u8>,
    pub(super) stderr: Vec<u8>,
    pub(super) code: i32,
    pub(super) timed_out: bool,
    /// Notified when the command is received.
    pub(super) arrived: Option<Arc<tokio::sync::Notify>>,
    /// The answer waits for this before it is sent.
    pub(super) wait: Option<Arc<tokio::sync::Notify>>,
}

pub(super) type PolicyHook = Arc<dyn Fn(&str, u32) -> PolicyReply + Send + Sync>;

#[derive(Clone, Copy)]
pub(super) enum CheckedKill {
    Exit,
    Refuse,
    CloseWithoutExit,
}

/// The host behind the manager, running nothing: a boot makes a `Proc` under a fresh
/// pid, the guest answers as `boots` says, TAPs are a set of names, and every call is
/// recorded, one line each, the way the fake `zfs` records its own. Cgroups and the
/// internet counters are values a test sets.
pub(super) struct Mock {
    pub(super) boots: Mutex<Boots>,
    pub(super) host_boot_id: Mutex<Option<String>>,
    pub(super) refuse_clone_exit: AtomicBool,
    /// How long a guest takes to stop once asked.
    pub(super) stops: Mutex<Duration>,
    pub(super) next_pid: std::sync::atomic::AtomicU32,
    pub(super) procs: Mutex<Vec<Proc>>,
    /// No factory-owned proof exists for these launches.
    pub(super) unproven_launches: Mutex<std::collections::HashSet<String>>,
    pub(super) taps: Mutex<std::collections::BTreeSet<String>>,
    pub(super) calls: Mutex<Vec<String>>,
    /// Policy calls fail, as an `nft` that refuses its input.
    pub(super) refuse_policies: AtomicBool,
    /// Refuses `activate_quarantined`.
    pub(super) refuse_activation: AtomicBool,
    /// Runs as `activate_quarantined` brings a TAP up, to read what the daemon holds then.
    pub(super) activation_probe: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    pub(super) refuse_clear: AtomicBool,
    pub(super) refuse_clear_ip: Mutex<Option<String>>,
    pub(super) refuse_count_ip: Mutex<Option<String>>,
    pub(super) pause_network: Mutex<Option<(&'static str, String)>>,
    pub(super) network_started: tokio::sync::Notify,
    pub(super) network_release: tokio::sync::Notify,
    /// Callers that reached the paused phase so far (`network_started` coalesces them).
    pub(super) network_arrived: std::sync::atomic::AtomicUsize,
    pub(super) cleared_ips: Mutex<Vec<String>>,
    pub(super) attachments: Mutex<HashMap<String, Attachment>>,
    /// Who each machine's TAP was made for, as the last quarantine or attach said.
    pub(super) tap_owners: Mutex<HashMap<String, Option<netw::TapOwner>>>,
    pub(super) egress_counters: Mutex<BTreeMap<u32, (u64, u64)>>,
    pub(super) refuse_detach: AtomicBool,
    /// No guest port accepts: `wait_port` answers only at its deadline.
    pub(super) silent_ports: AtomicBool,
    /// Each machine's cgroup; none without an entry.
    orphans: Mutex<std::collections::HashSet<String>>,
    pub(super) cgroups: Mutex<HashMap<String, fc::CgroupUse>>,
    /// The counted addresses and their counters.
    pub(super) counted: Mutex<BTreeMap<String, nft::Counters>>,
    /// `uncount` fails, as an `nft` that refuses its input.
    pub(super) refuse_uncount: AtomicBool,
    pub(super) refuse_count: AtomicBool,
    pub(super) refuse_retirement: AtomicBool,
    /// Machines whose leaf is refused whatever `refuse_retirement` says.
    pub(super) refuse_retirement_of: Mutex<std::collections::HashSet<String>>,
    pub(super) spawning_open: AtomicBool,
    pub(super) recovery_initialized: AtomicBool,
    pub(super) refuse_recovery: AtomicBool,
    pub(super) refuse_final_meter: AtomicBool,
    /// What an exec of a command (its argv joined by spaces) exits with; 0 when absent.
    pub(super) exec_codes: Mutex<HashMap<String, i32>>,
    /// How long an exec takes, and how many run at once now and at most.
    pub(super) exec_takes: Mutex<Duration>,
    pub(super) execs_now: Arc<std::sync::atomic::AtomicUsize>,
    pub(super) execs_most: std::sync::atomic::AtomicUsize,
    /// What a gateway's loaded-policy helper answers a challenge (ADR 0143); none: the image has
    /// no such helper and the command fails as a missing program does.
    pub(super) policy_reply: Mutex<Option<PolicyHook>>,
    /// The gateway addresses whose bridge gate is closed.
    pub(super) gates: Mutex<std::collections::BTreeSet<String>>,
    pub(super) refuse_gate: AtomicBool,
    pub(super) refuse_open_gate: AtomicBool,
    pub(super) refuse_close_gate: AtomicBool,
    pub(super) checked_kill: Mutex<CheckedKill>,
    /// The ports of an address a TCP probe finds closed; every other one accepts.
    pub(super) closed: Mutex<std::collections::HashSet<(Ipv4Addr, u16)>>,
    /// When each TCP probe and exec began, on the runtime's clock.
    pub(super) probed: Mutex<Vec<(String, tokio::time::Instant)>>,
    /// What an HTTP probe of an address and port answers; 200 when absent.
    pub(super) http_codes: Mutex<HashMap<(Ipv4Addr, u16), u16>>,
    /// The size each machine last booted with, as Firecracker is given it.
    pub(super) booted: Mutex<HashMap<String, api::Size>>,
    pub(super) memory_policy: Mutex<Option<fc::MemoryProtection>>,
    /// The ceilings each machine's VMM was last checked against.
    pub(super) ceilings_seen: Mutex<HashMap<String, (u32, Vec<u32>)>>,
    /// The last boot of each machine, as the manager asked for it.
    pub(super) boots_seen: Mutex<HashMap<String, fc::Boot>>,
    /// What the VMM says it is (ADR 0027): another value is an upgraded Firecracker.
    pub(super) vmm_version: Mutex<String>,
    /// The version the guests' inits answer with.
    pub(super) init_version: Mutex<String>,
    pub(super) file_stream_v1: AtomicBool,
    pub(super) exec_stream_v1: AtomicBool,
    pub(super) exec_renewable_v1: AtomicBool,
    pub(super) paused: Mutex<std::collections::HashSet<u32>>,
    pub(super) clone_status: Mutex<HashMap<PathBuf, guest::CloneStatus>>,
    pub(super) adoption_profile: Mutex<Option<String>>,
    pub(in crate::machine) destination_requests: Mutex<HashMap<PathBuf, guest::DestinationBind>>,
    pub(in crate::machine) destination_bad_ack: AtomicBool,
    pub(in crate::machine) destination_refuse: AtomicBool,
    pub(in crate::machine) fs_thaws: Arc<std::sync::atomic::AtomicU32>,
    pub(in crate::machine) fs_freeze_fault: std::sync::atomic::AtomicU32,
    pub(in crate::machine) fs_sync_fault: std::sync::atomic::AtomicU32,
    /// 1: the park hook fails; 2: an established socket; 3: the resume hook fails.
    pub(in crate::machine) service_fault: std::sync::atomic::AtomicU32,
    /// The init is older than a ping's wall clock.
    pub(in crate::machine) init_without_clock: std::sync::atomic::AtomicBool,
    pub(in crate::machine) assigned_resume_loss: AtomicBool,
    pub(in crate::machine) assigned_resume_hang: AtomicBool,
    pub(in crate::machine) assigned_resume_credentials: AtomicBool,
    pub(in crate::machine) destination_ack_loss: AtomicBool,
    pub(in crate::machine) run_fault: std::sync::atomic::AtomicU32,
    pub(in crate::machine) run_proofs: Mutex<HashMap<PathBuf, guest::AssignedRunProof>>,
    pub(super) init_digests: Mutex<HashMap<PathBuf, String>>,
    /// The limits each machine's disks have now: given at boot, changed live, and
    /// whether the volume was given them too.
    pub(super) disks: Mutex<HashMap<String, (fc::DiskRate, bool)>>,
    /// The devices each machine last booted on: its root disk, its volume.
    pub(super) roots: Mutex<HashMap<String, (PathBuf, Option<PathBuf>)>>,
    /// A live change of disk limits fails, as a Firecracker that refuses the PATCH.
    pub(super) refuse_disk_rate: AtomicBool,
    pub(super) refuse_balloon_stats: AtomicBool,
    pub(super) pause_bridge_delete: AtomicBool,
    /// Bridges that `ensure_bridge` refuses, by name.
    pub(super) refuse_bridge: Mutex<Vec<String>>,
    pub(super) bridge_inventory: Mutex<std::collections::HashSet<u32>>,
    pub(super) refuse_bridge_inventory: AtomicBool,
    pub(super) bridge_delete_started: tokio::sync::Notify,
    pub(super) bridge_delete_release: tokio::sync::Notify,
}

impl Mock {
    async fn wait_network(&self, operation: &str, ip: &str) {
        let paused = self
            .pause_network
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|(op, address)| *op == operation && (address == "*" || address == ip));
        if paused {
            self.network_arrived.fetch_add(1, Relaxed);
            self.network_started.notify_one();
            self.network_release.notified().await;
        }
    }

    pub(in crate::machine) fn new() -> Arc<Self> {
        Arc::new(Self {
            boots: Mutex::new(Boots::Ready(Duration::ZERO)),
            host_boot_id: Mutex::new(Some("11111111-1111-4111-8111-111111111111".into())),
            refuse_clone_exit: AtomicBool::new(false),
            stops: Mutex::new(Duration::ZERO),
            next_pid: std::sync::atomic::AtomicU32::new(1000),
            procs: Mutex::new(Vec::new()),
            unproven_launches: Default::default(),
            taps: Mutex::new(Default::default()),
            calls: Mutex::new(Vec::new()),
            refuse_policies: AtomicBool::new(false),
            refuse_activation: AtomicBool::new(false),
            activation_probe: Mutex::new(None),
            refuse_clear: AtomicBool::new(false),
            refuse_clear_ip: Mutex::new(None),
            refuse_count_ip: Mutex::new(None),
            pause_network: Mutex::new(None),
            network_started: tokio::sync::Notify::new(),
            network_release: tokio::sync::Notify::new(),
            network_arrived: std::sync::atomic::AtomicUsize::new(0),
            cleared_ips: Mutex::new(Vec::new()),
            attachments: Mutex::new(HashMap::new()),
            tap_owners: Mutex::new(HashMap::new()),
            egress_counters: Default::default(),
            refuse_detach: AtomicBool::new(false),
            silent_ports: AtomicBool::new(false),
            orphans: Default::default(),
            cgroups: Mutex::new(HashMap::new()),
            counted: Mutex::new(BTreeMap::new()),
            refuse_uncount: AtomicBool::new(false),
            refuse_count: AtomicBool::new(false),
            refuse_retirement: AtomicBool::new(false),
            refuse_retirement_of: Mutex::new(Default::default()),
            spawning_open: AtomicBool::new(true),
            recovery_initialized: AtomicBool::new(false),
            refuse_recovery: AtomicBool::new(false),
            refuse_final_meter: AtomicBool::new(false),
            exec_codes: Mutex::new(HashMap::new()),
            exec_takes: Mutex::new(Duration::ZERO),
            execs_now: Default::default(),
            execs_most: Default::default(),
            policy_reply: Mutex::new(None),
            gates: Mutex::new(Default::default()),
            refuse_gate: AtomicBool::new(false),
            refuse_open_gate: AtomicBool::new(false),
            refuse_close_gate: AtomicBool::new(false),
            checked_kill: Mutex::new(CheckedKill::Exit),
            closed: Mutex::new(Default::default()),
            probed: Mutex::new(Vec::new()),
            http_codes: Mutex::new(HashMap::new()),
            booted: Mutex::new(HashMap::new()),
            memory_policy: Mutex::new(None),
            ceilings_seen: Default::default(),
            boots_seen: Mutex::new(HashMap::new()),
            vmm_version: Mutex::new("v1.17.0/test".into()),
            init_version: Mutex::new("0.1.0+init".into()),
            file_stream_v1: AtomicBool::new(false),
            exec_stream_v1: AtomicBool::new(false),
            exec_renewable_v1: AtomicBool::new(false),
            paused: Mutex::new(std::collections::HashSet::new()),
            clone_status: Mutex::new(HashMap::new()),
            adoption_profile: Mutex::new(None),
            destination_requests: Mutex::new(HashMap::new()),
            destination_bad_ack: AtomicBool::new(false),
            destination_refuse: AtomicBool::new(false),
            fs_thaws: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            fs_freeze_fault: std::sync::atomic::AtomicU32::new(0),
            fs_sync_fault: std::sync::atomic::AtomicU32::new(0),
            service_fault: std::sync::atomic::AtomicU32::new(0),
            init_without_clock: std::sync::atomic::AtomicBool::new(false),
            assigned_resume_loss: AtomicBool::new(false),
            assigned_resume_hang: AtomicBool::new(false),
            assigned_resume_credentials: AtomicBool::new(false),
            destination_ack_loss: AtomicBool::new(false),
            run_fault: std::sync::atomic::AtomicU32::new(0),
            run_proofs: Mutex::new(HashMap::new()),
            init_digests: Mutex::new(HashMap::new()),
            disks: Mutex::new(HashMap::new()),
            roots: Mutex::new(HashMap::new()),
            refuse_disk_rate: AtomicBool::new(false),
            refuse_balloon_stats: AtomicBool::new(false),
            pause_bridge_delete: AtomicBool::new(false),
            refuse_bridge: Mutex::new(Vec::new()),
            bridge_inventory: Default::default(),
            refuse_bridge_inventory: AtomicBool::new(false),
            bridge_delete_started: tokio::sync::Notify::new(),
            bridge_delete_release: tokio::sync::Notify::new(),
        })
    }

    /// An exec of `cmd` exits with `code` from now on.
    pub(in crate::machine) fn answers(&self, cmd: &str, code: i32) {
        self.exec_codes.lock().unwrap().insert(cmd.into(), code);
    }

    /// An HTTP probe of `ip:port` answers `code` from now on.
    pub(in crate::machine) fn http(&self, ip: &str, port: u16, code: u16) {
        let ip = ip.parse().unwrap();
        self.http_codes.lock().unwrap().insert((ip, port), code);
    }

    pub(super) fn cpu(&self, id: &str, usec: u64) {
        self.cgroups
            .lock()
            .unwrap()
            .entry(id.into())
            .or_default()
            .cpu_usec = usec;
    }

    pub(in crate::machine) fn memory(&self, id: &str, bytes: u64) {
        self.cgroups
            .lock()
            .unwrap()
            .entry(id.into())
            .or_default()
            .memory_bytes = bytes;
    }

    /// Traffic of a counted address, as the forward chain would count it.
    pub(super) fn internet(&self, ip: &str, inb: u64, out: u64) {
        let mut c = self.counted.lock().unwrap();
        let n = c.get_mut(ip).expect("a counted address");
        n.internet_in += inb;
        n.internet_out += out;
    }

    /// Packets the limits dropped for a counted address, as the forward chain would count
    /// them.
    pub(in crate::machine) fn dropped(&self, ip: &str, port: u64, rate: u64, bandwidth: u64) {
        let mut c = self.counted.lock().unwrap();
        let d = &mut c.get_mut(ip).expect("a counted address").dropped;
        d.blocked_port += port;
        d.rate += rate;
        d.bandwidth += bandwidth;
    }

    pub(in crate::machine) fn boots(&self, b: Boots) {
        *self.boots.lock().unwrap() = b;
    }

    pub(in crate::machine) fn stops_take(&self, d: Duration) {
        *self.stops.lock().unwrap() = d;
    }

    pub(in crate::machine) fn record(&self, line: String) {
        self.calls.lock().unwrap().push(line);
    }

    /// The calls so far, then forgets them.
    pub(in crate::machine) fn calls(&self) -> Vec<String> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }

    fn process_incarnation(&self, pid: u32) -> fc::Incarnation {
        let mut incarnation = mock_incarnation(pid);
        if let Some(host) = self.host_boot_id.lock().unwrap().as_ref() {
            incarnation.host_boot_id.clone_from(host);
        }
        incarnation
    }

    /// The pids whose process has not exited.
    pub(super) fn alive(&self) -> Vec<u32> {
        self.procs
            .lock()
            .unwrap()
            .iter()
            .filter(|p| !*p.exited.borrow())
            .map(|p| p.pid)
            .collect()
    }

    /// Makes a process as a previous daemon would have left it: up, nobody's child.
    pub(super) fn left_running(&self, id: &str, dir: &Path) -> u32 {
        let (_, vsock, console, _) = fc::paths(dir);
        let pid = self
            .next_pid
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let incarnation = self.process_incarnation(pid);
        self.procs.lock().unwrap().push(Proc {
            pid,
            incarnation: incarnation.clone(),
            id: id.into(),
            uid: 0,
            gid: 0,
            vsock,
            console,
            boots: Boots::Ready(Duration::ZERO),
            boot_identity: None,
            exited: tokio::sync::watch::channel(false).0,
            exit: Some(tokio::sync::watch::channel(None).0),
            vmm_oom: Default::default(),
        });
        pid
    }

    /// A line on the process's console, stamped as the daemon stamps them.
    pub(super) fn say(&self, pid: u32, line: &str) {
        let procs = self.procs.lock().unwrap();
        let p = procs.iter().find(|p| p.pid == pid).expect("a process");
        let _ = std::fs::create_dir_all(p.console.parent().unwrap());
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&p.console)
            .unwrap();
        use std::io::Write;
        let ts = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        writeln!(f, "{ts} {line}").unwrap();
    }

    /// The process ends as the init would end it: the trace on its console, its report
    /// to the host, then gone.
    pub(in crate::machine) fn exit(&self, pid: u32, code: i32, requested: bool) {
        self.report(pid, code, requested, true, "");
    }

    /// The init's report and the end of the process; `started` false for a main process
    /// the init could not start, and `error` why.
    pub(in crate::machine) fn report(
        &self,
        pid: u32,
        code: i32,
        requested: bool,
        started: bool,
        error: &str,
    ) {
        if !error.is_empty() {
            self.say(pid, &format!("[briqyard] {error}"));
        }
        self.say(
            pid,
            &format!("[briqyard] exit code={code} oom=false requested={requested}"),
        );
        let procs = self.procs.lock().unwrap();
        if let Some(tx) = procs
            .iter()
            .find(|p| p.pid == pid)
            .and_then(|p| p.exit.as_ref())
        {
            let _ = tx.send(Some(guest::ExitReport {
                code,
                oom: false,
                requested,
                started,
                version: self.init_version.lock().unwrap().clone(),
                error: error.to_string(),
            }));
        }
        drop(procs);
        self.gone(pid);
    }

    /// The process is gone: no report can come after this.
    pub(in crate::machine) fn gone(&self, pid: u32) {
        let mut procs = self.procs.lock().unwrap();
        if let Some(p) = procs.iter_mut().find(|p| p.pid == pid) {
            p.exit = None;
            p.exited.send_replace(true);
        }
    }

    /// The VMM is gone and its cgroup recorded a kill over its memory ceiling, in the order
    /// the real reader keeps: the evidence first, then the exit.
    pub(in crate::machine) fn gone_over_memory(&self, pid: u32) {
        if let Some(p) = self.procs.lock().unwrap().iter().find(|p| p.pid == pid) {
            p.vmm_oom.set();
        }
        self.gone(pid);
    }

    /// A live process's report channel.
    pub(super) fn exit_of(p: &Proc) -> tokio::sync::watch::Receiver<Option<guest::ExitReport>> {
        p.exit.as_ref().expect("a live process").subscribe()
    }

    /// The live process behind a vsock path.
    pub(super) fn proc_at(
        &self,
        vsock: &Path,
    ) -> Result<(u32, Boots, tokio::sync::watch::Receiver<bool>)> {
        let procs = self.procs.lock().unwrap();
        procs
            .iter()
            .rev()
            .find(|p| p.vsock == vsock)
            .map(|p| (p.pid, p.boots.clone(), p.exited.subscribe()))
            .ok_or_else(|| anyhow!("vsock {}: no process", vsock.display()))
    }
}

#[async_trait::async_trait]
impl fc::Vmm for Mock {
    fn verify_process(&self, id: &str, saved: &fc::Incarnation, uid: u32, gid: u32) -> bool {
        self.procs.lock().unwrap().iter().any(|process| {
            process.incarnation == *saved
                && process.id == id
                && process.pid == saved.pid
                && process.uid == uid
                && process.gid == gid
                && !*process.exited.borrow()
        })
    }

    async fn warm_test_barrier(&self, phase: &str, id: &str) {
        self.wait_network(phase, id).await;
    }

    fn paused_slots_supported(&self) -> bool {
        true
    }
    async fn initialize_recovery(&self, machines: &[fc::RecoveryMachine]) -> Result<()> {
        // Explicit synthetic supervision: this does not construct any native authority.
        self.spawning_open.store(false, Relaxed);
        if self.refuse_recovery.load(Relaxed) {
            anyhow::bail!("synthetic supervision is unresolved");
        }
        let ids: std::collections::HashSet<_> = machines.iter().map(|m| (&m.id, m.pid)).collect();
        if ids.len() != machines.len() {
            anyhow::bail!("synthetic recovery identity collision");
        }
        self.record("recovery-initialized".into());
        self.recovery_initialized.store(true, Relaxed);
        Ok(())
    }
    fn open_recovery(&self) -> Result<()> {
        if !self.recovery_initialized.load(Relaxed) {
            anyhow::bail!("synthetic startup barrier unavailable");
        }
        self.record("recovery-open".into());
        self.spawning_open.store(true, Relaxed);
        Ok(())
    }
    async fn recover_stopped(&self, id: &str) -> Result<()> {
        if self.refuse_recovery.load(Relaxed) {
            anyhow::bail!("synthetic process ownership unresolved");
        }
        self.record(format!("recover-stopped {id}"));
        for (pid, owner) in self.processes() {
            if owner == id {
                self.kill(pid);
            }
        }
        Ok(())
    }
    async fn prepare_orphans(&self, known: &[String]) -> Result<usize> {
        let mut orphaned: std::collections::BTreeSet<_> = self
            .cgroups
            .lock()
            .unwrap()
            .keys()
            .filter(|id| !known.contains(id))
            .cloned()
            .collect();
        orphaned.extend(
            self.processes()
                .into_iter()
                .map(|(_, id)| id)
                .filter(|id| !known.contains(id)),
        );
        for id in &orphaned {
            self.recover_stopped(id).await?;
            self.orphans.lock().unwrap().insert(id.clone());
        }
        Ok(orphaned.len())
    }
    fn orphan_leaves(&self) -> Vec<String> {
        self.orphans.lock().unwrap().iter().cloned().collect()
    }
    fn retire_orphan_leaf(&self, id: &str) -> Result<bool> {
        if !self.orphans.lock().unwrap().contains(id) {
            return Ok(false);
        }
        self.final_cgroup_use(id, false)?;
        self.retire_cgroup(id, false)?;
        self.orphans.lock().unwrap().remove(id);
        Ok(true)
    }
    fn final_cgroup_use(&self, id: &str, _jailed: bool) -> Result<fc::FinalCgroupUse> {
        if self.refuse_final_meter.load(Relaxed) {
            anyhow::bail!("synthetic final counter read unavailable");
        }
        Ok(match self.cgroups.lock().unwrap().get(id).copied() {
            Some(reading) => fc::FinalCgroupUse::Present(reading),
            None => fc::FinalCgroupUse::Absent,
        })
    }
    fn launch_settlement(&self, id: &str) -> fc::LaunchSettlement {
        if self.unproven_launches.lock().unwrap().contains(id)
            || self.processes().iter().any(|(_, owner)| owner == id)
        {
            fc::LaunchSettlement::Unresolved
        } else {
            fc::LaunchSettlement::Settled
        }
    }
    async fn cgroup_leaves(&self) -> Result<Vec<String>> {
        Ok(self.cgroups.lock().unwrap().keys().cloned().collect())
    }
    fn retire_cgroup(&self, id: &str, _jailed: bool) -> Result<()> {
        self.record(format!("retire-cgroup {id}"));
        if self.refuse_retirement.load(Relaxed)
            || self.refuse_retirement_of.lock().unwrap().contains(id)
            || self.processes().iter().any(|(_, owner)| owner == id)
        {
            anyhow::bail!("synthetic VMM retirement refused");
        }
        self.cgroups.lock().unwrap().remove(id);
        Ok(())
    }

    fn memory_policy(
        &self,
        _vm: &fc::Vm,
        id: &str,
        _jailed: bool,
        expected_mb: u32,
        also_mb: &[u32],
        _class: briqyard_api::host_process::OomClass,
    ) -> fc::MemoryProtection {
        self.ceilings_seen
            .lock()
            .unwrap()
            .insert(id.into(), (expected_mb, also_mb.to_vec()));
        self.memory_policy
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| fc::MemoryProtection::verified(expected_mb))
    }

    async fn boot(&self, b: &fc::Boot) -> Result<fc::Vm> {
        if !self.spawning_open.load(Relaxed) {
            anyhow::bail!("synthetic managed spawning closed");
        }
        let boots = self.boots.lock().unwrap().clone();
        // The manager must durably publish the selected identity before any VMM launches.
        if !b.resume {
            let path = b
                .dir
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("state/machines")
                .join(format!("{}.json", b.id));
            let persisted: Record = serde_json::from_slice(&std::fs::read(path)?)?;
            if persisted.assigned_run.is_some() {
                let run: serde_json::Value = serde_json::from_slice(&std::fs::read(
                    b.dir
                        .parent()
                        .unwrap()
                        .parent()
                        .unwrap()
                        .join("state/assigned-runs")
                        .join(format!("{}.json", b.id)),
                )?)?;
                assert_eq!(run["launch_started"], true);
                assert_eq!(
                    run["expected_boot_identity"],
                    serde_json::to_value(&b.boot_identity)?
                );
            } else {
                assert_eq!(persisted.boot_identity, b.boot_identity);
            }
            assert!(!persisted.suspended);
        }
        self.record(format!("boot {} tap={} resume={}", b.id, b.tap, b.resume));
        let size = api::Size {
            vcpus: b.vcpus,
            memory_mb: b.memory_mb,
            cpu_millis: None,
        };
        self.booted.lock().unwrap().insert(b.id.clone(), size);
        self.boots_seen
            .lock()
            .unwrap()
            .insert(b.id.clone(), b.clone());
        self.disks
            .lock()
            .unwrap()
            .insert(b.id.clone(), (b.disk, b.data.is_some()));
        self.roots
            .lock()
            .unwrap()
            .insert(b.id.clone(), (b.root.clone(), b.data.clone()));
        if let Boots::Panics = boots {
            panic!("the VMM panicked");
        }
        if let Boots::RefusedLaunch = boots {
            anyhow::bail!("launch refused before spawning");
        }
        tokio::fs::create_dir_all(&b.dir).await?;
        let (api, vsock, console, _) = fc::paths(&b.dir);
        let [snapshot_state, snapshot] =
            fc::snapshot_files(&b.dir, b.jail.as_ref().map(|j| j.base.as_path()), &b.id);
        if b.resume && !snapshot.exists() {
            return Err(fc::ResumeFailed("memory file missing".into()).into());
        }
        let resumed = b.resume || b.memory_clone.is_some();
        if !b.resume {
            let mut tar = tar::Archive::new(std::fs::File::open(&b.config_drive)?);
            for entry in tar.entries()? {
                let mut entry = entry?;
                if entry.path()?.as_ref() == Path::new(guest::CONFIG_NAME) {
                    let cfg: guest::Config = serde_json::from_reader(&mut entry)?;
                    if let Some(generation) = &cfg.assigned_run_generation {
                        use sha2::{Digest, Sha256};
                        let bytes = std::fs::read(&b.config_drive)?;
                        let (_, files) =
                            crate::machine::assignments::runs::parse_drive_for_test(&bytes)?;
                        let proof = guest::AssignedRunProof {
                            protocol: 1,
                            generation: generation.clone(),
                            init_sha256: hex::encode(Sha256::digest(b"init")),
                            boot_bundle_sha256: hex::encode(Sha256::digest(
                                guest::boot_bundle_fingerprint_bytes(&cfg, &files)
                                    .map_err(|e| anyhow!(e))?,
                            )),
                            boot_marker: "abcdef0123456789abcdef0123456789".into(),
                        };
                        self.init_digests
                            .lock()
                            .unwrap()
                            .insert(vsock.clone(), proof.init_sha256.clone());
                        self.run_proofs.lock().unwrap().insert(vsock.clone(), proof);
                        self.clone_status.lock().unwrap().remove(&vsock);
                    }
                    if cfg.template_profile.is_some() {
                        self.clone_status.lock().unwrap().insert(
                            vsock.clone(),
                            guest::CloneStatus {
                                protocol: 1,
                                profile: cfg.template_profile.clone().unwrap(),
                                ram_marker: "0123456789abcdef0123456789abcdef".into(),
                                stage: if b.memory_clone.is_some()
                                    && cfg.template_profile.as_deref()
                                        == Some(guest::SERVICE_READY_V1)
                                {
                                    // A restored service comes back parked.
                                    "parked"
                                } else if cfg.clone_hooks.is_some() {
                                    "running"
                                } else {
                                    "builder"
                                }
                                .into(),
                                identity: None,
                                failure: None,
                            },
                        );
                        use sha2::{Digest, Sha256};
                        self.init_digests
                            .lock()
                            .unwrap()
                            .insert(vsock.clone(), hex::encode(Sha256::digest(b"init")));
                    }
                }
            }
        }
        let _ = std::fs::remove_file(&snapshot);
        let _ = std::fs::remove_file(snapshot_state);
        let pid = self
            .next_pid
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (exited, rx) = tokio::sync::watch::channel(false);
        let (exit_tx, exit) = tokio::sync::watch::channel(None);
        let vmm_oom = fc::VmmOom::default();
        let incarnation = self.process_incarnation(pid);
        self.procs.lock().unwrap().push(Proc {
            pid,
            incarnation: incarnation.clone(),
            id: b.id.clone(),
            uid: b.jail.as_ref().map_or(0, |jail| jail.uid),
            gid: b.jail.as_ref().map_or(0, |jail| jail.gid),
            vsock: vsock.clone(),
            console,
            boots: boots.clone(),
            boot_identity: b.boot_identity.clone(),
            exited,
            exit: Some(exit_tx),
            vmm_oom: vmm_oom.clone(),
        });
        match boots {
            Boots::UnsettledLaunch(why) => return Err(anyhow!(why)),
            Boots::Exits(code, error) => self.report(pid, code, false, false, error),
            Boots::Runs(code) => self.exit(pid, code, false),
            _ => {}
        }
        let chroot = b.jail.as_ref().map(|j| fc::jail_root(&j.base, &b.id));
        if let Some(root) = &chroot {
            std::fs::create_dir_all(root)?;
        }
        anyhow::ensure!(
            self.run_fault.load(Relaxed) != 6,
            "injected lost launch reply"
        );
        Ok(fc::Vm {
            #[cfg(target_os = "linux")]
            identity: None,
            pid,
            api,
            vsock,
            dir: b.dir.clone(),
            chroot,
            resumed,
            boot_identity: b.boot_identity.clone(),
            incarnation: Some(incarnation),
            exited: rx,
            exit,
            vmm_oom,
            #[cfg(target_os = "linux")]
            diff_epoch: None,
        })
    }

    async fn adopt(
        &self,
        id: &str,
        dir: &Path,
        jail: Option<&fc::Jail>,
        pid: u32,
        _disk_io: Arc<fc::DiskIo>,
    ) -> Option<fc::Vm> {
        self.record(format!("adopt {id} {pid}"));
        self.adopt_process(id, dir, pid, false).map(|mut vm| {
            vm.chroot = jail.map(|j| fc::jail_root(&j.base, id));
            vm
        })
    }

    fn host_boot_id(&self) -> Option<String> {
        self.host_boot_id.lock().unwrap().clone()
    }
    async fn settle_clone_process(&self, id: &str, saved: &fc::Incarnation) -> Result<bool> {
        self.settle_clone(id, saved)
    }

    async fn pause(&self, vm: &fc::Vm) -> Result<()> {
        self.park_slot(vm.pid)
    }
    async fn resume_paused(&self, vm: &fc::Vm) -> Result<()> {
        self.resume_slot(vm.pid)
    }
    async fn resume_assigned(&self, vm: &fc::Vm) -> Result<()> {
        if self.assigned_resume_hang.load(Relaxed) {
            std::future::pending::<()>().await;
        }
        let (_, _, exited) = self.proc_at(&vm.vsock)?;
        anyhow::ensure!(!*exited.borrow(), "assigned process exited");
        if self.paused.lock().unwrap().remove(&vm.pid) {
            self.record(format!("assigned_resume paused {}", vm.pid));
        } else {
            self.record(format!("assigned_resume running {}", vm.pid));
        }
        if self.assigned_resume_credentials.swap(false, Relaxed) {
            if let Some(process) = self
                .procs
                .lock()
                .unwrap()
                .iter_mut()
                .find(|process| process.pid == vm.pid)
            {
                process.gid += 1;
            }
        }
        anyhow::ensure!(
            !self.assigned_resume_loss.swap(false, Relaxed),
            "injected assigned resume response loss"
        );
        Ok(())
    }

    async fn adopt_paused(
        &self,
        id: &str,
        dir: &Path,
        jail: Option<&fc::Jail>,
        pid: u32,
        disk_io: Arc<fc::DiskIo>,
    ) -> Option<fc::Vm> {
        self.adopt_pool_slot(id, dir, jail, pid, disk_io).await
    }

    async fn disk_rate(&self, vm: &fc::Vm, rate: &fc::DiskRate, volume: bool) -> Result<()> {
        self.record(format!(
            "disk-rate {} {}mb {}iops",
            vm.pid, rate.bandwidth_mb, rate.iops
        ));
        if self.refuse_disk_rate.load(Relaxed) {
            anyhow::bail!("firecracker: 400 drive update refused");
        }
        let id = self.machine_of(vm.pid).unwrap();
        self.disks.lock().unwrap().insert(id, (*rate, volume));
        Ok(())
    }

    async fn snapshot(&self, vm: &fc::Vm, durable: bool) -> Result<()> {
        self.write_snapshot(vm, durable)
    }

    async fn resume(&self, vm: &fc::Vm) -> Result<()> {
        self.record(format!("resume {}", vm.pid));
        Ok(())
    }

    fn kill_checked(&self, vm: &fc::Vm) -> Result<()> {
        let mode = *self.checked_kill.lock().unwrap();
        let mut procs = self.procs.lock().unwrap();
        let process = procs
            .iter_mut()
            .find(|p| p.pid == vm.pid && Some(&p.incarnation) == vm.incarnation.as_ref())
            .context("mock exact VMM ownership not found")?;
        match mode {
            CheckedKill::Exit => {
                self.record(format!("kill {}", vm.pid));
                process.exit = None;
                process.exited.send_replace(true);
            }
            CheckedKill::Refuse => anyhow::bail!("mock exact kill refused"),
            CheckedKill::CloseWithoutExit => {
                process.exited = tokio::sync::watch::channel(false).0;
            }
        }
        Ok(())
    }

    fn kill(&self, pid: u32) {
        self.record(format!("kill {pid}"));
        self.gone(pid);
    }

    fn machine_of(&self, pid: u32) -> Option<String> {
        self.processes()
            .into_iter()
            .find(|(p, _)| *p == pid)
            .map(|(_, id)| id)
    }

    fn processes(&self) -> Vec<(u32, String)> {
        self.procs
            .lock()
            .unwrap()
            .iter()
            .filter(|p| !*p.exited.borrow())
            .map(|p| (p.pid, p.id.clone()))
            .collect()
    }

    async fn cgroup(&self, id: &str) -> Option<fc::CgroupUse> {
        self.cgroups.lock().unwrap().get(id).copied()
    }

    fn version(&self) -> String {
        self.vmm_version.lock().unwrap().clone()
    }

    fn cpu_fingerprint(&self) -> Option<String> {
        Some("test_cpu".into())
    }

    fn boot_identity(&self, reporting: bool) -> Option<fc::BootIdentity> {
        Some(
            fc::BootIdentity {
                schema: fc::BootIdentity::SCHEMA,
                device_profile: fc::LEGACY_PROFILE.into(),
                kernel_sha256: "kernel-digest".into(),
                vmm_sha256: self.version(),
                host_kernel: "test".into(),
                transport: "mmio".into(),
                cpu_config: "test-template".into(),
            }
            .with_reporting(reporting),
        )
    }

    fn previous_cpu_config(&self, class: &str) -> Option<String> {
        (class != "nested").then(|| "previous-template".into())
    }

    /// A class named `nested` boots with another template, as the daemon's does when its
    /// configuration says `nested: true`; any other has its own kernel and the template.
    fn class_boot_identity(&self, class: &str, reporting: bool) -> Option<fc::BootIdentity> {
        let mut identity = self.boot_identity(reporting)?;
        if !class.is_empty() {
            identity.kernel_sha256 = format!("{class}-kernel-digest");
        }
        if class == "nested" {
            identity.cpu_config = "none".into();
        }
        Some(identity)
    }

    async fn balloon_statistics(&self, _vm: &fc::Vm) -> Result<Option<fc::BalloonStatistics>> {
        self.record("balloon-statistics".into());
        if self.refuse_balloon_stats.load(Relaxed) {
            bail!("statistics unavailable");
        }
        Ok(Some(fc::BalloonStatistics {
            target_pages: 0,
            actual_pages: 3,
            free_memory: Some(123),
            available_memory: None,
            disk_caches: Some(456),
        }))
    }
}

impl Mock {
    pub(super) async fn ensure_tap(
        &self,
        machine_id: &str,
        bridge: &str,
        ip: &str,
    ) -> Result<String> {
        let name = netw::tap_name(machine_id);
        self.record(format!("ensure_tap {name} {bridge} {ip}"));
        self.taps.lock().unwrap().insert(name.clone());
        Ok(name)
    }

    pub(super) async fn delete_tap(&self, machine_id: &str, ip: &str) -> Result<()> {
        let name = netw::tap_name(machine_id);
        self.record(format!("delete_tap {name} {ip}"));
        self.taps.lock().unwrap().remove(&name);
        Ok(())
    }
}

#[async_trait::async_trait]
impl host::Net for Mock {
    async fn quarantine(&self, machine: &str, owner: Option<netw::TapOwner>) -> Result<String> {
        self.record(format!("quarantine {machine}"));
        self.tap_owners
            .lock()
            .unwrap()
            .insert(machine.into(), owner);
        Ok(netw::tap_name(machine))
    }
    async fn activate_quarantined(
        &self,
        machine: &str,
        bridge: &str,
        ip: &str,
        _policy: Option<&nft::Policy>,
        egress_tag: Option<u32>,
    ) -> Result<()> {
        self.record(format!("activate_quarantined {machine} {bridge} {ip}"));
        if let Some(probe) = self.activation_probe.lock().unwrap().as_ref() {
            probe();
        }
        if self.refuse_activation.load(Relaxed) {
            anyhow::bail!("synthetic activation refusal");
        }
        if let Some(tag) = egress_tag {
            self.egress_counters.lock().unwrap().insert(tag, (0, 0));
        }
        Ok(())
    }
    async fn ensure_bridge(&self, s: &Subnet) -> Result<String> {
        let name = netw::bridge_name(s.index);
        self.wait_network("ensure_bridge", &name).await;
        self.record(format!("ensure_bridge {name} {}", s.cidr()));
        if self.refuse_bridge.lock().unwrap().contains(&name) {
            anyhow::bail!("synthetic bridge refusal");
        }
        self.bridge_inventory.lock().unwrap().insert(s.index);
        Ok(name)
    }

    async fn bridge_absent(&self, index: u32) -> Result<bool> {
        self.record(format!("bridge_inventory {index}"));
        anyhow::ensure!(
            !self.refuse_bridge_inventory.load(Relaxed),
            "synthetic bridge inventory refusal"
        );
        Ok(!self.bridge_inventory.lock().unwrap().contains(&index))
    }

    async fn delete_bridge(&self, index: u32) -> Result<()> {
        if self
            .pause_bridge_delete
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            self.bridge_delete_started.notify_one();
            self.bridge_delete_release.notified().await;
        }
        self.record(format!("delete_bridge {}", netw::bridge_name(index)));
        self.bridge_inventory.lock().unwrap().remove(&index);
        Ok(())
    }

    async fn attach(
        &self,
        machine: &str,
        bridge: &str,
        ip: &str,
        old: Option<&nft::Policy>,
        new: Option<&nft::Policy>,
        new_owner: bool,
        egress_tag: Option<u32>,
        tap_owner: Option<netw::TapOwner>,
    ) -> Result<String> {
        self.tap_owners
            .lock()
            .unwrap()
            .insert(machine.into(), tap_owner);
        let tap = self.ensure_tap(machine, bridge, ip).await?;
        self.attachments.lock().unwrap().remove(machine);
        if let Some(old) = old {
            self.unset_policy(old).await?;
        }
        if new_owner {
            self.clear_connections(ip).await?;
        }
        if let Some(new) = new {
            self.set_policy(new).await?;
        }
        self.attachments
            .lock()
            .unwrap()
            .insert(machine.into(), (bridge.into(), ip.into(), new.cloned()));
        if let Some(tag) = egress_tag {
            self.egress_counters.lock().unwrap().insert(tag, (0, 0));
        }
        self.wait_network("attached", ip).await;
        Ok(tap)
    }
    async fn detach(
        &self,
        machine: &str,
        _bridge: &str,
        ip: &str,
        policy: Option<&nft::Policy>,
        egress_tag: Option<u32>,
    ) -> Result<()> {
        self.wait_network("detach", ip).await;
        self.delete_tap(machine, ip).await?;
        anyhow::ensure!(
            !self.refuse_detach.load(Relaxed),
            "synthetic network revocation refusal"
        );
        if let Some(policy) = policy {
            self.unset_policy(policy).await?;
        }
        self.attachments.lock().unwrap().remove(machine);
        if let Some(tag) = egress_tag {
            self.egress_counters.lock().unwrap().remove(&tag);
        }
        Ok(())
    }
    async fn gateway_gate(&self, ip: &str, closed: bool) -> Result<()> {
        self.record(format!(
            "gateway_gate {ip} {}",
            if closed { "closed" } else { "open" }
        ));
        let (before, after) = if closed {
            ("gate_close_before", "gate_close_after")
        } else {
            ("gate_open_before", "gate_open_after")
        };
        self.wait_network(before, ip).await;
        if self.refuse_gate.load(Relaxed)
            || (closed && self.refuse_close_gate.load(Relaxed))
            || (!closed && self.refuse_open_gate.load(Relaxed))
        {
            anyhow::bail!("gateway gate refused");
        }
        {
            let mut gates = self.gates.lock().unwrap();
            match closed {
                true => gates.insert(ip.into()),
                false => gates.remove(ip),
            };
        }
        self.wait_network(after, ip).await;
        Ok(())
    }
    async fn clear_connections(&self, ip: &str) -> Result<()> {
        self.wait_network("clear", ip).await;
        if self.refuse_clear.load(Relaxed)
            || self.refuse_clear_ip.lock().unwrap().as_deref() == Some(ip)
        {
            anyhow::bail!("conntrack refused");
        }
        self.cleared_ips.lock().unwrap().push(ip.into());
        Ok(())
    }
    async fn delete_link(&self, name: &str) -> Result<()> {
        self.record(format!("delete_link {name}"));
        self.taps.lock().unwrap().remove(name);
        Ok(())
    }

    async fn list_taps(&self) -> Result<Vec<String>> {
        Ok(self.taps.lock().unwrap().iter().cloned().collect())
    }

    async fn set_policy(&self, p: &nft::Policy) -> Result<()> {
        self.wait_network("set_policy", p.ip()).await;
        self.policy_call(format!("set_policy {}", policy_line(p)))
    }

    async fn unset_policy(&self, p: &nft::Policy) -> Result<()> {
        self.policy_call(format!("unset_policy {}", policy_line(p)))
    }

    async fn swap_policy(&self, old: &nft::Policy, new: &nft::Policy) -> Result<()> {
        self.wait_network("swap_policy", new.ip()).await;
        let (old, new) = (policy_line(old), policy_line(new));
        self.policy_call(format!("swap_policy {old} -> {new}"))
    }

    /// Like nft: again keeps the counts.
    async fn count(&self, ip: &str) -> Result<()> {
        self.wait_network("count", ip).await;
        if self.refuse_count.load(Relaxed)
            || self.refuse_count_ip.lock().unwrap().as_deref() == Some(ip)
        {
            return Err(anyhow!("nft: refused"));
        }
        self.counted.lock().unwrap().entry(ip.into()).or_default();
        Ok(())
    }

    async fn uncount(&self, ip: &str) -> Result<()> {
        self.wait_network("uncount", ip).await;
        if self.refuse_uncount.load(Relaxed) {
            return Err(anyhow!("nft: refused"));
        }
        self.counted.lock().unwrap().remove(ip);
        Ok(())
    }

    async fn counters(&self) -> Result<HashMap<String, nft::Counters>> {
        self.wait_network("counters", "*").await;
        Ok(self.counted.lock().unwrap().clone().into_iter().collect())
    }

    async fn wait_port(&self, ip: Ipv4Addr, port: u16, timeout: Duration) -> Result<()> {
        self.record(format!("wait_port {ip}:{port}"));
        if self.silent_ports.load(Relaxed) {
            tokio::time::sleep(timeout).await;
            return Err(anyhow!("{ip}:{port} did not accept within {timeout:?}"));
        }
        Ok(())
    }

    async fn probe_tcp(&self, ip: Ipv4Addr, port: u16, _timeout: Duration) -> Result<()> {
        self.record(format!("probe_tcp {ip}:{port}"));
        let at = tokio::time::Instant::now();
        self.probed.lock().unwrap().push((format!("{ip}"), at));
        match self.closed.lock().unwrap().contains(&(ip, port)) {
            true => Err(anyhow!("{ip}:{port}: Connection refused")),
            false => Ok(()),
        }
    }

    async fn probe_http(
        &self,
        ip: Ipv4Addr,
        port: u16,
        path: &str,
        _timeout: Duration,
    ) -> Result<u16> {
        self.record(format!("probe_http {ip}:{port}{path}"));
        Ok(*self
            .http_codes
            .lock()
            .unwrap()
            .get(&(ip, port))
            .unwrap_or(&200))
    }
}

impl Mock {
    pub(super) fn policy_call(&self, line: String) -> Result<()> {
        self.record(line);
        if self.refuse_policies.load(Relaxed) {
            return Err(anyhow!("nft: refused"));
        }
        Ok(())
    }
}

/// A policy as the mock records it.
pub(super) fn policy_line(p: &nft::Policy) -> String {
    match p {
        nft::Policy::Via {
            ip,
            to,
            host,
            siblings,
            ..
        } => format!(
            "via {ip} to {to} host {host}{}",
            if *siblings { " siblings" } else { "" }
        ),
        nft::Policy::None { ip } => format!("none {ip}"),
        nft::Policy::Open { ip, limits: l } => format!(
            "open {ip} ports {:?} conn {} mbit {}",
            l.blocked_ports, l.new_connections_per_minute, l.bandwidth_mbit
        ),
    }
}

fn mock_incarnation(pid: u32) -> fc::Incarnation {
    fc::Incarnation {
        pid,
        start_ticks: u64::from(pid),
        host_boot_id: "11111111-1111-4111-8111-111111111111".into(),
    }
}
