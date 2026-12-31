//! The `Vmm` trait and Firecracker's implementation of it.

use super::*;

/// What a machine boots with: its files and devices as host paths, its network, its size.
#[derive(Clone, Debug)]
pub struct Boot {
    pub id: String,
    /// The machine's run dir: its sockets when not jailed, its console always.
    pub dir: PathBuf,
    pub jail: Option<Jail>,
    pub oom_class: briqyard_api::host_process::OomClass,
    pub vcpus: u32,
    pub memory_mb: u32,
    pub kernel: PathBuf,
    /// The runtime class's modules image, attached read-only after the machine's other drives
    /// (ADR 0088).
    pub modules: Option<PathBuf>,
    /// The guest sees the CPU's virtualization extensions (ADR 0087, 0088).
    pub virtualization: bool,
    pub boot_args: String,
    pub config_drive: PathBuf,
    pub root: PathBuf,
    pub data: Option<PathBuf>,
    pub tap: String,
    pub mac: String,
    /// Resume from the snapshot next to the sockets when there is one.
    pub resume: bool,
    /// A kind of machine an ordinary suspend may take a Diff of: its restore tracks writes.
    pub diff_scope: bool,
    /// Strict named memory load: distinct from legacy resume/cold-fallback semantics.
    pub memory_clone: Option<MemoryClone>,
    /// Effective identity persisted by the manager before launch.
    pub boot_identity: Option<BootIdentity>,
    /// The limits on the root disk and the volume.
    pub disk: DiskRate,
    /// Where its disks' metrics add up.
    pub disk_io: Arc<DiskIo>,
}

impl Boot {
    /// The drives a snapshot's devices open again: the name each has in the jail, its host
    /// path, and whether it is a block device rather than a file. The same names as at boot.
    pub(super) fn snapshot_drives(&self) -> Vec<(&'static str, &Path, bool)> {
        let mut drives = vec![
            ("config.tar", self.config_drive.as_path(), false),
            ("root", self.root.as_path(), true),
        ];
        if let Some(d) = &self.data {
            drives.push(("data", d, true));
        }
        if let Some(m) = &self.modules {
            drives.push(("modules", m, false));
        }
        drives
    }
}

/// A machine's VMM as the manager keeps it: the process, its sockets, and when it is gone.
#[derive(Clone)]
pub struct Vm {
    #[cfg(target_os = "linux")]
    pub(crate) identity: Option<Arc<super::memory::ProcessIdentity>>,
    pub pid: u32,
    /// The VMM's API socket.
    pub api: PathBuf,
    /// The vsock Unix socket on the host: where the guest is reached.
    pub vsock: PathBuf,
    /// The machine's run dir.
    pub dir: PathBuf,
    /// The chroot root when jailed.
    pub chroot: Option<PathBuf>,
    /// Resumed from a snapshot rather than booted.
    pub resumed: bool,
    pub boot_identity: Option<BootIdentity>,
    pub incarnation: Option<Incarnation>,
    /// `true` once the process is gone and its console fully written.
    pub exited: watch::Receiver<bool>,
    /// What the init reported when the main process ended; `None` until then, and the
    /// channel closes with the process, so a wait on it ends either way.
    pub exit: watch::Receiver<Option<guest::ExitReport>>,
    /// Set before `exited` turns true when the VMM's cgroup recorded an OOM group kill.
    pub vmm_oom: VmmOom,
    #[cfg(target_os = "linux")]
    pub(crate) diff_epoch: Option<Arc<super::resuspend::DiffEpoch>>,
}

/// Whether the kernel killed the VMM over its cgroup's memory ceiling (ADR 0096). Shared by
/// the task that reads the cgroup's events and the machine that settles the exit: the
/// reader sets it before it publishes the process's exit, so the settling machine never
/// sees the exit without the evidence.
#[derive(Clone, Debug, Default)]
pub struct VmmOom(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl VmmOom {
    pub fn set(&self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    pub fn get(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Vm {
    pub(crate) fn has_diff_epoch(&self) -> bool {
        #[cfg(target_os = "linux")]
        return self
            .diff_epoch
            .as_ref()
            .is_some_and(|epoch| epoch.available());
        #[cfg(not(target_os = "linux"))]
        false
    }

    pub(super) fn inside(&self, name: &str) -> PathBuf {
        inside_path(self.chroot.as_deref(), &self.dir, name)
    }

    pub(super) fn outside(&self, name: &str) -> PathBuf {
        outside_path(self.chroot.as_deref(), &self.dir, name)
    }
}

/// Whether the factory can positively exclude a remaining launch incarnation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LaunchSettlement {
    Settled,
    Unresolved,
}

/// A final reading from the factory's positively settled original identity.
#[derive(Clone, Copy)]
pub enum FinalCgroupUse {
    Absent,
    Present(CgroupUse),
}
impl FinalCgroupUse {
    pub(crate) fn reading(self) -> Option<CgroupUse> {
        match self {
            Self::Absent => None,
            Self::Present(reading) => Some(reading),
        }
    }
}

/// How machines are run: Firecracker on the host, a mock in the manager's tests.
#[async_trait]
pub trait Vmm: Send + Sync {
    /// Runs with managed spawning closed, before recovery or background workers.
    async fn initialize_recovery(&self, _machines: &[RecoveryMachine]) -> Result<()> {
        Err(anyhow!("native startup barrier unsupported"))
    }
    fn open_recovery(&self) -> Result<()> {
        Err(anyhow!("native startup barrier unavailable"))
    }
    async fn recover_stopped(&self, _id: &str) -> Result<()> {
        Err(anyhow!("recovered process settlement unsupported"))
    }
    async fn prepare_orphans(&self, _known: &[String]) -> Result<usize> {
        Err(anyhow!("checked orphan settlement unsupported"))
    }

    /// Settled startup orphans retain their registered identity until removal succeeds.
    fn orphan_leaves(&self) -> Vec<String> {
        Vec::new()
    }
    fn retire_orphan_leaf(&self, _id: &str) -> Result<bool> {
        Ok(false)
    }

    fn log_leaf_read_times(&self, _phase: &'static str) {}

    /// Distinguishes authoritative no-leaf from unavailable data on an existing leaf.
    fn final_cgroup_use(&self, _id: &str, _jailed: bool) -> Result<FinalCgroupUse> {
        Err(anyhow!("checked final VMM counters unsupported"))
    }

    fn launch_settlement(&self, _id: &str) -> LaunchSettlement {
        LaunchSettlement::Unresolved
    }

    /// Register a newly allocated original identity before any launch. Loading an old
    /// record must not manufacture this never-launched receipt.
    fn register_new(&self, _id: &str) -> Result<()> {
        Ok(())
    }

    fn forget_machine(&self, _id: &str) {}

    /// Under the entry lifecycle lock, after exact death/OOM capture and final metering.
    /// Implementations must positively settle their own launchers before retiring a leaf.
    fn retire_cgroup(&self, _id: &str, _jailed: bool) -> Result<()> {
        Err(anyhow!("VMM factory does not implement checked retirement"))
    }

    /// The machines that have a VMM cgroup leaf now, by original id; one read of the parent
    /// directory. An error when it cannot tell.
    async fn cgroup_leaves(&self) -> Result<Vec<String>> {
        Err(anyhow!("cgroup leaf listing unsupported"))
    }

    fn host_memory_checks(&self) -> bool {
        false
    }

    /// Separate from adoption: enforcement failure must retain the identified live VM.
    fn memory_policy(
        &self,
        _vm: &Vm,
        _id: &str,
        _jailed: bool,
        expected_mb: u32,
        _also_mb: Option<u32>,
        _class: briqyard_api::host_process::OomClass,
    ) -> MemoryProtection {
        MemoryProtection::verified(expected_mb)
    }

    /// Starts a VMM for the machine and boots it, or resumes it when asked and a snapshot
    /// is there (a failed resume returns `ResumeFailed`). Returns once the machine runs on the
    /// VMM's side; the guest answering is the caller's wait.
    async fn boot(&self, b: &Boot) -> Result<Vm>;

    /// Takes over a VMM a previous daemon left: `Some` when `pid` runs machine `id` and its
    /// API says the machine runs. Its disks' metrics add up in `disk_io` again.
    async fn adopt(
        &self,
        id: &str,
        dir: &Path,
        jail: Option<&Jail>,
        pid: u32,
        disk_io: Arc<DiskIo>,
    ) -> Option<Vm>;

    fn host_boot_id(&self) -> Option<String> {
        None
    }

    /// Positive live kernel proof, including jailed credentials; unavailable is refusal.
    fn verify_process(&self, _id: &str, _saved: &Incarnation, _uid: u32, _gid: u32) -> bool {
        false
    }

    /// Positive exit of an exact registered clone incarnation; no guest activation.
    async fn settle_clone_process(&self, _id: &str, _saved: &Incarnation) -> Result<bool> {
        Ok(false)
    }

    #[cfg(test)]
    async fn warm_test_barrier(&self, _phase: &str, _id: &str) {}

    fn paused_slots_supported(&self) -> bool {
        false
    }

    /// An explicitly owned paused slot, never an ordinary running adoption.
    async fn adopt_paused(
        &self,
        _id: &str,
        _dir: &Path,
        _jail: Option<&Jail>,
        _pid: u32,
        _disk_io: Arc<DiskIo>,
    ) -> Option<Vm> {
        None
    }

    /// Park without taking a new snapshot; require the API to confirm Paused.
    async fn pause(&self, _vm: &Vm) -> Result<()> {
        anyhow::bail!("paused slots unsupported")
    }

    /// Only a confirmed paused slot can cross this boundary.
    async fn resume_paused(&self, _vm: &Vm) -> Result<()> {
        anyhow::bail!("paused slots unsupported")
    }

    /// Assignment-only retry on the original owned handle, after fresh process proof.
    /// Confirm Paused -> Running or already Running; this never proves guest readiness.
    async fn resume_assigned(&self, _vm: &Vm) -> Result<()> {
        anyhow::bail!("assigned resume unsupported")
    }

    /// Gives a running machine's disks these limits now: the root disk, and the volume when
    /// it has one.
    async fn disk_rate(&self, vm: &Vm, rate: &DiskRate, volume: bool) -> Result<()>;

    /// Pauses the machine and writes its memory and state next to its sockets, for the
    /// next boot to resume. `durable`: the files are on disk when it returns (a suspend);
    /// otherwise the caller syncs them, after resuming the machine. An error means the VMM
    /// refused and the machine runs on.
    async fn snapshot(&self, vm: &Vm, durable: bool) -> Result<()>;

    async fn suspend_snapshot(&self, vm: &Vm) -> Result<()> {
        self.snapshot(vm, true).await
    }

    async fn adopt_suspending(
        &self,
        _id: &str,
        _dir: &Path,
        _jail: &Jail,
        _saved: &Incarnation,
        _disk_io: Arc<DiskIo>,
    ) -> Result<Vm> {
        Err(anyhow!("interrupted suspend adoption unsupported"))
    }

    /// Lets a machine `snapshot` paused run on.
    async fn resume(&self, vm: &Vm) -> Result<()>;

    /// SIGKILL to the process and to its group.
    fn kill(&self, pid: u32);

    /// Signal the exact incarnation retained by this VM, never an unpinned numeric PID.
    fn kill_checked(&self, _vm: &Vm) -> Result<()> {
        Err(anyhow!("exact VMM signal unsupported"))
    }

    /// The machine id the process carries, when it is a VMM of ours.
    fn machine_of(&self, pid: u32) -> Option<String>;

    /// Every VMM on the host with the machine id it carries.
    fn processes(&self) -> Vec<(u32, String)>;

    /// What the machine's cgroup says; none without one (not jailed, or never booted).
    async fn cgroup(&self, id: &str) -> Option<CgroupUse>;

    /// What a machine booted now runs under: the VMM's version and the host kernel's release
    /// (ADR 0027). A memory snapshot resumes only under the one it was taken under.
    fn version(&self) -> String;

    /// Artifact provenance, read once at daemon startup. None for legacy implementations.
    fn boot_identity(&self, _reporting: bool) -> Option<BootIdentity> {
        None
    }

    /// The same for a runtime class (ADR 0088): its kernel's digest, and the CPU template its
    /// machines boot with. The empty name is the default class.
    fn class_boot_identity(&self, class: &str, reporting: bool) -> Option<BootIdentity> {
        match class {
            "" => self.boot_identity(reporting),
            _ => None,
        }
    }

    /// The `cpu_config` of the release before, of which a machine's own memory still resumes
    /// (ADR 0206); none for a class whose machines never had it.
    fn previous_cpu_config(&self, _class: &str) -> Option<String> {
        None
    }

    fn cpu_fingerprint(&self) -> Option<String> {
        None
    }

    /// Optional bounded telemetry, never used to decide lifecycle or capacity.
    async fn balloon_statistics(&self, _vm: &Vm) -> Result<Option<BalloonStatistics>> {
        Ok(None)
    }
}

/// The Firecracker on this host.
pub struct Firecracker {
    pub(crate) launches: super::settlement::Launches,
    pub(crate) orphans: std::sync::Mutex<std::collections::HashSet<String>>,
    pub(crate) startup: tokio::sync::Mutex<Option<Startup>>,
    pub binary: PathBuf,
    pub(crate) jailer: PathBuf,
    /// Firecracker's PCI transport.
    pub pci: bool,
    /// The queues of each writable drive (`block_queues`), capped at a machine's vCPUs.
    pub block_queues: Option<std::num::NonZeroU16>,
    /// A console past this size is rotated while the machine runs (ADR 0021).
    pub console_max: u64,
    #[cfg(target_os = "linux")]
    pub(crate) resuspend_diff: bool,
    /// [`vmm_version`] of `binary`, read once at the daemon's start.
    pub version: String,
    pub identity: BootIdentity,
    /// The boot identity of each runtime class besides the default, by name (ADR 0088).
    pub classes: std::collections::BTreeMap<String, BootIdentity>,
    /// The CPU templates of a cold boot, built once at the daemon's start (ADR 0087).
    pub cpu_templates: Option<Templates>,
}

/// `<Firecracker's version>/<the host kernel's release>`, `v1.17.0/6.8.0-45-generic`: what a
/// memory snapshot is tied to. Firecracker promises no snapshot across its versions, and
/// calls one across host kernels unstable (ADR 0027).
pub fn vmm_version(binary: &Path) -> Result<String> {
    let out = briqyard_api::host_process::command(binary)
        .arg("--version")
        .output()
        .with_context(|| format!("{} --version", binary.display()))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    version_of(&text, &kernel)
        .ok_or_else(|| anyhow!("{} --version said {text:?}", binary.display()))
}

/// The version on `firecracker --version`'s first line (`Firecracker v1.17.0`), and the
/// kernel's release.
pub(super) fn version_of(firecracker: &str, kernel: &str) -> Option<String> {
    let v = firecracker
        .lines()
        .next()?
        .trim()
        .strip_prefix("Firecracker ")?;
    (!v.is_empty()).then(|| format!("{v}/{}", kernel.trim()))
}

#[async_trait]
impl Vmm for Firecracker {
    fn memory_policy(
        &self,
        vm: &Vm,
        id: &str,
        jailed: bool,
        expected_mb: u32,
        also_mb: Option<u32>,
        class: briqyard_api::host_process::OomClass,
    ) -> MemoryProtection {
        enforce_memory(id, vm.pid, jailed, expected_mb, also_mb, class)
    }

    async fn initialize_recovery(&self, machines: &[RecoveryMachine]) -> Result<()> {
        let startup = self
            .startup
            .lock()
            .await
            .take()
            .context("startup authority unavailable")?;
        let began = std::time::Instant::now();
        let recovered = startup
            .finish(machines, &self.jailer, &self.version)
            .await?;
        tracing::info!(
            identities = recovered.entries.len(),
            elapsed_ms = began.elapsed().as_millis() as u64,
            "recovery inventory checked"
        );
        self.log_leaf_read_times("barrier");
        self.launches.initialize(recovered)
    }
    fn open_recovery(&self) -> Result<()> {
        self.launches.open()
    }
    async fn recover_stopped(&self, id: &str) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.launches.settle_recovered(id).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = id;
            Err(anyhow!("native recovery requires Linux"))
        }
    }
    async fn prepare_orphans(&self, known: &[String]) -> Result<usize> {
        let began = std::time::Instant::now();
        let mut prepared = 0;
        let known: std::collections::HashSet<_> = known.iter().collect();
        self.launches.owner_check()?;
        for id in self
            .launches
            .ids()
            .into_iter()
            .filter(|id| !known.contains(id))
        {
            self.recover_stopped(&id).await?;
            // Death proof is safety; orphan counters have no surviving usage identity.
            // Read them in the collector, before removal, rather than before listening.
            self.orphans.lock().unwrap().insert(id);
            prepared += 1;
        }
        self.launches.owner_check()?;
        tracing::info!(
            prepared,
            elapsed_ms = began.elapsed().as_millis() as u64,
            "orphan leaves queued for retirement"
        );
        self.log_leaf_read_times("orphan settlement");
        Ok(0)
    }

    fn log_leaf_read_times(&self, phase: &'static str) {
        #[cfg(any(target_os = "linux", test))]
        super::retirement::log_read_times(phase);
        #[cfg(not(any(target_os = "linux", test)))]
        let _ = phase;
    }

    fn orphan_leaves(&self) -> Vec<String> {
        self.orphans.lock().unwrap().iter().cloned().collect()
    }

    fn retire_orphan_leaf(&self, id: &str) -> Result<bool> {
        // The registration remains reserved through removal. New machines cannot reuse it.
        if !self.orphans.lock().unwrap().contains(id) {
            return Ok(false);
        }
        self.final_cgroup_use(id, true)?;
        self.retire_cgroup(id, true)?;
        self.orphans.lock().unwrap().remove(id);
        self.forget_machine(id);
        Ok(true)
    }

    fn final_cgroup_use(&self, id: &str, jailed: bool) -> Result<FinalCgroupUse> {
        self.launches.check(id)?;
        if !jailed {
            return Ok(FinalCgroupUse::Absent);
        }
        #[cfg(target_os = "linux")]
        {
            match super::retirement::Leaf::capture(id)? {
                Some(leaf) => Ok(FinalCgroupUse::Present(leaf.final_usage(id)?)),
                None => Ok(FinalCgroupUse::Absent),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(anyhow!("jailed final counters require Linux"))
        }
    }

    fn launch_settlement(&self, id: &str) -> LaunchSettlement {
        match self.launches.check(id) {
            Ok(()) => LaunchSettlement::Settled,
            Err(_) => LaunchSettlement::Unresolved,
        }
    }
    fn register_new(&self, id: &str) -> Result<()> {
        self.launches.new_machine(id)
    }

    fn forget_machine(&self, id: &str) {
        self.launches.forget(id);
    }

    fn retire_cgroup(&self, id: &str, jailed: bool) -> Result<()> {
        self.launches.check(id)?;
        if jailed {
            #[cfg(target_os = "linux")]
            if let Some(leaf) = super::retirement::Leaf::capture(id)? {
                leaf.remove(id).context("retire VMM cgroup")?;
            }
            #[cfg(not(target_os = "linux"))]
            return Err(anyhow!("jailed cgroup retirement requires Linux"));
        }
        Ok(())
    }
    async fn cgroup_leaves(&self) -> Result<Vec<String>> {
        #[cfg(target_os = "linux")]
        {
            Ok(super::retirement::leaves().context("list VMM cgroup leaves")?)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(anyhow!("cgroup leaf listing requires Linux"))
        }
    }
    fn host_memory_checks(&self) -> bool {
        true
    }

    fn paused_slots_supported(&self) -> bool {
        true
    }
    fn cpu_fingerprint(&self) -> Option<String> {
        cpu_fingerprint().ok()
    }
    async fn boot(&self, b: &Boot) -> Result<Vm> {
        anyhow::ensure!(
            !(b.resume && b.memory_clone.is_some()),
            "legacy resume and named clone are mutually exclusive"
        );
        let resume = b.resume || b.memory_clone.is_some();
        if b.resume
            && !snapshot_files(&b.dir, b.jail.as_ref().map(|j| j.base.as_path()), &b.id)
                .iter()
                .all(|p| p.exists())
        {
            return Err(ResumeFailed("memory/state files are missing".into()).into());
        }
        #[cfg(target_os = "linux")]
        let mut diff_epoch = None;
        let (proc, exit) = 'configured: {
            let launching = crate::profile::span("process_start", &b.id);
            let mut proc = Process::start(
                &self.binary,
                b,
                self.pci,
                self.console_max,
                self.launches.begin(&b.id)?,
            )
            .await?;
            let exit = match listen_exit(&proc.vsock, proc.uid, proc.gid, proc.done()) {
                Ok(rx) => rx,
                Err(err) => {
                    proc.kill();
                    let _ = proc.wait().await;
                    return Err(err);
                }
            };
            drop(launching);
            let c = proc.client.clone();
            b.disk_io.balloon.reset_observation();
            if let Err(err) = proc.metrics_to(b.disk_io.clone()).await {
                proc.kill();
                let _ = proc.wait().await;
                return Err(err.context("firecracker metrics"));
            }
            if resume {
                // Memory and state come back; the disks are where they were; the TAP has the
                // same name. Nothing boots: the guest carries on where it was paused.
                let _loading = crate::profile::span("snapshot_load", &b.id);
                let load = async {
                    // What the snapshot's devices open again: the drives, by the names given at boot.
                    for (name, path, block) in b.snapshot_drives() {
                        if block {
                            proc.expose_block(path, name)?;
                        } else {
                            proc.expose_file(path, name)?;
                        }
                    }
                    if let Some(artifact) = &b.memory_clone {
                        let root = proc
                            .chroot
                            .as_ref()
                            .ok_or_else(|| anyhow!("memory clone requires the jailer"))?;
                        let state = shared_backing(root, &artifact.state, "clone.state")?;
                        let memory = shared_backing(root, &artifact.memory, "clone.mem")?;
                        let load_started = std::time::Instant::now();
                        #[cfg(target_os = "linux")]
                        {
                            diff_epoch = self.diff_base(b, &proc, "clone.mem");
                        }
                        #[cfg(target_os = "linux")]
                        let track = diff_epoch.is_some();
                        #[cfg(not(target_os = "linux"))]
                        let track = false;
                        c.snapshot_load_paused(
                            &state,
                            &memory,
                            "eth0",
                            &b.tap,
                            &proc.inside("vsock.sock"),
                            track,
                        )
                        .await?;
                        #[cfg(target_os = "linux")]
                        {
                            Self::confirm_diff_base(&c, &proc, "clone.mem", &mut diff_epoch).await;
                        }
                        let info = c.info().await?;
                        anyhow::ensure!(
                            info.get("state").and_then(|s| s.as_str()) == Some("Paused"),
                            "named memory clone was not confirmed paused"
                        );
                        crate::profile::stage(
                            "named_memory_clone",
                            "load_paused",
                            &b.id,
                            proc.pid(),
                            load_started,
                            true,
                        );
                    } else {
                        let state = proc.inside("snap.state");
                        let memory = proc.inside("snap.mem");
                        #[cfg(target_os = "linux")]
                        {
                            diff_epoch = self.diff_base(b, &proc, "snap.mem");
                        }
                        #[cfg(target_os = "linux")]
                        let track = diff_epoch.is_some();
                        #[cfg(not(target_os = "linux"))]
                        let track = false;
                        c.snapshot_load_tracking(&state, &memory, "eth0", &b.tap, track)
                            .await?;
                        #[cfg(target_os = "linux")]
                        {
                            Self::confirm_diff_base(&c, &proc, "snap.mem", &mut diff_epoch).await;
                        }
                    }
                    // The snapshot holds the limits of the run it paused: today's go on.
                    c.drive_rate("rootfs", &b.disk).await?;
                    if b.data.is_some() {
                        c.drive_rate("data", &b.disk).await?;
                    }
                    Ok::<(), anyhow::Error>(())
                };
                match load.await {
                    Ok(()) => break 'configured (proc, exit),
                    Err(err) => {
                        proc.kill();
                        let _ = proc.wait().await;
                        return Err(match b.memory_clone {
                            Some(_) => MemoryCloneFailed(format!("{err:#}")).into(),
                            None => ResumeFailed(format!("{err:#}")).into(),
                        });
                    }
                }
            }
            let configure = async {
                let kernel = proc.expose_file(&b.kernel, "vmlinux")?;
                let config = proc.expose_file(&b.config_drive, "config.tar")?;
                let root = proc.expose_block(&b.root, "root")?;
                c.machine_config(b.vcpus, b.memory_mb).await?;
                if let Some(templates) = &self.cpu_templates {
                    c.cpu_config(templates.of(b.virtualization)).await?;
                }
                c.boot_source(&kernel, &b.boot_args).await?;
                let io = DriveIo {
                    rate: &b.disk,
                    queues: drive_queues(self.block_queues, b.vcpus),
                };
                c.drive("rootfs", &root, true, false, "Writeback", Some(io))
                    .await?;
                c.drive("config", &config, false, true, "Unsafe", None)
                    .await?;
                if let Some(d) = &b.data {
                    let data = proc.expose_block(d, "data")?;
                    c.drive("data", &data, false, false, "Writeback", Some(io))
                        .await?;
                }
                // After the volume, so its device name follows the machine's other disks'.
                if let Some(m) = &b.modules {
                    let modules = proc.expose_file(m, "modules")?;
                    c.drive("modules", &modules, false, true, "Unsafe", None)
                        .await?;
                }
                c.network_interface("eth0", &b.tap, &b.mac).await?;
                c.vsock(3, &proc.inside("vsock.sock")).await?;
                if b.boot_identity
                    .as_ref()
                    .is_some_and(|i| i.device_profile == REPORTING_PROFILE)
                {
                    c.configure_balloon(&BalloonConfig::reporting()).await?;
                }
                c.start().await?;
                Ok::<(), anyhow::Error>(())
            };
            if let Err(err) = configure.await {
                proc.kill();
                let _ = proc.wait().await;
                return Err(anyhow!("configure firecracker: {err}"));
            }
            break 'configured (proc, exit);
        };
        // A snapshot is for one resume: stale files would be loaded into a different boot.
        let _ = tokio::fs::remove_file(proc.outside("snap.state")).await;
        let _unlinked = tokio::fs::remove_file(proc.outside("snap.mem")).await;
        // A clone restores from `clone.mem`; it has no `snap.mem` to consume.
        #[cfg(target_os = "linux")]
        if _unlinked.is_err() && b.memory_clone.is_none() {
            diff_epoch = None;
        }
        let exited = proc.settled();
        let vm = Vm {
            #[cfg(target_os = "linux")]
            identity: proc.identity(),
            pid: proc.pid(),
            api: proc.api.clone(),
            vsock: proc.vsock.clone(),
            dir: proc.dir.clone(),
            chroot: proc.chroot.clone(),
            resumed: resume,
            boot_identity: b.boot_identity.clone(),
            incarnation: Incarnation::read(proc.pid()),
            exited,
            exit,
            vmm_oom: proc.vmm_oom(),
            #[cfg(target_os = "linux")]
            diff_epoch,
        };
        tokio::spawn(async move {
            let mut proc = proc;
            if let Err(err) = proc.wait().await {
                tracing::warn!(err = %err, "VMM exit remains unresolved");
            }
        });
        Ok(vm)
    }

    /// The process must be alive, be Firecracker, and answer on the machine's API socket as
    /// running. It is nobody's child: retain its exact pidfd and publish `exited` only
    /// after that incarnation exits and local OOM evidence has been recorded.
    async fn adopt(
        &self,
        id: &str,
        dir: &Path,
        jail: Option<&Jail>,
        pid: u32,
        disk_io: Arc<DiskIo>,
    ) -> Option<Vm> {
        self.adopt_state(id, dir, jail, pid, disk_io, Some("Running"))
            .await
    }

    async fn adopt_paused(
        &self,
        id: &str,
        dir: &Path,
        jail: Option<&Jail>,
        pid: u32,
        disk_io: Arc<DiskIo>,
    ) -> Option<Vm> {
        self.adopt_state(id, dir, jail, pid, disk_io, Some("Paused"))
            .await
    }

    async fn adopt_suspending(
        &self,
        id: &str,
        dir: &Path,
        jail: &Jail,
        saved: &Incarnation,
        disk_io: Arc<DiskIo>,
    ) -> Result<Vm> {
        anyhow::ensure!(
            self.verify_process(id, saved, jail.uid, jail.gid),
            "interrupted suspend process identity is unconfirmed"
        );
        let vm = self
            .adopt_state(id, dir, Some(jail), saved.pid, disk_io, None)
            .await
            .context("take ownership of interrupted suspend process")?;
        anyhow::ensure!(
            vm.incarnation.as_ref() == Some(saved),
            "interrupted suspend incarnation changed"
        );
        Ok(vm)
    }

    async fn pause(&self, vm: &Vm) -> Result<()> {
        let c = Client::new(&vm.api);
        c.pause().await?;
        anyhow::ensure!(
            c.info().await?["state"] == "Paused",
            "VMM did not confirm Paused"
        );
        Ok(())
    }

    async fn resume_paused(&self, vm: &Vm) -> Result<()> {
        let c = Client::new(&vm.api);
        anyhow::ensure!(
            c.info().await?["state"] == "Paused",
            "warm slot is not paused"
        );
        c.resume().await?;
        anyhow::ensure!(
            c.info().await?["state"] == "Running",
            "VMM did not confirm Running"
        );
        Ok(())
    }

    async fn resume_assigned(&self, vm: &Vm) -> Result<()> {
        anyhow::ensure!(!*vm.exited.borrow(), "assigned process exited");
        let client = Client::new(&vm.api);
        let info = client.info().await?;
        match info["state"].as_str() {
            Some("Paused") => client.resume().await?,
            Some("Running") => {}
            _ => anyhow::bail!("assigned VMM state is unconfirmed"),
        }
        anyhow::ensure!(
            !*vm.exited.borrow() && client.info().await?["state"] == "Running",
            "assigned VMM did not confirm Running"
        );
        Ok(())
    }

    fn host_boot_id(&self) -> Option<String> {
        super::host_boot_id()
    }

    async fn settle_clone_process(&self, id: &str, saved: &Incarnation) -> Result<bool> {
        if super::incarnation::settle_clone_process(id, saved).await? {
            Ok(self.launch_settlement(id) == LaunchSettlement::Settled)
        } else {
            Ok(false)
        }
    }

    async fn disk_rate(&self, vm: &Vm, rate: &DiskRate, volume: bool) -> Result<()> {
        let c = Client::new(&vm.api);
        c.drive_rate("rootfs", rate).await.context("root disk")?;
        if volume {
            c.drive_rate("data", rate).await.context("volume")?;
        }
        Ok(())
    }

    async fn snapshot(&self, vm: &Vm, durable: bool) -> Result<()> {
        self.capture_snapshot(vm, durable, false).await
    }

    async fn suspend_snapshot(&self, vm: &Vm) -> Result<()> {
        self.capture_snapshot(vm, true, true).await
    }

    async fn resume(&self, vm: &Vm) -> Result<()> {
        Client::new(&vm.api).resume().await.context("resume")
    }

    fn kill_checked(&self, vm: &Vm) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            let identity = vm
                .identity
                .as_ref()
                .context("exact VMM identity unavailable")?;
            match identity.signal_kill() {
                Ok(()) => Ok(()),
                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(()),
                Err(error) => Err(error.into()),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = vm;
            Err(anyhow!("exact detached VMM signal requires Linux"))
        }
    }

    fn verify_process(&self, id: &str, saved: &Incarnation, uid: u32, gid: u32) -> bool {
        super::process_proof::verify_process(id, saved, uid, gid)
    }

    fn kill(&self, pid: u32) {
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
            libc::kill(pid as i32, libc::SIGKILL);
        }
    }

    fn machine_of(&self, pid: u32) -> Option<String> {
        machine_of(pid)
    }

    fn version(&self) -> String {
        self.version.clone()
    }

    fn boot_identity(&self, reporting: bool) -> Option<BootIdentity> {
        Some(self.identity.with_reporting(reporting))
    }

    fn class_boot_identity(&self, class: &str, reporting: bool) -> Option<BootIdentity> {
        match class {
            "" => self.boot_identity(reporting),
            _ => self.classes.get(class).map(|i| i.with_reporting(reporting)),
        }
    }

    fn previous_cpu_config(&self, class: &str) -> Option<String> {
        let templates = self.cpu_templates.as_ref()?;
        let now = self.class_boot_identity(class, false)?.cpu_config;
        (now == digest(Some(&templates.guest))).then(|| digest(Some(&templates.previous)))
    }

    async fn balloon_statistics(&self, vm: &Vm) -> Result<Option<BalloonStatistics>> {
        Client::new(&vm.api).balloon_statistics().await.map(Some)
    }

    /// Read from `/proc`: what a sweep compares to the records.
    fn processes(&self) -> Vec<(u32, String)> {
        let mut out = Vec::new();
        let Ok(rd) = std::fs::read_dir("/proc") else {
            return out;
        };
        for e in rd.flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let Ok(cmd) = std::fs::read(e.path().join("cmdline")) else {
                continue;
            };
            if let Some(id) = firecracker_id(&cmd) {
                out.push((pid, id));
            }
        }
        out
    }

    /// The cgroup the jailer made for the machine, while it exists.
    async fn cgroup(&self, id: &str) -> Option<CgroupUse> {
        let cg = cgroup_dir(id);
        let stat = tokio::fs::read_to_string(cg.join("cpu.stat")).await.ok()?;
        let memory = tokio::fs::read_to_string(cg.join("memory.current"))
            .await
            .unwrap_or_default();
        let memory_stat = tokio::fs::read_to_string(cg.join("memory.stat")).await.ok();
        Some(CgroupUse {
            cpu_usec: cpu_usec(&stat)?,
            memory_bytes: memory.trim().parse().ok()?,
            memory_anon_bytes: memory_stat
                .as_deref()
                .and_then(|s| memory_stat_bytes(s, "anon")),
            memory_file_bytes: memory_stat
                .as_deref()
                .and_then(|s| memory_stat_bytes(s, "file")),
        })
    }
}

/// The machine id a Firecracker command line carries (`firecracker --id m-… …`), as the
/// daemon spells it; `None` for any other process.
pub(super) fn firecracker_id(cmdline: &[u8]) -> Option<String> {
    let args: Vec<&str> = cmdline
        .split(|b| *b == 0)
        .filter_map(|a| std::str::from_utf8(a).ok())
        .collect();
    if !args.first()?.ends_with("firecracker") {
        return None;
    }
    let i = args.iter().position(|a| *a == "--id")?;
    Some(args.get(i + 1)?.replacen("m-", "m_", 1))
}

/// The machine a pid runs, by its command line: the only check before the daemon signals a
/// pid it did not spawn (a record's pid after a reboot is someone else's).
pub(super) fn machine_of(pid: u32) -> Option<String> {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .ok()
        .and_then(|c| firecracker_id(&c))
}

/// Whether Firecracker's `GET /` says the microVM runs.
pub(super) fn api_running(info: &serde_json::Value) -> bool {
    info["state"].as_str() == Some("Running")
}

/// Where Firecracker brings a guest connection to host port [`guest::EXIT_PORT`]: the vsock
/// socket's path with `_<port>` appended (Firecracker's convention for guest-initiated
/// connections), next to the socket, inside the chroot when jailed.
pub fn exit_socket(vsock: &Path) -> PathBuf {
    let mut name = vsock.as_os_str().to_owned();
    name.push(format!("_{}", guest::EXIT_PORT));
    PathBuf::from(name)
}

/// Listens for the init's exit report at [`exit_socket`]: the first connection's one frame
/// is the report. The socket belongs to the jail's user, since Firecracker connects to it
/// as that user. The listener ends with the process (`done`), and the channel closes with
/// it, so whoever waits for the report stops waiting when none can come. The socket file
/// stays until the next bind replaces it: the next boot may have bound it already.
pub(super) fn listen_exit(
    vsock: &Path,
    uid: u32,
    gid: u32,
    mut done: watch::Receiver<bool>,
) -> Result<watch::Receiver<Option<guest::ExitReport>>> {
    let path = exit_socket(vsock);
    let _ = std::fs::remove_file(&path);
    let ln = tokio::net::UnixListener::bind(&path)
        .with_context(|| format!("listen {}", path.display()))?;
    let _ = std::os::unix::fs::chown(&path, Some(uid), Some(gid));
    let (tx, rx) = watch::channel(None);
    tokio::spawn(async move {
        // A connection made before the process ended is ready before `done` is: taken first.
        let accepted = tokio::select! {
            biased;
            r = ln.accept() => r.ok(),
            _ = done.wait_for(|d| *d) => None,
        };
        if let Some((mut s, _)) = accepted {
            if let Ok(report) = crate::guestc::read_frame::<_, guest::ExitReport>(&mut s).await {
                let _ = tx.send(Some(report));
            }
        }
    });
    Ok(rx)
}

/// A file name next to Firecracker's sockets, as Firecracker sees it: at the root of the
/// chroot when jailed, in the run dir otherwise.
pub(super) fn inside_path(chroot: Option<&Path>, dir: &Path, name: &str) -> PathBuf {
    match chroot {
        Some(_) => PathBuf::from("/").join(name),
        None => dir.join(name),
    }
}

/// The same file as the host sees it.
pub(super) fn outside_path(chroot: Option<&Path>, dir: &Path, name: &str) -> PathBuf {
    match chroot {
        Some(r) => r.join(name),
        None => dir.join(name),
    }
}

/// Puts `host` at the jail root as `name` (a hard link, or a copy across filesystems), owned
/// by the jail's user and read-only for it (Firecracker only reads what it is given: a config
/// drive written 0600 is 0400 in the jail), and returns the path inside the chroot. An
/// earlier file of that name is replaced.
pub(super) fn place_file(
    root: &Path,
    host: &Path,
    name: &str,
    uid: u32,
    gid: u32,
) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let inside = root.join(name);
    let _ = std::fs::remove_file(&inside);
    if std::fs::hard_link(host, &inside).is_err() {
        std::fs::copy(host, &inside)
            .with_context(|| format!("copy {} into the jail", host.display()))?;
    }
    let _ = std::os::unix::fs::chown(&inside, Some(uid), Some(gid));
    let mode = std::fs::metadata(&inside)?.permissions().mode() & 0o444;
    std::fs::set_permissions(&inside, std::fs::Permissions::from_mode(mode))?;
    Ok(PathBuf::from("/").join(name))
}

/// Writes one line to the console, stamped with the time it arrived.
pub(super) async fn stamp_line(
    out: &tokio::sync::Mutex<crate::console::Writer>,
    view: api::LogView,
    line: &[u8],
) {
    let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let _ = out.lock().await.line(&ts, view, line).await;
}

/// Copies console lines with a timestamp in front of each; `view_of` says whose each is.
pub(super) async fn stamp<R: tokio::io::AsyncRead + Unpin>(
    r: R,
    out: std::sync::Arc<tokio::sync::Mutex<crate::console::Writer>>,
    view_of: fn(&[u8]) -> api::LogView,
) {
    let mut lines = BufReader::new(r);
    let mut line = Vec::new();
    loop {
        line.clear();
        match lines.read_until(b'\n', &mut line).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        stamp_line(&out, view_of(&line), &line).await;
    }
    let _ = out.lock().await.flush().await;
}

/// The queues of a writable drive on a machine of `vcpus`: `block_queues`, and never more
/// than the vCPUs, which Firecracker refuses.
pub(super) fn drive_queues(block_queues: Option<std::num::NonZeroU16>, vcpus: u32) -> Option<u16> {
    block_queues.map(|n| n.get().min(u16::try_from(vcpus).unwrap_or(u16::MAX)))
}

impl Firecracker {
    #[cfg(target_os = "linux")]
    fn diff_restore_eligible(&self, boot: &Boot) -> bool {
        self.resuspend_diff
            && boot.diff_scope
            && self.version.starts_with("v1.19.0/")
            && (boot.resume || boot.memory_clone.is_some())
            && boot.jail.is_some()
            && !boot.virtualization
            && boot
                .boot_identity
                .as_ref()
                .is_some_and(|i| i.known() && i.device_profile == LEGACY_PROFILE)
    }

    /// The restore's memory file, pinned for the next suspend to reflink. Only ever read: a
    /// seed's memory is shared by every clone of it.
    #[cfg(target_os = "linux")]
    fn diff_base(
        &self,
        boot: &Boot,
        proc: &Process,
        name: &str,
    ) -> Option<Arc<super::resuspend::DiffEpoch>> {
        if !self.diff_restore_eligible(boot) {
            return None;
        }
        super::resuspend::DiffEpoch::open(&proc.outside(name), proc.uid, proc.gid)
            .inspect_err(|err| tracing::debug!(err = %err, "restore memory base unavailable"))
            .ok()
    }

    /// After the load: no balloon discards pages, and the path still names the pinned file.
    #[cfg(target_os = "linux")]
    async fn confirm_diff_base(
        c: &Client,
        proc: &Process,
        name: &str,
        epoch: &mut Option<Arc<super::resuspend::DiffEpoch>>,
    ) {
        let Some(pinned) = epoch.as_ref() else {
            return;
        };
        if !matches!(c.balloon_config().await, Ok(None))
            || !pinned.still_names_base(&proc.outside(name))
        {
            *epoch = None;
        }
    }

    async fn capture_snapshot(&self, vm: &Vm, durable: bool, try_diff: bool) -> Result<()> {
        use crate::profile::stage;
        use std::time::Instant;
        #[cfg(not(target_os = "linux"))]
        let _ = try_diff;
        #[cfg(target_os = "linux")]
        let epoch = vm
            .diff_epoch
            .as_ref()
            .and_then(|e| e.take().map(|base| (e, base)));
        let c = Client::new(&vm.api);
        let machine = vm.dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let operation = if durable {
            "snapshot_durable"
        } else {
            "snapshot_unsynced"
        };
        #[cfg(target_os = "linux")]
        if try_diff && epoch.is_some() {
            crate::profile::suspend_cut(machine, "before_pause");
        }
        let started = Instant::now();
        let paused = c.pause().await;
        stage(operation, "pause", machine, vm.pid, started, paused.is_ok());
        paused.context("pause")?;
        let started = Instant::now();
        let snapshot = async {
            #[cfg(target_os = "linux")]
            if let Some((epoch, base)) = epoch.filter(|_| try_diff) {
                crate::profile::suspend_cut(machine, "paused");
                let diff = epoch.capture(vm, &base, &c).await;
                stage(operation, "diff", machine, vm.pid, started, diff.is_ok());
                match diff {
                    Ok(()) => return Ok(()),
                    Err(err) => {
                        tracing::warn!(machine, err = %err, "Diff suspend fell back to Full");
                        for name in ["snap.mem", "snap.state"] {
                            match tokio::fs::remove_file(vm.outside(name)).await {
                                Ok(()) => {}
                                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                                Err(err) => {
                                    return Err(err).context("discard failed Diff publication")
                                }
                            }
                        }
                    }
                }
            }
            c.snapshot_create(&vm.inside("snap.state"), &vm.inside("snap.mem"), durable)
                .await
        }
        .await;
        // Firecracker's request includes disk flushes and, when durable, file fsyncs.
        // This boundary cannot separate writing from syncing inside Firecracker.
        stage(
            operation,
            "create",
            machine,
            vm.pid,
            started,
            snapshot.is_ok(),
        );
        if let Err(err) = snapshot {
            // A tracked suspend is undone by its caller, under a deadline.
            if !try_diff {
                let started = Instant::now();
                let resumed = c.resume().await;
                stage(
                    operation,
                    "resume_after_error",
                    machine,
                    vm.pid,
                    started,
                    resumed.is_ok(),
                );
            }
            let _ = tokio::fs::remove_file(vm.outside("snap.state")).await;
            let _ = tokio::fs::remove_file(vm.outside("snap.mem")).await;
            return Err(err.context(match try_diff {
                true => "snapshot",
                false => "snapshot (resumed)",
            }));
        }
        Ok(())
    }

    /// Reads the log pipe Firecracker was told at its boot into the console again: the
    /// previous daemon's end went with it, and a pipe nobody reads loses the lines. A machine
    /// booted by a daemon from before ADR 0115 has none; its logs went to the serial console.
    async fn adopt_log(
        &self,
        id: &str,
        dir: &Path,
        chroot: Option<&Path>,
        exited: watch::Receiver<bool>,
    ) {
        let pipe = outside_path(chroot, dir, LOG_FIFO);
        if !pipe.exists() {
            return;
        }
        let console = match crate::console::Writer::open(dir, self.console_max).await {
            Ok(console) => console,
            Err(err) => {
                tracing::warn!(machine = id, err = %err, "runtime log not read");
                return;
            }
        };
        match open_fifo(&pipe) {
            Ok(rx) => {
                let out = Arc::new(tokio::sync::Mutex::new(console));
                tokio::spawn(log_to_console(rx, out, exited));
            }
            Err(err) => tracing::warn!(machine = id, err = %err, "runtime log not read"),
        }
    }

    async fn adopt_state(
        &self,
        id: &str,
        dir: &Path,
        jail: Option<&Jail>,
        pid: u32,
        disk_io: Arc<DiskIo>,
        expected: Option<&str>,
    ) -> Option<Vm> {
        if !cfg!(target_os = "linux") || self.machine_of(pid).as_deref() != Some(id) {
            return None;
        }
        let (api, vsock, _, _) = paths_for(dir, jail, id);
        #[cfg(target_os = "linux")]
        let identity = self.launches.recovered_identity(id, pid).ok()?;
        let client = Client::new(&api);
        let wait = if expected.is_none() { 120 } else { 3 };
        let running = match tokio::time::timeout(Duration::from_secs(wait), client.info()).await {
            Ok(Ok(info)) => match expected {
                Some("Running") => api_running(&info),
                Some(state) => info["state"] == state,
                None => matches!(info["state"].as_str(), Some("Running" | "Paused")),
            },
            _ => false,
        };
        if !running {
            return None;
        }
        #[cfg(target_os = "linux")]
        identity.confirm_group(id, pid).ok()?;
        #[cfg(target_os = "linux")]
        let settlement = self.launches.adopt(id, pid).ok()?;
        #[cfg(not(target_os = "linux"))]
        let settlement = self.launches.begin(id).ok()?;
        let exited = settlement.receiver();
        // The previous daemon's listener died with it; the guest connects at its exit, so
        // a new one on the same path takes the report.
        let (uid, gid) = jail.map(|j| (j.uid, j.gid)).unwrap_or((0, 0));
        let exit = listen_exit(&vsock, uid, gid, exited.clone()).ok()?;
        // The pipe Firecracker was told at its boot; without one, no disk metrics this run.
        let chroot = jail.map(|j| jail_root(&j.base, id));
        let pipe = outside_path(chroot.as_deref(), dir, METRICS_FIFO);
        disk_io.balloon.reset_observation();
        if let Err(err) = read_metrics(&pipe, disk_io, exited.clone()) {
            tracing::warn!(machine = id, err = %err, "disk metrics not read");
        }
        self.adopt_log(id, dir, chroot.as_deref(), exited.clone())
            .await;
        #[cfg(target_os = "linux")]
        let machine = id.to_string();
        #[cfg(target_os = "linux")]
        let monitor_identity = identity.clone();
        #[cfg(target_os = "linux")]
        let oom_evidence = super::memory::OomEvidence::capture(id, pid);
        let vmm_oom = VmmOom::default();
        #[cfg(target_os = "linux")]
        let vmm_oom_set = vmm_oom.clone();
        tokio::spawn(async move {
            #[cfg(target_os = "linux")]
            let dead = monitor_identity.wait_dead().await.is_ok();
            #[cfg(not(target_os = "linux"))]
            let dead = false;
            if !dead {
                return;
            }
            #[cfg(target_os = "linux")]
            if let Err(err) = settlement.confirm_empty_scope_after_death(&machine).await {
                tracing::error!(machine, err = %format!("{err:#}"), "adopted VMM is dead but its scope is not empty");
                return;
            }

            #[cfg(target_os = "linux")]
            if let Some(evidence) = oom_evidence {
                if evidence.record(&machine) == Some(super::memory::VMM_OOM_EVIDENCE) {
                    vmm_oom_set.set();
                }
            } else {
                tracing::warn!(
                    machine,
                    reason = "vmm_oom_evidence_unavailable",
                    "VMM local memory events baseline unavailable"
                );
            }
            settlement.complete();
        });
        let boot_identity = match client.balloon_config().await {
            Ok(None) => None,
            Ok(Some(config))
                if config.deflate_on_oom
                    && config.stats_polling_interval_s == 5
                    && !config.free_page_hinting
                    && config.free_page_reporting =>
            {
                Some(BootIdentity::ambiguous(REPORTING_PROFILE))
            }
            Ok(Some(_)) => Some(BootIdentity::ambiguous("unknown-device-profile")),
            Err(_) => Some(BootIdentity::ambiguous(UNAVAILABLE_PROFILE)),
        };
        Some(Vm {
            #[cfg(target_os = "linux")]
            identity: Some(identity),
            pid,
            api,
            vsock,
            dir: dir.to_path_buf(),
            chroot,
            resumed: expected == Some("Paused"),
            boot_identity,
            incarnation: Incarnation::read(pid),
            exited,
            exit,
            vmm_oom,
            #[cfg(target_os = "linux")]
            diff_epoch: None,
        })
    }
}
