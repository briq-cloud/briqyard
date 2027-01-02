//! Starting the manager: loading the records, recovering what a previous daemon left, and the host facts the defaults come from.

use super::*;

impl Manager {
    /// Loads the state and prepares the host: forwarding, nftables, the namespaces' bridges and
    /// DNS, and reaps machines left over from a previous daemon.
    pub async fn new(
        cfg: Config,
        store: Store,
        zfs: Zfs,
        images: Builder,
        dns: Resolver,
    ) -> Result<Self> {
        let startup = fc::Startup::acquire().await?;
        Self::new_with_startup(cfg, store, zfs, images, dns, startup).await
    }

    /// Startup ownership acquired before the executable launches host helpers.
    #[doc(hidden)]
    pub async fn new_with_startup(
        cfg: Config,
        store: Store,
        zfs: Zfs,
        mut images: Builder,
        dns: Resolver,
        startup: fc::Startup,
    ) -> Result<Self> {
        let unresolved = startup.unresolved();
        let range = Range::parse(&cfg.network.range).context("network.range")?;
        let host_id = match store.get_meta("host_id")? {
            Some(id) => id,
            None if unresolved => anyhow::bail!("recovery_unresolved: existing host identity is unavailable; mount the state filesystem before diagnostic startup"),
            None => {
                let id = new_id("h");
                store.put_meta("host_id", &id)?;
                id
            }
        };
        let egress = if !unresolved && cfg.network.egress.is_empty() {
            host::default_egress_interface()
                .await
                .context("network.egress")?
        } else {
            cfg.network.egress.clone()
        };
        tokio::fs::create_dir_all(cfg.run_dir()).await?;
        let conditions = Conditions::new(Utc::now(), &cfg.conditions.probes);
        let boots_at_once = if cfg.boots_at_once > 0 {
            cfg.boots_at_once
        } else {
            default_boots_at_once(
                std::thread::available_parallelism()
                    .map(|n| n.get() as u32)
                    .unwrap_or(4),
            )
        };
        let backups = Backups::open(&cfg.backup, &store)?;
        let (endpoint_events, _) = broadcast::channel(64);
        let ledger = Ledger::load(&store, Utc::now()).context("usage")?;
        let mut idle_protection =
            idle_protection::Protection::load(&store).context("execution idle protection")?;
        let mut execution_fence =
            execution_fence::ExecutionFence::load(&store).context("execution namespace fences")?;
        // Keep native startup ownership, existing VMMs and kernel networking intact.
        // Backing recovery can reconcile processes, so the barrier precedes it too.
        handover_witness::drain_at_start(
            &cfg.run_dir(),
            &store,
            &mut execution_fence,
            &mut idle_protection,
            !unresolved,
        )
        .await?;
        let events = Events::open(&store.dir("events")).context("events")?;
        let egress_tags = egress::Tags::load(&store).context("egress tags")?;
        images.events = Some(events.clone());
        let advertise = advertise_address(
            &cfg.ingress.advertise,
            &cfg.ingress.bind,
            if unresolved {
                None
            } else {
                host_ip(&egress).await
            },
        );
        let inner = Arc::new(Inner {
            observation_incarnation: hex::encode(rand::random::<[u8; 16]>()),
            stats: Stats::default(),
            warm_lock: tokio::sync::RwLock::new(()),
            host_health: Arc::new(crate::host_health::Monitor::host(&cfg.storage.pool)),
            sandbox_create_lock: tokio::sync::RwLock::new(()),
            sandbox_turns: Default::default(),
            warm_names: Mutex::new(HashMap::new()),
            assignments: Mutex::new(assignments::State::default()),
            warm_policy: Mutex::new(cfg.templates.warm_policy.clone()),
            warm_sample: Mutex::new(None),
            warm_pool_cache: Mutex::new(None),
            #[cfg(test)]
            warm_probe_override: Mutex::new(None),
            verified_templates: Mutex::new(std::collections::HashSet::new()),
            template_verification: Default::default(),
            template_flights: Default::default(),
            #[cfg(test)]
            template_hashes: Default::default(),
            template_verification_stop: Default::default(),
            #[cfg(test)]
            template_verification_hold: Default::default(),
            vmm: Arc::new({
                cfg.check_runtime_classes(&crate::config::ClassHost::read())?;
                let cpu_templates = fc::host_templates();
                fc::Firecracker {
                    launches: Default::default(),
                    orphans: Default::default(),
                    startup: tokio::sync::Mutex::new(Some(startup)),
                    jailer: cfg.jailer.clone(),
                    binary: cfg.firecracker.clone(),
                    pci: cfg.pci,
                    block_queues: cfg.block_queues,
                    console_max: (cfg.console_max_mb as u64) << 20,
                    #[cfg(target_os = "linux")]
                    resuspend_diff: cfg.resuspend_diff,
                    version: fc::vmm_version(&cfg.firecracker)?,
                    identity: fc::BootIdentity::read(
                        &cfg.kernel,
                        &cfg.firecracker,
                        cfg.pci,
                        fc::digest(cpu_templates.as_ref().map(|t| t.of(false))),
                    )?,
                    classes: classes::identities(&cfg, cpu_templates.as_ref())?,
                    cpu_templates,
                }
            }),
            guest: Arc::new(guestc::Vsock),
            net: Arc::new(if unresolved {
                host::HostNet::default()
            } else {
                host::HostNet::new().await?
            }),
            cfg,
            store: store.clone(),
            idle_protection: Mutex::new(idle_protection),
            execution_fence: Mutex::new(execution_fence),
            zfs,
            lineages: std::sync::Mutex::new(lineages::Lineages::load(&store)),
            images,
            dns,
            range,
            egress,
            host_id,
            advertise,
            machines: Mutex::new(HashMap::new()),
            stopped_moves: Default::default(),
            stopped_move_compute: Default::default(),
            requests: Default::default(),
            stopped_move_turns: Default::default(),
            stopped_move_io: Default::default(),
            address_holds: Mutex::new(std::collections::HashSet::new()),
            launch_holds: Mutex::new(BTreeMap::new()),
            left_at_close: Mutex::new(BTreeMap::new()),
            namespaces: Mutex::new(HashMap::new()),
            endpoints: Mutex::new(HashMap::new()),
            endpoint_events,
            policies: Mutex::new(HashMap::new()),
            egress_tags: Mutex::new(egress_tags),
            egress_observation: Mutex::new(egress::Observation::default()),
            namespace_create: tokio::sync::Mutex::new(()),
            namespace_reserved: Mutex::new(HashMap::new()),
            namespace_turns: Default::default(),
            namespace_lifecycle: tokio::sync::RwLock::new(()),
            quota_writes: tokio::sync::Mutex::new(()),
            quota_unsynced: Mutex::new(Default::default()),
            rename_unresolved: Mutex::new(Default::default()),
            backups,
            boot_gate: tokio::sync::Semaphore::new(boots_at_once as usize),
            boots_at_once,
            boot_queue: AtomicU32::new(0),
            cpu: Default::default(),
            probe_gate: tokio::sync::Semaphore::new(probes::PROBES_AT_ONCE),
            began: tokio::time::Instant::now(),
            probe_spread: Box::new(rand::random::<f64>),
            usage: Mutex::new(ledger),
            events,
            pool: Mutex::new(None),
            conditions: Mutex::new(conditions),
            memory_host: Mutex::new(None),
            recovery_fault: Mutex::new(None),
            memory_condition: Mutex::new(None),
            started: Mutex::new(api::DaemonStart::default()),
        });
        let m = Self { inner };
        if unresolved {
            m.load_records(true)?;
            let phase = std::time::Instant::now();
            if let Err(err) = m.inner.vmm.initialize_recovery(&[]).await {
                m.recovery_failed("native recovery barrier", err);
            }
            startup_phase("initialize_recovery", phase);
            return Ok(m);
        }
        if m.inner.cfg.templates.warm_pools {
            m.inner
                .cfg
                .templates
                .warm_policy
                .check_capacity(m.capacity())?;
        }
        m.load_backing_at_start().await?;
        if m.recovery_fault().is_some() {
            if !m.unsupported_policy_records().is_empty() {
                m.apply_rules().await?;
            }
            return Ok(m);
        }
        m.restore_egress_tags()?;
        let phase = std::time::Instant::now();
        let namespaces: Vec<Namespace> = m
            .inner
            .namespaces
            .lock()
            .unwrap()
            .values()
            .filter(|t| m.check_move_namespace(&t.rec.id).is_ok())
            .cloned()
            .collect();
        let mut names: Vec<_> = namespaces.iter().map(|t| t.rec.id.clone()).collect();
        names.sort();
        let mut publications = Vec::new();
        for chunk in names.chunks(api::execution::MAX_RESOURCES) {
            publications
                .push(m.begin_execution_mutation(chunk, execution_fence::MutationMode::Broaden)?);
        }
        host::enable_forwarding()?;
        for t in &namespaces {
            m.plumb_namespace(t).await?;
            m.refresh_dns(t);
        }
        m.apply_rules().await?;
        for publication in publications {
            m.finish_execution_mutation(&publication)?;
        }
        startup_phase("network recovery", phase);
        let (adopted, stopped, gone, swept) = m.recover_and_sweep_at_start().await?;
        let machines = m.inner.machines.lock().unwrap().len();
        *m.inner.started.lock().unwrap() = api::DaemonStart {
            at: Utc::now(),
            adopted,
            stopped,
            gone,
        };
        // After adoption, so the hashing does not compete with it for the disks; before the
        // sleeper, so the first tick already sees it running.
        drop(m.verify_clone_artifacts_in_background());
        m.inner.events.emit(
            Ev::normal(
                reason::HOST_STARTED,
                format!("daemon started: {adopted} machines adopted, {stopped} not handed over and {gone} gone marked stopped, {swept} leftovers swept"),
            )
            .data(json!({
                "version": briqyard_version::VERSION, "vmm_version": m.inner.vmm.version(),
                "machines": machines, "adopted": adopted, "stopped": stopped, "gone": gone,
                "swept": swept,
            })),
        );
        let watch = m.clone();
        tokio::spawn(async move { watch.storage_watch().await });
        for probe in m.inner.cfg.conditions.probes.clone() {
            let watch = m.clone();
            tokio::spawn(async move { watch.probe_watch(probe).await });
        }
        // Backups a previous process was making: their streams have no record. Read now, before
        // a backup of this process writes a marker; the store is asked off the start's path.
        let left = m.attempts_left();
        if !left.is_empty() {
            let settle = m.clone();
            tokio::spawn(async move { settle.settle_attempts(left).await });
        }
        // Before the recovery gate: a failed disk matters most on a host that does not recover.
        tokio::spawn(m.inner.host_health.clone().run());
        if m.recovery_fault().is_some() {
            // Nothing is reconciled against records that recovery could not settle.
            return Ok(m);
        }
        tokio::spawn(egress::run(m.clone()));
        m.resume_recovery_workers().await;
        m.start_stopped_by_host();
        let sleeper = m.clone();
        tokio::spawn(async move { sleeper.sleeper().await });
        Ok(m)
    }

    // Shared by new and the fake-host startup tests; keep all durable backing recovery here.
    pub(super) async fn load_backing_at_start(&self) -> Result<()> {
        crate::assignment_compatibility::stopped_move_floor_present(&self.inner.cfg.state_dir())?;
        let phase = std::time::Instant::now();
        self.load()?;
        startup_phase("load", phase);
        let mut recovered: Vec<_> = self
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .map(|entry| {
                let rec = entry.snapshot();
                fc::RecoveryMachine {
                    id: rec.id,
                    pid: rec.pid,
                }
            })
            .collect();
        let parked: Vec<_> = self
            .inner
            .stopped_moves
            .lock()
            .unwrap()
            .keep_ids()
            .cloned()
            .collect();
        recovered.extend(
            parked
                .iter()
                .cloned()
                .map(|id| fc::RecoveryMachine { id, pid: 0 }),
        );
        let phase = std::time::Instant::now();
        if let Err(err) = self.inner.vmm.initialize_recovery(&recovered).await {
            self.recovery_failed("native recovery barrier", err);
        } else {
            for id in parked {
                if let Err(err) = self.inner.vmm.recover_stopped(&id).await {
                    self.recovery_failed("stopped move native quiescence", err);
                    break;
                }
            }
        }
        startup_phase("initialize_recovery", phase);
        let unsupported = self.unsupported_policy_records();
        if !unsupported.is_empty() {
            self.recovery_failed(
                "gateway policy ownership",
                anyhow!(
                    "machines {} are not cold-born and depend on a gateway loaded policy",
                    unsupported.join(", ")
                ),
            );
        }
        if self.recovery_fault().is_some() {
            return Ok(());
        }
        let phase = std::time::Instant::now();
        let step = std::time::Instant::now();
        self.refresh_memory_host().await;
        startup_phase("refresh_memory_host", step);
        let step = std::time::Instant::now();
        self.recover_assigned_update_backing().await?;
        startup_phase("recover_assigned_update_backing", step);
        let step = std::time::Instant::now();
        self.prepare_assigned_reboot_exits().await?;
        startup_phase("prepare_assigned_reboot_exits", step);
        let step = std::time::Instant::now();
        self.verify_assigned_run_backing().await?;
        startup_phase("verify_assigned_run_backing", step);
        startup_phase("backing recovery", phase);
        Ok(())
    }

    pub(super) async fn recover_and_sweep_at_start(&self) -> Result<(usize, usize, usize, usize)> {
        self.recover_warm_names()?;
        if self.recovery_fault().is_some() {
            return Ok((0, 0, 0, 0));
        }
        let recovered = async {
            let phase = std::time::Instant::now();
            let (adopted, stopped, gone) = self.recover().await?;
            self.recover_lineages().await;
            tracing::info!(
                phase = "adoption",
                adopted,
                stopped,
                gone,
                elapsed_ms = phase.elapsed().as_millis() as u64,
                "startup phase"
            );
            let swept = self.sweep_orphans().await?;
            self.reap_terminal_move_backing().await;
            self.inner.vmm.open_recovery()?;
            Ok::<_, anyhow::Error>((adopted, stopped, gone, swept))
        }
        .await;
        Ok(recovered.unwrap_or_else(|err| {
            self.recovery_failed("startup recovery", err);
            (0, 0, 0, 0)
        }))
    }

    /// An anomaly in the VMM domain or in what a previous daemon left must not take the host
    /// down for every namespace (a restart loop): the daemon serves what runs, starts
    /// nothing, and says why. Admission stays refused; service timeouts restart only after
    /// singleton membership returns, and other anomalies require operator recovery.
    pub(super) fn recovery_failed(&self, what: &str, err: anyhow::Error) {
        tracing::error!(err = %format!("{err:#}"), "{what} unresolved: managed spawning stays closed");
        *self.inner.recovery_fault.lock().unwrap() = Some("recovery_unresolved");
    }

    pub(crate) fn recovery_fault(&self) -> Option<&'static str> {
        *self.inner.recovery_fault.lock().unwrap()
    }

    pub fn host_id(&self) -> &str {
        &self.inner.host_id
    }

    /// Reads the records. A namespace whose subnet index is outside `network.range`, or an
    /// endpoint whose port is outside `ingress.tcp_ports`, is refused here, with the fix, rather than found by the first request that needs its subnet. The
    /// event log goes on past every machine's version.
    pub(super) fn load(&self) -> Result<()> {
        self.load_records(false)
    }

    pub(super) fn load_records(&self, read_only: bool) -> Result<()> {
        let st = &self.inner.store;
        let moves = stopped_moves::MoveReaders::load(st, &self.inner.host_id)?;
        moves.check_address_range(&self.inner.range)?;
        let namespaces = st.list::<NamespaceRec>(crate::store::NAMESPACES)?;
        for rec in &namespaces {
            moves.check_namespace_reservation(rec)?;
        }
        if !read_only && moves.has_custody() {
            moves.check_at_load(&st.list("machines")?, &st.list("endpoints")?)?;
        }
        self.recover_move_compute(&moves)?;
        *self.inner.stopped_moves.lock().unwrap() = moves;
        for mut rec in namespaces {
            if rec.quota_version == 0 && !read_only {
                // A record from before quota versions: a reader can only hold a version
                // above 0, so it gets one, written as any quota write is.
                rec.quota_version = quotas::fresh_quota_version();
                st.put_durable(crate::store::NAMESPACES, &rec.id, &rec)?;
            }
            let subnet = self.inner.range.subnet(rec.subnet_index).with_context(|| {
                format!(
                    "namespace {}: widen network.range back, or remove the namespace",
                    rec.id
                )
            })?;
            self.inner
                .namespaces
                .lock()
                .unwrap()
                .insert(rec.id.clone(), Namespace::new(rec, subnet));
        }
        if !read_only {
            // A record read here may be one a crash left renamed and not synced: every
            // namespace answers about its quota only once a sync of the directory has worked.
            if let Err(e) = st.sync_dir(crate::store::NAMESPACES) {
                tracing::warn!(error = %format!("{e:#}"), "namespaces directory sync failed at startup");
                let ids: Vec<_> = self
                    .inner
                    .namespaces
                    .lock()
                    .unwrap()
                    .keys()
                    .cloned()
                    .collect();
                self.inner.quota_unsynced.lock().unwrap().extend(ids);
            }
            self.recover_assigned_runs()?;
            self.recover_destination_assignments()?;
            self.recover_launch_transitions()?;
        }
        let records = st.list::<Record>("machines")?;
        let endpoints = st.list::<EndpointRec>("endpoints")?;
        let records: Vec<_> = {
            let moves = self.inner.stopped_moves.lock().unwrap();
            moves.check_at_load(&records, &endpoints)?;
            records
                .into_iter()
                .filter(|r| {
                    if moves.hides_machine(&r.id) {
                        self.inner.events.floor(r.version);
                        false
                    } else {
                        true
                    }
                })
                .collect()
        };
        let records = if read_only {
            records
        } else {
            self.recover_launch_holds(&records)?;
            // An address is one record's at a time: a `destroying` record whose address another
            // holds is a destroyed machine's, written back after its destroy by an older daemon.
            // Its destroy ran; another would take the address's counters, and its limits, from
            // the machine that holds it now. Removed, nothing else done.
            let held: std::collections::HashSet<String> = records
                .iter()
                .filter(|r| r.state != state::DESTROYING && !r.ip.is_empty())
                .map(|r| r.ip.clone())
                .collect();
            let (records, stale): (Vec<Record>, Vec<Record>) = records.into_iter().partition(|r| {
                r.launch_identity.is_some() || r.state != state::DESTROYING || !held.contains(&r.ip)
            });
            for r in stale {
                st.delete("machines", &r.id)?;
                tracing::warn!(
                    machine = r.id,
                    ip = r.ip,
                    "record of a destroyed machine, written back after its destroy: removed"
                );
            }
            records
        };
        for mut r in records {
            r.migrate();
            self.inner.events.floor(r.version);
            let id = r.id.clone();
            self.inner
                .machines
                .lock()
                .unwrap()
                .insert(id, Entry::new(r, self.inner.events.clone()));
        }
        if !read_only {
            self.recover_sandbox_assignments()?;
            self.drop_renamed_leftovers()?;
        }
        // An endpoint port outside the range would listen where the daemon's table does not
        // hold it for `allowed_clients`: refused, like a namespace outside `network.range`.
        let spec = &self.inner.cfg.ingress.tcp_ports;
        let (lo, hi) = port_range(spec).map_err(|e| anyhow!("{e}"))?;
        for ep in endpoints {
            if let Some(p) = ep.host_port.filter(|p| !(lo..=hi).contains(p)) {
                bail!(
                    "endpoint {} (machine {}) holds host port {p}, outside ingress.tcp_ports \
                     {spec}: put the range back, or remove the endpoint",
                    ep.id,
                    ep.machine_id
                );
            }
            self.inner
                .endpoints
                .lock()
                .unwrap()
                .insert(ep.id.clone(), ep);
        }
        Ok(())
    }

    /// Machines a previous daemon left running: adopted when their Firecracker is still up
    /// and answering, else ended (only a process that still carries the machine's id is
    /// killed: after a reboot the pid is someone else's) and marked stopped by the host, so
    /// the next use wakes them. A create it left is failed (ADR 0048). Destroys cut short are
    /// resumed by the sleeper's tick. How many were adopted, and how many marked stopped.
    pub(super) async fn recover(&self) -> Result<(usize, usize, usize)> {
        let entries: Vec<Arc<Entry>> = self
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        let (mut adopted, mut stopped, mut gone) = (0, 0, 0);
        let ready = self.take_handed_ready();
        for e in entries {
            let rec = e.snapshot();
            if rec.resuspend_intent.is_some() && rec.state == state::STOPPING {
                if self.recover_resuspend(&e, ready.contains(&rec.id)).await? {
                    adopted += 1;
                } else {
                    stopped += 1;
                }
                continue;
            }
            if rec.assigned_run.is_some() {
                if self.recover_current_run(&e).await {
                    adopted += 1;
                } else {
                    stopped += 1;
                }
                continue;
            }
            if rec.launch_identity.is_some() {
                if self.recover_creation_update_stopped(&e).await? {
                    stopped += 1;
                    continue;
                }
                if self.recover_assigned_launch(&e).await {
                    adopted += 1;
                } else {
                    stopped += 1;
                }
                continue;
            }
            if warm::ready_slot(&rec) {
                if self.recover_warm_slot(&e).await {
                    adopted += 1;
                } else {
                    stopped += 1;
                }
                continue;
            }
            if !matches!(
                rec.state.as_str(),
                state::RUNNING | state::STARTING | state::STOPPING
            ) || rec
                .clone_origin
                .as_ref()
                .is_some_and(|o| o.stage != templates::CloneStage::Active)
            {
                self.inner.vmm.recover_stopped(&rec.id).await?;
            }
            // Its create's task went with the previous daemon. One from an image is taken up
            // again, its partial disks gone first: the record holds what it needs. What a fork
            // or a restore was made from is not on the record: failed, for the caller to create
            // again, and nothing a person must look at (ADR 0048).
            if rec
                .clone_origin
                .as_ref()
                .is_some_and(|o| o.stage != templates::CloneStage::Active)
            {
                self.recover_incomplete_clone(&e).await;
                continue;
            }
            if rec.state == state::CREATING {
                // Resume admitted create work only after the startup gate opens.
                continue;
            }
            if !matches!(
                rec.state.as_str(),
                state::RUNNING | state::STARTING | state::STOPPING
            ) {
                continue;
            }
            if rec.state == state::RUNNING
                && rec.pid > 0
                && self.adopt(&e, rec.pid, ready.contains(&rec.id)).await?
            {
                adopted += 1;
                continue;
            }
            if rec.warm_slot.is_some() {
                self.inner.vmm.recover_stopped(&rec.id).await?;
                self.recover_incomplete_clone(&e).await;
                stopped += 1;
                continue;
            }
            // Its process still there but not answering for it (not handed over), or gone: it
            // exited while no daemon ran.
            let alive =
                rec.pid > 0 && self.inner.vmm.machine_of(rec.pid).as_deref() == Some(&rec.id);
            let why = match alive {
                true => {
                    stopped += 1;
                    "left running by a previous daemon that could not hand it over: stopped"
                }
                false => {
                    gone += 1;
                    "its process ended while no daemon ran: stopped"
                }
            };
            self.inner.vmm.recover_stopped(&rec.id).await?;
            let _ = self.unplug(&rec.id, &rec.ip).await;
            e.set_state(state::STOPPED, |r| {
                r.stopped_reason = stop::HOST.into();
                r.pid = 0;
                r.stopped_at = Some(Utc::now());
                Some(Ev::warning(reason::STOPPED, why).data(json!({"reason": stop::HOST})))
            });
            tracing::warn!(
                machine = rec.id,
                "machine left running by a previous daemon, marked stopped"
            );
            let _ = self.save(&e);
        }
        Ok((adopted, stopped, gone))
    }

    /// No create or gateway start is dispatched until native recovery and orphan teardown
    /// are complete and the factory opens its managed-spawn gate.
    pub(super) async fn resume_recovery_workers(&self) {
        let adopted: Vec<_> = self
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        for entry in adopted {
            let pending = entry.pending_adoption.lock().unwrap().take();
            if let Some((vm, ready)) = pending {
                self.watch(&entry, &vm);
                if !warm::ready_slot(&entry.snapshot()) && !*vm.exited.borrow() {
                    let (_, _, generation) = self.reset_probes(&entry);
                    if ready {
                        entry.probe.lock().unwrap().ready = true;
                    }
                    self.spawn_probes(&entry, &vm, generation, false);
                }
            }
        }
        let creates: Vec<_> = self
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .filter(|entry| {
                let rec = entry.snapshot();
                rec.state == state::CREATING && rec.clone_origin.is_none()
            })
            .cloned()
            .collect();
        for entry in creates {
            self.recover_create(&entry).await;
        }
        for gw in self.gateways_out_of_step(false) {
            let (m, namespace) = (self.clone(), gw.snapshot().namespace);
            tokio::spawn(async move {
                if let Err(err) = m.ensure_gateway(&namespace, None).await {
                    tracing::warn!(namespace, err = %err, "gateway an adopted machine needs");
                }
            });
        }
        for gw in self.adopted_bound_gateways() {
            let (m, namespace) = (self.clone(), gw.snapshot().namespace);
            tokio::spawn(async move {
                if let Err(err) = m.ensure_gateway(&namespace, None).await {
                    tracing::warn!(namespace, err = %err, "adopted gateway policy readback");
                }
            });
        }
    }

    /// Admission precedes partial-disk cleanup; closed startup work leaves its source alone.
    pub(in crate::machine) async fn recover_create(&self, e: &Arc<Entry>) {
        let scope = match self.inner.zfs.io_scope() {
            Ok(scope) => scope,
            Err(error) => {
                tracing::warn!(err = %error, "create recovery admission closed");
                return;
            }
        };
        scope
            .run(async {
                let rec = e.snapshot();
                match self.clone_readers() {
                    Ok(readers) if readers.iter().any(|r| r.destination == rec.id || r.source_machine == rec.id) => {
                        tracing::warn!(machine = rec.id, "incomplete clone with memory reference retained for reconciliation");
                        return;
                    }
                    Err(error) => {
                        tracing::error!(err = %error, "clone references unreadable: create recovery deferred");
                        return;
                    }
                    _ => {}
                }
                // A policy fork is never taken up from its image, whatever else it says (ADR 0176).
                if !rec.from_source && rec.policy_fork.is_none() {
                    let child_scope = match self.inner.zfs.io_scope() {
                        Ok(scope) => scope,
                        Err(error) => {
                            tracing::warn!(err = %error, "create recovery reservation failed");
                            return;
                        }
                    };
                    let z = &self.inner.zfs;
                    if z.exists(&rec.dataset()).await.unwrap_or(false) {
                        if let Err(err) = z.destroy(&rec.dataset()).await {
                            tracing::warn!(machine = rec.id, err = %err, "disks of a cut create");
                        }
                    }
                    tracing::info!(machine = rec.id, "create cut by a restart, taken up again");
                    self.spawn_make_admitted(child_scope, e.clone(), Make::Image);
                } else {
                    let why = "its create was cut short by a restart of the host's daemon";
                    tracing::warn!(machine = rec.id, "{why}");
                    self.create_failed(e, reason::CREATE_FAILED, why.into())
                        .await;
                }
            })
            .await;
    }

    /// Resources a previous daemon left with no record to own them: a crash between a resource
    /// and its record, or a destroy cut short. A Firecracker nobody knows is ended; its run
    /// directory, jail, TAP and disks go. Done once at start, so nothing leaks for good. How
    /// many it found.
    pub(super) async fn sweep_orphans(&self) -> Result<usize> {
        let mut known: std::collections::HashSet<String> = self
            .inner
            .machines
            .lock()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        known.extend(self.inner.stopped_moves.lock().unwrap().keep_ids().cloned());
        // Read intents predate staging/load. Retain both sides on ambiguous recovery;
        // even a recordless VMM may still fault its private artifact mapping.
        match self.clone_readers() {
            Ok(readers) => {
                for reader in readers {
                    known.insert(reader.source_machine);
                    known.insert(reader.destination);
                }
            }
            Err(error) => {
                tracing::error!(err = %error, "clone references unreadable: orphan cleanup deferred");
                return Err(error.context("clone references before orphan settlement"));
            }
        }
        // Every update names a machine that load kept (it refuses a journal without its record),
        // so only an unreadable journal matters here.
        if let Err(error) = self.assigned_update_machines() {
            tracing::error!(err = %error, "assigned updates unreadable: orphan cleanup deferred");
            return Err(error.context("assigned updates before orphan settlement"));
        }
        let known_ids: Vec<_> = known.iter().cloned().collect();
        let mut swept = self.inner.vmm.prepare_orphans(&known_ids).await?;
        let phase = std::time::Instant::now();
        if let Ok(mut rd) = tokio::fs::read_dir(self.inner.cfg.run_dir()).await {
            while let Ok(Some(e)) = rd.next_entry().await {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with("m_") && !known.contains(&name) {
                    let _ = tokio::fs::remove_dir_all(e.path()).await;
                    tracing::warn!(machine = name, "run directory with no record, removed");
                    swept += 1;
                }
            }
        }
        let jails = self.inner.cfg.jail_base().join("firecracker");
        if let Ok(mut rd) = tokio::fs::read_dir(&jails).await {
            while let Ok(Some(e)) = rd.next_entry().await {
                let name = e.file_name().to_string_lossy().into_owned();
                let id = name.replacen("m-", "m_", 1);
                if name.starts_with("m-") && !known.contains(&id) {
                    let _ = tokio::fs::remove_dir_all(e.path()).await;
                    tracing::warn!(machine = id, "jail with no record, removed");
                    swept += 1;
                }
            }
        }
        if let Ok(taps) = self.inner.net.list_taps().await {
            let owned: std::collections::HashSet<String> =
                known.iter().map(|id| netw::tap_name(id)).collect();
            for t in taps {
                if !owned.contains(&t) {
                    let _ = self.inner.net.delete_link(&t).await;
                    tracing::warn!(tap = t, "tap with no record, removed");
                    swept += 1;
                }
            }
        }
        // Every `m/<id>`, with its disks or none: a create cut between its dataset and its
        // first disk leaves it empty.
        if let Ok(children) = self.inner.zfs.children("m").await {
            for id in children.iter().filter_map(|c| c.strip_prefix("m/")) {
                if !known.contains(id) {
                    match self.inner.zfs.destroy(&format!("m/{id}")).await {
                        Ok(()) => {
                            tracing::warn!(machine = id, "dataset with no record, destroyed");
                            swept += 1;
                        }
                        Err(err) => {
                            tracing::warn!(machine = id, err = %err, "dataset with no record")
                        }
                    }
                }
            }
        }
        // A restore cut short goes on; a snapshot or a retired disk nothing needs goes: a
        // fork's that outlived the fork, one taken when the daemon died before its record.
        swept += self.tidy_at_start().await;
        tracing::info!(
            phase = "orphan artifacts",
            elapsed_ms = phase.elapsed().as_millis() as u64,
            "startup phase"
        );
        if swept > 0 {
            tracing::info!(swept, "orphans swept at start");
        }
        Ok(swept)
    }

    /// Takes over a VMM a previous daemon left running (it crashed; a shutdown suspends
    /// them instead), when the VMM still answers for the machine.
    ///
    /// `ready`: the previous daemon handed it over ready (ADR 0051). Its probes still start
    /// over, and failing them as often as a failure threshold takes that back.
    pub(super) async fn adopt(&self, e: &Arc<Entry>, pid: u32, ready: bool) -> Result<bool> {
        let rec = e.snapshot();
        let dir = self.inner.cfg.run_dir().join(&rec.id);
        let jail = self.jail_for(&rec);
        let Some(vm) = self
            .inner
            .vmm
            .adopt(&rec.id, &dir, jail.as_ref(), pid, e.disk_io.clone())
            .await
        else {
            return Ok(false);
        };
        if self.verify_live_launch(e, &vm).is_err() {
            return Ok(false);
        }
        self.finish_adoption(e, vm, ready).await?;
        Ok(true)
    }

    pub(super) async fn finish_adoption(
        &self,
        e: &Arc<Entry>,
        vm: fc::Vm,
        ready: bool,
    ) -> Result<()> {
        let rec = e.snapshot();
        let pid = vm.pid;
        let publication = self.begin_execution_mutation(
            std::slice::from_ref(&rec.namespace),
            execution_fence::MutationMode::Broaden,
        )?;
        let bound = rec
            .boot_incarnation
            .as_ref()
            .zip(vm.incarnation.as_ref())
            .is_some_and(|(saved, actual)| saved == actual);
        e.identity_trusted.store(bound, Relaxed);
        let identity = fc::BootIdentity::after_adoption(
            rec.boot_identity.as_ref(),
            vm.boot_identity.as_ref(),
            bound,
        );
        if identity != rec.boot_identity {
            e.rec.lock().unwrap().boot_identity = identity;
        }
        *e.live.lock().unwrap() = Some(vm.clone());
        self.retain_adopted_memory_policy(e, &vm);
        *e.stop_req.lock().unwrap() = None;
        *e.pending_adoption.lock().unwrap() = Some((vm, ready));
        e.note(
            Ev::normal(
                reason::ADOPTED,
                format!("pid {pid}, left running by a previous daemon, taken over"),
            )
            .data(json!({"pid": pid})),
        );
        // Errors abort recovery, never fall through to the failed-adoption stop path.
        // The factory and live entry retain ownership of this proven process.
        self.save_execution_publication(e)?;
        self.finish_execution_mutation(&publication)?;
        tracing::info!(
            machine = rec.id,
            pid,
            "adopted a machine left running by a previous daemon"
        );
        Ok(())
    }

    /// Settles the machine's state once its process is gone.
    pub(super) fn watch(&self, e: &Arc<Entry>, vm: &fc::Vm) {
        let (m, e, pid, mut exited) = (self.clone(), e.clone(), vm.pid, vm.exited.clone());
        let gateway = e
            .rec
            .lock()
            .unwrap()
            .gateway_policy
            .is_some()
            .then(|| vm.clone());
        tokio::spawn(async move {
            if exited.wait_for(|gone| *gone).await.is_ok() {
                match gateway.as_ref() {
                    Some(vm) => m.settle_exact_exit(&e, pid, Some(vm)).await,
                    None => m.settle_exit(&e, pid).await,
                }
                m.retire_after_exit(&e).await;
            } else {
                tracing::warn!(
                    machine = e.snapshot().id,
                    "VMM exit proof unavailable; live ownership retained"
                );
            }
        });
    }

    /// Starts again the machines the host stopped (the last shutdown suspended them, or a
    /// previous daemon could not hand them over) whose sleep window has not run out: what ran
    /// before the daemon went down runs once it is back, used or not (ADR 0027). Detached,
    /// through the boot gate; a gateway is started by what needs it.
    pub(super) fn start_stopped_by_host(&self) {
        let pending_creation = match self.creation_update_machines() {
            Ok(machines) => machines,
            Err(error) => {
                tracing::warn!(%error, "automatic host starts withheld: assigned update authority unreadable");
                return;
            }
        };
        let now = Utc::now();
        let left: Vec<Arc<Entry>> = self
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .filter(|e| {
                let r = e.rec.lock().unwrap();
                (r.launch_identity.is_none()
                    || (self.assigned_lifecycle(&r)
                        && r.assigned_run
                            .as_ref()
                            .is_none_or(|run| run.phase == assignments::runs::Phase::Settled)))
                    && !pending_creation.contains(&r.id)
                    && stopped_by_host(&r)
                    && !self.idle_due(&r, now)
            })
            .cloned()
            .collect();
        for e in left {
            let m = self.clone();
            tokio::spawn(async move {
                if m.assigned_lifecycle(&e.snapshot()) {
                    if stopped_by_host(&e.snapshot()) {
                        let _ = m.start_assigned_boxed(&e, false).await;
                    }
                    return;
                }
                let _turns = e.lock_for_start().await;
                // A call may have moved it meanwhile (a wake, a stop, a destroy).
                if !stopped_by_host(&e.snapshot()) {
                    return;
                }
                if let Err(err) = m.start_entry(&e, false).await {
                    tracing::warn!(machine = e.snapshot().id, err = %err, "start again after the daemon's start");
                }
            });
        }
    }
}

fn startup_phase(phase: &str, since: std::time::Instant) {
    tracing::info!(
        phase,
        elapsed_ms = since.elapsed().as_millis() as u64,
        "startup phase"
    );
}

/// The address TCP endpoints are reported at: `ingress.advertise`, else a bind address that
/// names one, else the egress interface's.
pub(super) fn advertise_address(advertise: &str, bind: &str, host_ip: Option<Ipv4Addr>) -> String {
    if !advertise.is_empty() {
        return advertise.into();
    }
    if !bind.is_empty() && bind != "0.0.0.0" {
        return bind.into();
    }
    host_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| bind.into())
}

/// The first IPv4 address of an interface.
async fn host_ip(interface: &str) -> Option<Ipv4Addr> {
    let out = crate::host_process::command("ip")
        .args(["-4", "-o", "addr", "show", "dev", interface])
        .output()
        .await
        .ok()?;
    inet_of(&String::from_utf8_lossy(&out.stdout))
}

pub(super) fn host_memory_mb() -> u32 {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| meminfo_total_mb(&s))
        .unwrap_or(4096)
}

/// MemTotal from `/proc/meminfo`, in MB.
pub(super) fn meminfo_total_mb(text: &str) -> Option<u32> {
    text.lines()
        .find(|l| l.starts_with("MemTotal:"))
        .and_then(|l| {
            l.split_whitespace()
                .nth(1)
                .and_then(|kb| kb.parse::<u64>().ok())
        })
        .map(|kb| (kb / 1024) as u32)
}

/// What the host hands out when the configuration does not say: its memory less what it
/// keeps for itself and its other services (`capacity.reserved_memory_mb`, 2 GB) and less the
/// ZFS cache's ceiling when one is set (ADR 0028); zero means no allocatable memory.
pub(super) fn default_memory_mb(host_mb: u32, reserved_mb: u32, arc_max_mb: u32) -> u32 {
    host_mb
        .saturating_sub(reserved_mb)
        .saturating_sub(arc_max_mb)
}

/// Four shared vCPUs a hardware thread, less the threads kept for the host's other services
/// (`capacity.reserved_threads`), at least one thread's.
pub(super) fn default_vcpus(threads: u32, reserved: u32) -> u32 {
    threads.saturating_sub(reserved).max(1) * 4
}

/// Boots at once when the configuration does not say: one and a half times the hardware
/// threads, at least 2 (ADR 0129). A boot does not keep a thread busy all the way through, so a
/// few more boots than threads keep the CPUs full; many more only share them.
pub(super) fn default_boots_at_once(threads: u32) -> u32 {
    (threads.saturating_mul(3) / 2).max(2)
}

/// The ZFS cache's ceiling (`zfs_arc_max`, the bootstrap sets it), in MB; 0 when it is the
/// module's default, which the cache gives back under pressure.
pub(super) fn arc_max_mb() -> u32 {
    std::fs::read_to_string("/sys/module/zfs/parameters/zfs_arc_max")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|b| (b >> 20) as u32)
        .unwrap_or(0)
}

/// The first IPv4 address in `ip -4 -o addr show` output.
pub(super) fn inet_of(text: &str) -> Option<Ipv4Addr> {
    let f: Vec<&str> = text.split_whitespace().collect();
    let i = f.iter().position(|w| *w == "inet")?;
    f.get(i + 1)?.split('/').next()?.parse().ok()
}
