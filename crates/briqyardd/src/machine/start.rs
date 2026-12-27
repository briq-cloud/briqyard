//! Starting a machine: the checks, the boot, and what the boot is made of (kernel arguments, jail, config drive).

use super::*;

impl Manager {
    pub async fn start(&self, id: &str, at: Option<u64>) -> Result<api::Machine, MError> {
        let e = self.own_entry(id)?;
        if self.assigned_lifecycle(&e.snapshot()) {
            self.start_assigned_public(&e, at, false, true).await?;
            return Ok(self.view(&e));
        }
        self.ordinary_operation(&e.snapshot())?;
        let _turns = e.lock_once_stopped(false).await;
        self.check_version(&e, at)?;
        let current = e.snapshot().state;
        match current.as_str() {
            state::CREATING => return self.creating(&e),
            state::RUNNING => {}
            other => {
                self.start_entry_inner(
                    &e,
                    true,
                    matches!(other, state::CREATED | state::STOPPED),
                    None,
                )
                .await?
            }
        }
        Ok(self.view(&e))
    }

    /// A start or a wake of a machine whose create is pulling its image (its lock is held
    /// from then on, so it is never seen here later): its create starts it once made, its
    /// memory taken now as a create's is (ADR 0048). The machine as it is, `creating`.
    pub(super) fn creating(&self, e: &Entry) -> Result<api::Machine, MError> {
        let r = e.snapshot();
        if r.start {
            return Ok(self.view(e));
        }
        {
            let machines = self.inner.machines.lock().unwrap();
            // The machine and its volume are counted already: its size is what it adds.
            if let Some(x) =
                self.quota_refusal(&machines, &r.namespace, &api::Size::default(), &r.size)
            {
                drop(machines);
                e.note(x.event(format!("start refused: {x}")));
                return Err(MError::Quota(x.to_string()));
            }
            let (used, _) = self.committed_with_moves(&machines, None);
            self.memory_admission(&machines)?;
            admit(
                used.memory_mb,
                self.capacity().memory_mb,
                host_memory(r.size.memory_mb)?,
            )?;
            admit_cpu(
                used.cpu_millis(),
                self.capacity().cpu_millis(),
                r.size.cpu_millis(),
            )?;
            e.rec.lock().unwrap().start = true;
            self.queue_accepted_start(e);
        }
        self.save(e)?;
        Ok(self.view(e))
    }

    /// Starts a machine that went to sleep, that the host stopped or whose process ended;
    /// one stopped on purpose stays stopped.
    pub async fn wake(&self, id: &str, at: Option<u64>) -> Result<api::Machine, MError> {
        let e = self.own_entry(id)?;
        if self.assigned_lifecycle(&e.snapshot()) {
            self.start_assigned_public(&e, at, true, true).await?;
            return Ok(self.view(&e));
        }
        self.ordinary_operation(&e.snapshot())?;
        let _turns = e.lock_once_stopped(false).await;
        self.check_version(&e, at)?;
        let r = e.snapshot();
        match r.state.as_str() {
            state::RUNNING => {
                e.touch();
                return Ok(self.view(&e));
            }
            state::CREATING => return self.creating(&e),
            state::STOPPED if r.stopped_reason == stop::USER => {
                return Err(MError::NotRunning("stopped on request".into()))
            }
            state::ERROR => return Err(MError::BadState(r.state)),
            _ => {}
        }
        self.start_entry(&e, true).await?;
        Ok(self.view(&e))
    }

    /// `start_entry` behind a boxed future: the restart path recurses through a spawned task,
    /// and the compiler needs the cycle broken somewhere.
    pub(super) fn start_boxed<'a>(
        &'a self,
        e: &'a Arc<Entry>,
        asked: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), MError>> + Send + 'a>> {
        Box::pin(self.start_entry(e, asked))
    }

    /// Boots the machine. Called with the entry's lock held, on a machine that is not up:
    /// one being destroyed is refused here, whoever asks (a start, a wake, a restart).
    /// `asked`: a caller asked for this run (a create, a start, a wake), not the restart
    /// policy; its startup probe failing is a failed boot (ADR 0022).
    pub(super) fn start_entry<'a>(
        &'a self,
        e: &'a Arc<Entry>,
        asked: bool,
    ) -> impl std::future::Future<Output = Result<(), MError>> + Send + 'a {
        self.start_entry_inner(e, asked, false, None)
    }

    pub(super) async fn start_entry_inner(
        &self,
        e: &Arc<Entry>,
        asked: bool,
        certify_memory_refusal: bool,
        move_intent: Option<&api::move_writer::Intent>,
    ) -> Result<(), MError> {
        match move_intent {
            None => self.check_move_entry(e)?,
            Some(_) => self.check_move_custody(e)?,
        }
        self.check_gateway_isolation(e)?;
        // In the host's boot queue from here to the gate, a create's place included.
        let _queued = self.boot_queued(e);
        self.settle_stopped_update(e)?;
        self.refresh_launch_reservation(e);
        let cfg = &self.inner.cfg;
        let rec = e.snapshot();
        if rec.launch_identity.is_some()
            && !(rec.state == state::CREATING
                && rec.pid == 0
                && rec.boot_incarnation.is_none()
                && rec
                    .warm_slot
                    .as_ref()
                    .is_some_and(|slot| slot.claimed.is_none())
                && rec.clone_origin.as_ref().is_some_and(|origin| {
                    origin.stage == templates::CloneStage::Reserved && origin.sandbox.is_none()
                }))
        {
            return Err(MError::Conflict(
                "assigned or previously launched VMM cannot enter ordinary cold start".into(),
            ));
        }
        self.validate_launch_record(&rec)?;
        // A clone that failed its resume hook never restores again: a second start would
        // bring the same identity and entropy back.
        if rec.clone_origin.is_some() && rec.error_reason == reason::CLONE_HOOK_FAILED {
            return Err(MError::Conflict(
                "this clone failed its resume hook and cannot start again; destroy it and clone the template again".into(),
            ));
        }
        match rec.state.as_str() {
            // `creating`: the create's own start (`make`), its lock held throughout.
            state::CREATING | state::CREATED | state::STOPPED | state::ERROR => {}
            other => return Err(MError::BadState(other.into())),
        }
        if rec.state == state::ERROR && !rec.has_disks() {
            return Err(made_never(&rec));
        }
        self.check_host_size(
            rec.pending
                .as_ref()
                .and_then(|p| p.size.as_ref())
                .unwrap_or(&rec.size),
        )?;
        // A pending change's image is pulled and built before anything moves (ADR 0024): a
        // failure is the boot's, and the change waits for the next start.
        let image = match rec.pending.as_ref().and_then(|p| p.image.clone()) {
            Some(reference) => match self.inner.images.ensure(&reference).await {
                Ok(im) => Some(im),
                Err(err) => {
                    self.inner.stats.starts_failed.fetch_add(1, Relaxed);
                    return Err(self.boot_failed(e, format!("image {reference}: {err:#}")));
                }
            },
            None => None,
        };
        Self::check_policy_fork_start(&rec)?;
        // Resolved before anything moves: a `via` whose machine is gone refuses the start.
        let policy = self.policy_for(&rec)?;
        let attachment = *e.egress_attachment.lock().unwrap();
        if attachment.owned().is_some() {
            self.unplug(&rec.id, &rec.ip)
                .await
                .context("revoke previous start's network attachment")?;
        }
        // Cover the whole boot publication, not only its network attachment. A scoped
        // resource snapshot must not observe a trusted run before its record is durable.
        let publication = self.begin_execution_mutation(
            std::slice::from_ref(&rec.namespace),
            execution_fence::MutationMode::Broaden,
        )?;
        // Through the namespace's gateway: it runs first, and the namespace's lock is kept until
        // this machine is `starting`, which is what the sleeper looks for.
        let gateway_turn = match self.uses_gateway(&rec.namespace, &rec.egress) {
            true => {
                let required = rec.egress.gateway_policy.as_ref();
                let turn = match self.ensure_gateway(&rec.namespace, required).await {
                    Ok(turn) => turn,
                    Err(err) => {
                        if matches!(err, MError::Capacity(_) | MError::Quota(_)) {
                            self.finish_execution_mutation(&publication)?;
                        }
                        return Err(self.gateway_failed(e, err));
                    }
                };
                // The proof must still be of the process that runs now, as the machine is reserved.
                self.gateway_still_verified(&rec.namespace, required)
                    .map_err(|err| self.gateway_failed(e, err))?;
                Some(turn)
            }
            false => None,
        };
        let reserving = crate::profile::span("reserve", &rec.id);
        if let Err(err) = self.reserve_with_provenance(e, image, certify_memory_refusal) {
            self.finish_execution_mutation(&publication)?;
            return Err(err.into());
        }
        drop(gateway_turn);
        let _ = self.save(e);
        drop(reserving);
        // The host's fault (a network, disk or Firecracker error): the machine ends in
        // `error` and the caller gets a 500.
        let fail = |err: anyhow::Error| -> MError {
            self.inner
                .stats
                .starts_failed
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            e.set_state(state::ERROR, |r| {
                r.error = format!("{err:#}");
                r.error_reason = reason::START_FAILED.into();
                r.stopped_at = Some(Utc::now());
                r.pid = 0;
                Some(Ev::warning(reason::START_FAILED, r.error.clone()))
            });
            let _ = self.save(e);
            MError::Other(err)
        };
        // A restore cut short first (ADR 0031), then a new image's root disk (ADR 0024).
        let rec = e.snapshot();
        // The machines they free a snapshot of are tidied apart, once the caller's lock
        // is released (ADR 0031): never another machine's lock under this one's.
        if rec.restoring.is_some() {
            let parents = self
                .finish_restore(e)
                .await
                .map_err(|err| fail(anyhow!("{err:#}")))?;
            self.tidy_later(parents);
        }
        let rec = e.snapshot();
        if rec.root_key != rec.image_key {
            let parents = self.remake_root(e).await.map_err(fail)?;
            self.tidy_later(parents);
        }
        // A named restore may just have supplied different memory provenance.
        let rec = e.snapshot();
        if rec.suspended && !self.resume_compatible(&rec) {
            e.rec.lock().unwrap().suspended = false;
            e.note(
                Ev::warning(
                    reason::STARTING,
                    "booting cold: snapshot boot identity is incompatible",
                )
                .data(json!({"resume": false, "fallback": true})),
            );
        }
        // What this boot runs: the record, the change it applied on it.
        let rec = e.snapshot();
        let t = match self.namespace_of(&rec.namespace) {
            Some(t) => t,
            None => return Err(fail(anyhow!("namespace network is gone"))),
        };
        self.validate_launch_record(&rec).map_err(fail)?;
        let quarantined = rec.template_birth.as_ref().is_some_and(|b| !b.is_service())
            || self.initial_memory_clone(&rec);
        // A bound gateway is closed to the namespace's machines before its TAP exists and stays
        // so until a readback of the process this boot makes (ADR 0143).
        self.close_gateway_gate(e).await.map_err(fail)?;
        let tapping = crate::profile::span("tap", &rec.id);
        let tap = if quarantined {
            self.inner
                .net
                .quarantine(&rec.id, self.tap_owner(&rec))
                .await
        } else {
            self.attach_network(&rec, &t, policy).await
        }
        .map_err(fail)?;
        drop(tapping);
        let preparing = crate::profile::span("config_drive", &rec.id);
        let dir = cfg.run_dir().join(&rec.id);
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|e| fail(e.into()))?;
        let config_drive = dir.join("config.tar");
        self.write_config_drive(&config_drive, &rec, &t)
            .map_err(fail)?;
        drop(preparing);
        let devices = crate::profile::span("start_devices", &rec.id);
        let root_dev = self
            .inner
            .zfs
            .device(&rec.root_dataset())
            .await
            .context("root disk")
            .map_err(fail)?;
        let data_dev = match &rec.volume {
            Some(_) => Some(
                self.inner
                    .zfs
                    .device(&rec.data_dataset())
                    .await
                    .context("data volume")
                    .map_err(fail)?,
            ),
            None => None,
        };
        drop(devices);
        // Where this boot's lines start in the console (the writer rotates it by size).
        let console_offset = console::end(&dir).unwrap_or(0);
        e.rec.lock().unwrap().console_offset = console_offset;
        let ip: Ipv4Addr = rec.ip.parse().unwrap();
        let class = self.class_of(&rec).map_err(fail)?;
        let mut boot = fc::Boot {
            id: rec.id.clone(),
            dir,
            jail: self.jail_for(&rec),
            oom_class: rec.oom_class(),
            vcpus: rec.size.vcpus,
            memory_mb: rec.size.memory_mb,
            kernel: class.map_or_else(|| cfg.kernel.clone(), |c| c.kernel.clone()),
            modules: class.and_then(|c| c.modules.clone()),
            virtualization: class.is_some_and(|c| c.nested),
            boot_args: self.boot_args(),
            config_drive,
            root: root_dev,
            data: data_dev,
            tap,
            mac: netw::mac_for(ip),
            resume: rec.suspended,
            diff_scope: rec.resuspend_class(),
            memory_clone: self.clone_backing(&rec).map_err(fail)?,
            boot_identity: rec.boot_identity.clone(),
            disk: self.disk_rate(&rec),
            disk_io: e.disk_io.clone(),
        };
        // Boots take their turn: a host asked for many at once boots a few at a time, each
        // with the whole timeout, instead of all of them crawling past it together.
        let _boot_turn = self.boot_turn(e).await.map_err(|e| fail(anyhow!(e)))?;
        // CPU time counts from what the machine's cgroup holds before this boot.
        let cpu = self
            .inner
            .vmm
            .cgroup(&rec.id)
            .await
            .map_or(0, |c| c.cpu_usec);
        e.meter.lock().unwrap().boot(cpu);
        if boot.memory_clone.is_some() {
            self.clone_stage(e, templates::CloneStage::Loading)
                .map_err(fail)?;
        }
        if !boot.resume && boot.memory_clone.is_none() {
            boot.boot_identity = self.persist_cold_identity(e).map_err(fail)?;
        }
        let booting = crate::profile::span("vmm_boot", &rec.id);
        let live = match self.boot_reserved(e, &boot).await {
            Ok(live) => live,
            Err(err)
                if boot.memory_clone.is_none()
                    && err.downcast_ref::<fc::ResumeFailed>().is_some() =>
            {
                e.note(
                    Ev::warning(reason::STARTING, format!("booting cold: {err:#}"))
                        .data(json!({"resume": false, "fallback": true})),
                );
                boot.resume = false;
                boot.boot_identity = self.persist_cold_identity(e).map_err(fail)?;
                self.boot_reserved(e, &boot).await.map_err(fail)?
            }
            Err(err) => {
                if let Some(origin) = e.rec.lock().unwrap().clone_origin.as_mut() {
                    // An error alone never proves that a spawned clone mapping exited.
                    origin.mapping_exited =
                        self.inner.vmm.launch_settlement(&rec.id) == fc::LaunchSettlement::Settled;
                }
                return Err(fail(err));
            }
        };
        drop(booting);
        {
            e.identity_trusted
                .store(live.incarnation.is_some(), Relaxed);
            *e.live.lock().unwrap() = Some(live.clone());
            self.retain_memory_policy(e, &live);
            e.launch_pending
                .store(false, std::sync::atomic::Ordering::SeqCst);
            *e.stop_req.lock().unwrap() = None;
            let mut r = e.rec.lock().unwrap();
            r.pid = live.pid;
            r.suspended = false;
            r.boot_identity = live.boot_identity.clone();
            r.boot_incarnation = live.incarnation.clone();
            if !live.resumed {
                r.boots += 1;
                r.vmm_version = self.inner.vmm.version();
            }
        }
        let _ = self.save(e);
        self.watch(e, &live);

        let clock_set = std::sync::OnceLock::new();
        let ready = Box::pin(async {
            self.persist_launch_provenance(e, &live)?;
            if self.initial_memory_clone(&e.snapshot()) {
                if e.snapshot()
                    .warm_slot
                    .as_ref()
                    .is_some_and(|s| s.claimed.is_none())
                {
                    self.prepare_warm_slot(e, &live).await
                } else {
                    self.activate_memory_clone(e, &live).await
                }
            } else if rec.template_birth.as_ref().is_some_and(|b| !b.is_service()) {
                self.template_builder_ready(
                    &live,
                    None,
                    &rec.template_birth.as_ref().unwrap().profile,
                )
                .await
            } else {
                let timeout = Duration::from_secs(cfg.boot_timeout_sec.max(10));
                if live.resumed {
                    let pong = self
                        .inner
                        .guest
                        .wait_awake(&live.vsock, timeout, &rec.id)
                        .await?;
                    let _ = clock_set.set(pong.clock_set);
                    return Ok(pong.version);
                }
                self.inner.guest.wait_ready(&live.vsock, timeout).await
            }
        });
        let readying = crate::profile::span("ready", &rec.id);
        let mut exited = live.exited.clone();
        let hook_failed = std::cell::Cell::new(false);
        let outcome = tokio::select! {
            r = ready => r.map_err(|err| {
                if err.downcast_ref::<templates::CloneHookFailed>().is_some() {
                    hook_failed.set(true);
                    return (format!("{err}"), true);
                }
                (format!("the guest did not come up: {err}"), false)
            }),
            // `exited` is sent once the console is fully written, so the tail is complete.
            _ = exited.changed() => self.ran_before_ready(&live).await,
        };
        drop(readying);
        if let Ok(init) = &outcome {
            e.rec.lock().unwrap().init_version = init.clone();
        }
        if let Err((why, said)) = outcome {
            // The image's fault: the process is ended here, under the lock, so the watcher
            // finds nothing to settle and no restart policy applies. The machine stays in
            // `error`, with the init's reason or else the console's last lines, for the
            // caller to read and destroy.
            self.end_process(e, &live, Duration::ZERO).await?;
            if e.snapshot().clone_origin.is_some() && !*live.exited.borrow() {
                return Err(MError::Conflict(
                    "clone VMM exit is unconfirmed; reservation retained".into(),
                ));
            }
            if let Some(origin) = e.rec.lock().unwrap().clone_origin.as_mut() {
                // The VMM exited: the clone's capacity is released, its backing stays for the
                // caller to read and destroy.
                origin.mapping_exited = true;
            }
            self.inner.stats.starts_failed.fetch_add(1, Relaxed);
            let why = match said {
                true => why,
                false => format!("{why}: {}", self.last_console_lines(&rec, 5)),
            };
            return Err(match hook_failed.get() {
                true => self.boot_failed_as(e, why, reason::CLONE_HOOK_FAILED),
                false => self.boot_failed(e, why),
            });
        }
        if e.snapshot()
            .warm_slot
            .as_ref()
            .is_some_and(|s| s.claimed.is_none())
        {
            e.set_state(state::STARTING, |r| {
                r.started_at = Some(Utc::now());
                None
            });
            self.inner
                .store
                .put_durable("machines", &e.snapshot().id, &e.snapshot())?;
            self.finish_execution_mutation(&publication)?;
            return Ok(());
        }
        let finishing = crate::profile::span("finalize", &rec.id);
        let (_, _, generation) = self.reset_probes(e);
        e.set_state(state::RUNNING, |r| {
            let now = Utc::now();
            r.started_at = Some(now);
            r.last_used_at = Some(now);
            r.stopped_reason.clear();
            let pid = live.pid;
            let ev = match live.resumed {
                true => Ev::normal(
                    reason::RESUMED,
                    format!("resumed from its memory snapshot, pid {pid}"),
                ),
                false => Ev::normal(reason::STARTED, format!("running, pid {pid}")),
            };
            // A clone's first start has none: its activation sets the clock.
            Some(ev.data(match clock_set.get() {
                Some(set) => json!({ "pid": pid, "clock_set": set }),
                None => json!({ "pid": pid }),
            }))
        });
        let mut move_receipt = Ok(());
        if let Some(intent) = move_intent {
            if live.resumed || live.pid == 0 || rec.boots.checked_add(1) != Some(e.snapshot().boots)
            {
                return Err(MError::MoveUnresolved);
            }
            move_receipt = self.record_stopped_move_boot(e, intent);
        }
        if rec.template_birth.as_ref().is_none_or(|b| b.is_service()) {
            self.spawn_probes(e, &live, generation, asked);
        }
        self.save_execution_publication(e)?;
        tracing::info!(
            machine = rec.id,
            namespace = rec.namespace,
            name = rec.name,
            ip = rec.ip,
            pid = live.pid,
            resumed = live.resumed,
            "machine running"
        );
        use std::sync::atomic::Ordering::Relaxed;
        if live.resumed {
            self.inner.stats.resumes.fetch_add(1, Relaxed);
        } else {
            self.inner.stats.boots.fetch_add(1, Relaxed);
        }
        self.finish_execution_mutation(&publication)?;
        drop(finishing);
        move_receipt
    }

    /// Memory publication may not turn unconfirmed adoption metadata into a strong claim.
    pub(super) fn memory_identity(&self, e: &Entry, rec: &Record) -> Option<fc::BootIdentity> {
        rec.boot_identity.as_ref().map(|identity| {
            if identity.schema != 0 && !e.identity_trusted.load(Relaxed) {
                fc::BootIdentity::ambiguous(&identity.device_profile)
            } else {
                identity.clone()
            }
        })
    }

    pub(super) fn resume_compatible(&self, rec: &Record) -> bool {
        let host = self
            .inner
            .vmm
            .class_boot_identity(&rec.runtime_class, false);
        match (&rec.boot_identity, host) {
            (Some(saved), Some(host)) => {
                let previous = self.inner.vmm.previous_cpu_config(&rec.runtime_class);
                rec.vmm_version == self.inner.vmm.version()
                    && saved.resumes(&host, previous.as_deref())
            }
            (Some(_), None) => false,
            // Memory written before boot identities existed carries the CPUID it was taken
            // with: on a host that has an identity it never loads (ADR 0087).
            (None, Some(_)) => false,
            (None, None) => rec.vmm_version == self.inner.vmm.version(),
        }
    }

    /// A cold identity must be durable before a VMM may start, including load fallback.
    fn persist_cold_identity(&self, e: &Entry) -> Result<Option<fc::BootIdentity>> {
        let class = classes::normalized(&e.rec.lock().unwrap().runtime_class).to_string();
        let identity = self
            .inner
            .vmm
            .class_boot_identity(&class, self.inner.cfg.balloon.enabled);
        if self.inner.cfg.balloon.enabled && identity.is_none() {
            bail!("balloon reporting requires boot artifact identity");
        }
        {
            let mut r = e.rec.lock().unwrap();
            r.suspended = false;
            r.boot_identity = identity.clone();
            r.boot_incarnation = None;
            r.vmm_version = self.inner.vmm.version();
        }
        self.save(e)?;
        Ok(identity)
    }

    /// A boot whose process ended before the init's pong: a main process that ran and exited
    /// at once is a boot that came up (the watcher then settles its exit, as any later one),
    /// with the version its init reported; one the init never started is a failed boot, with
    /// the init's reason when it said one (true). The report is already in or never comes:
    /// its channel closes with the process.
    async fn ran_before_ready(&self, live: &fc::Vm) -> Result<String, (String, bool)> {
        let mut exit = live.exit.clone();
        let _ = exit.wait_for(|r| r.is_some()).await;
        let report = exit.borrow().clone();
        let why = "the machine exited during boot";
        match report {
            Some(r) if r.started => Ok(r.version),
            Some(r) if !r.error.is_empty() => Err((format!("{why}: {}", r.error), true)),
            _ => Err((why.to_string(), false)),
        }
    }

    /// A boot the machine's spec fails (ADR 0011): the machine left in `error` with why, a
    /// `boot_failed` event, and the 409 that carries the machine. Its process is already gone.
    pub(super) fn boot_failed(&self, e: &Entry, why: String) -> MError {
        self.boot_failed_as(e, why, reason::BOOT_FAILED)
    }

    /// `error` with a distinct reason, so a caller tells a hook failure from a workload exit.
    pub(super) fn boot_failed_as(&self, e: &Entry, why: String, why_kind: &'static str) -> MError {
        e.set_state(state::ERROR, |r| {
            r.error = why;
            r.error_reason = why_kind.into();
            r.stopped_at = Some(Utc::now());
            r.pid = 0;
            Some(Ev::warning(why_kind, r.error.clone()))
        });
        let _ = self.save(e);
        MError::BootFailed(Box::new(self.view(e)))
    }

    /// Makes the root disk again from the record's image, before a boot (ADR 0024): the root
    /// disk is swapped for a clone of the image (ADR 0031), the old one retired and kept only
    /// while forks clone it; the snapshots' root halves and memory go, since the root disk
    /// follows the image; the data volume is not touched. The image comes from the cache,
    /// pulled again when the host removed it since the start resolved it. Returns the
    /// machines whose snapshots the old root disk was cloned from, to tidy.
    async fn remake_root(&self, e: &Entry) -> Result<Vec<String>> {
        self.check_clone_readers(&e.snapshot().id, None)?;
        let im = self.inner.images.ensure(&e.snapshot().image).await?;
        let base = im.dataset();
        {
            let mut r = e.rec.lock().unwrap();
            r.image_key = im.key;
            r.image_digest = im.digest;
            r.image_config_digest = im.config_digest;
            r.image_config = im.config;
        }
        let r = e.snapshot();
        self.finish_swap(&r, "root")
            .await
            .context("the root disk")?;
        self.swap(&r, "root", &base, image::SNAP)
            .await
            .context("the root disk")?;
        let dropped = {
            let mut rec = e.rec.lock().unwrap();
            rec.root_key = rec.image_key.clone();
            let dropped: Vec<String> = rec
                .snapshots
                .iter()
                .filter(|s| s.memory.is_some())
                .map(|s| s.id.clone())
                .collect();
            for s in rec.snapshots.iter_mut() {
                s.disks.retain(|d| d != "root");
                s.memory = None;
            }
            rec.snapshots.retain(|s| !s.disks.is_empty());
            dropped
        };
        for snap in dropped {
            self.remove_memory(&r, &snap);
        }
        self.save(e)?;
        Ok(self.tidy_or_warn(e).await)
    }

    /// The jail of a machine, when the daemon runs Firecracker under the jailer: one uid per
    /// machine, from its place in the namespace's network.
    pub(super) fn jail_for(&self, rec: &Record) -> Option<fc::Jail> {
        let cfg = &self.inner.cfg;
        let (jailer, base, uid, gid) = if let Some(identity) = &rec.launch_identity {
            if !identity.jailed {
                return None;
            }
            (
                identity.jailer.clone(),
                identity.jail_base.clone(),
                identity.uid,
                identity.gid,
            )
        } else {
            if cfg.jailer.as_os_str().is_empty() {
                return None;
            }
            let uid = jail_uid(cfg.jail_uid_base, rec.subnet_index, rec.host_num);
            (cfg.jailer.clone(), cfg.jail_base(), uid, uid)
        };
        Some(fc::Jail {
            jailer,
            base,
            uid,
            gid,
            cpu_millis: rec.size.cpu_millis(),
            // Guest memory, plus what Firecracker itself needs around it.
            memory_mb: api::vmm_memory_mb(rec.size.memory_mb).unwrap_or(u32::MAX),
        })
    }

    /// Who may attach to the machine's TAP: the uid and gid of its jail, none when it runs
    /// unjailed. A TAP without an owner is refused to the jailed Firecracker on a kernel that
    /// requires `CAP_NET_ADMIN` for an ownerless device.
    pub(super) fn tap_owner(&self, rec: &Record) -> Option<netw::TapOwner> {
        self.jail_for(rec).map(|j| netw::TapOwner {
            uid: j.uid,
            gid: j.gid,
        })
    }

    /// The limits on each of its disks: its own over the host's for its size (ADR 0030).
    pub(super) fn disk_rate(&self, rec: &Record) -> fc::DiskRate {
        self.inner
            .cfg
            .disk_limits
            .with(rec.size.vcpus, &rec.disk_limits)
    }

    pub(super) fn boot_args(&self) -> String {
        boot_args(self.inner.cfg.pci, &self.inner.cfg.kernel_args)
    }

    // --- config drive ---

    fn write_config_drive(&self, path: &Path, r: &Record, t: &Namespace) -> Result<()> {
        let modules = self.modules_mount(r);
        write_drive(path, &config_drive(r, t.subnet.gateway(), modules)?)
    }
}

/// The uid (and gid) a jailed machine runs as: one per machine, from its place in the
/// namespace's network, so no two machines on the host share one.
pub(super) fn jail_uid(base: u32, subnet_index: u32, host_num: u8) -> u32 {
    base + subnet_index * 256 + host_num as u32
}

/// The guest kernel's command line. The root disk is mounted with `discard`: what the guest
/// deletes goes back to the pool (ADR 0037). `quiet` keeps the kernel's boot messages (and its
/// warnings) off the serial console, which is slow to write; errors and panics still print
/// and the kernel's ring buffer keeps everything (ADR 0093). An operator's `kernel_args` come
/// last, so `loglevel=7` brings the messages back. `printk.time=1` puts the time since boot in
/// front of each kernel line, so the console can tell them from the program's (ADR 0115).
/// `psi=1` turns on `/proc/pressure`, which the guest kernel has built in and off (ADR 0186).
pub(super) fn boot_args(pci: bool, extra: &str) -> String {
    let mut args = format!(
        "console=ttyS0 quiet reboot=k panic=1 root=/dev/vda rw rootfstype=ext4 rootflags=discard i8042.noaux i8042.nomux i8042.nopnp i8042.dumbkbd random.trust_cpu=on printk.time=1 psi=1 init={}",
        image::INIT_PATH
    );
    if !pci {
        args.push_str(" pci=off");
    }
    if !extra.is_empty() {
        args.push(' ');
        args.push_str(extra);
    }
    args
}

/// The config drive: a tar archive the init reads raw, `config.json` first and the boot
/// files under `files/`, padded to a multiple of 512 bytes since Firecracker wants a drive
/// that size.
pub(in crate::machine) type GuestBootFiles = Vec<(String, u32, Vec<u8>)>;

pub(super) fn resolved_guest_config(
    r: &Record,
    gateway: Ipv4Addr,
) -> Result<(guest::Config, GuestBootFiles)> {
    let mut env = r.image_config.env.clone();
    env.extend(r.env.iter().map(|(k, v)| (k.clone(), v.clone())));
    // Docker semantics: an entrypoint given replaces the image's and drops its cmd.
    let (entrypoint, cmd) = match (&r.entrypoint, &r.cmd) {
        (Some(ep), Some(c)) => (ep.clone(), c.clone()),
        (Some(ep), None) => (ep.clone(), vec![]),
        (None, Some(c)) => (r.image_config.entrypoint.clone(), c.clone()),
        (None, None) => (
            r.image_config.entrypoint.clone(),
            r.image_config.cmd.clone(),
        ),
    };
    let mut hosts = BTreeMap::new();
    hosts.insert(r.hostname(), r.ip.clone());
    hosts.insert(r.machine_host(), r.ip.clone());
    let mut cfg = guest::Config {
        hostname: r.name.clone(),
        ip: format!("{}/24", r.ip),
        gateway: gateway.to_string(),
        dns: vec![gateway.to_string()],
        hosts,
        entrypoint,
        cmd,
        env,
        workdir: r.image_config.workdir.clone(),
        user: r.image_config.user.clone(),
        mounts: vec![],
        files: vec![],
        stop_timeout_sec: 10,
        template_profile: None,
        sandbox_device: None,
        assigned_run_generation: None,
        clone_hooks: None,
    };
    if let Some(v) = &r.volume {
        cfg.mounts.push(guest::Mount {
            device: "/dev/vdc".into(),
            path: v.mount.clone(),
            fstype: "ext4".into(),
            read_only: false,
        });
    }
    let mut files: Vec<(String, u32, Vec<u8>)> = Vec::new();
    for f in &r.files {
        let data = guest::base64_decode(&f.base64).map_err(|e| anyhow!("file {}: {e}", f.path))?;
        let mode = match &f.mode {
            Some(m) if !m.is_empty() => {
                u32::from_str_radix(m, 8).map_err(|_| anyhow!("file {}: mode {m:?}", f.path))?
            }
            _ => 0o644,
        };
        cfg.files.push(guest::FileMeta {
            path: f.path.clone(),
            mode,
        });
        files.push((f.path.clone(), mode, data));
    }
    Ok((cfg, files))
}

pub(super) fn config_drive(
    r: &Record,
    gateway: Ipv4Addr,
    modules: Option<guest::Mount>,
) -> Result<Vec<u8>> {
    let (mut cfg, files) = resolved_guest_config(r, gateway)?;
    cfg.mounts.extend(modules);
    if let Some(birth) = r.template_birth.as_ref().filter(|b| !b.is_service()) {
        cfg = if birth.profile == guest::SANDBOX_READY_V1 {
            templates::sandbox::builder_config(
                r.volume
                    .as_ref()
                    .map(|v| guest::SandboxDevice::of_gb(v.size_gb)),
            )
        } else {
            templates::builder_config()
        };
    } else if let Some(birth) = &r.template_birth {
        cfg.template_profile = Some(birth.profile.clone());
        cfg.clone_hooks = birth.hooks.clone();
    } else if let Some(origin) = r
        .clone_origin
        .as_ref()
        .filter(|o| o.stage != templates::CloneStage::Active)
    {
        cfg = origin.artifact.recipe.config.clone();
    }
    encode_config_drive(&cfg, &files)
}

/// Exact supplied config/files, after the assigned fields have been set. Journal the
/// returned drive and expected digest before launch; never rebuild from Record later.
#[allow(dead_code)] // The run journal consumes this before lifecycle launch wiring.
pub(in crate::machine) fn assigned_config_drive(
    cfg: &guest::Config,
    files: &GuestBootFiles,
) -> Result<(Vec<u8>, String)> {
    use sha2::{Digest, Sha256};
    anyhow::ensure!(
        cfg.assigned_run_generation.is_some() && cfg.template_profile.is_none(),
        "assigned bundle requires ordinary assigned config"
    );
    let measured =
        guest::boot_bundle_fingerprint_bytes(cfg, files).map_err(|error| anyhow!(error))?;
    Ok((
        encode_config_drive(cfg, files)?,
        hex::encode(Sha256::digest(measured)),
    ))
}

pub(in crate::machine) fn encode_config_drive(
    cfg: &guest::Config,
    files: &GuestBootFiles,
) -> Result<Vec<u8>> {
    let mut b = tar::Builder::new(Vec::new());
    let cfg_json = serde_json::to_vec(cfg)?;
    let mut h = tar::Header::new_gnu();
    h.set_mode(0o600);
    h.set_size(cfg_json.len() as u64);
    h.set_mtime(Utc::now().timestamp() as u64);
    b.append_data(&mut h, guest::CONFIG_NAME, &cfg_json[..])?;
    for (p, mode, data) in files {
        let mut h = tar::Header::new_gnu();
        h.set_mode(*mode);
        h.set_size(data.len() as u64);
        h.set_mtime(Utc::now().timestamp() as u64);
        b.append_data(
            &mut h,
            format!("{}{}", guest::FILES_PREFIX, p.trim_start_matches('/')),
            &data[..],
        )?;
    }
    let mut out = b.into_inner()?;
    let pad = (512 - out.len() % 512) % 512;
    out.resize(out.len() + pad, 0);
    Ok(out)
}

/// Writes a drive whole and for the daemon alone (it holds the machine's secrets): through a
/// temp file next to it, so a crash leaves the previous drive or none, never half of one.
pub(super) fn write_drive(path: &Path, data: &[u8]) -> Result<()> {
    crate::store::write_private(path, data)
}

#[cfg(test)]
mod boot_bundle_tests {
    use super::*;
    #[test]
    fn assigned_config_drive_fingerprints_the_exact_encoded_bundle() {
        use sha2::{Digest, Sha256};
        let cfg = guest::Config {
            assigned_run_generation: Some("a".repeat(64)),
            cmd: vec!["application".into()],
            files: vec![guest::FileMeta {
                path: "/app".into(),
                mode: 0o600,
            }],
            ..Default::default()
        };
        let files = vec![
            ("/app".into(), 0o755, b"bytes".to_vec()),
            ("/other".into(), 0, vec![2]),
        ];
        let (drive, expected) = assigned_config_drive(&cfg, &files).unwrap();
        let mut archive = tar::Archive::new(&drive[..]);
        let mut entries = archive.entries().unwrap();
        let mut config_entry = entries.next().unwrap().unwrap();
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut config_entry, &mut raw).unwrap();
        let parsed: guest::Config = serde_json::from_slice(&raw).unwrap();
        drop(config_entry);
        let decoded = entries
            .map(|entry| {
                let mut entry = entry.unwrap();
                let path = format!(
                    "/{}",
                    entry
                        .path()
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .strip_prefix(guest::FILES_PREFIX)
                        .unwrap()
                );
                let mode = entry.header().mode().unwrap();
                let mut data = Vec::new();
                std::io::Read::read_to_end(&mut entry, &mut data).unwrap();
                (path, mode, data)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            expected,
            hex::encode(Sha256::digest(
                guest::boot_bundle_fingerprint_bytes(&parsed, &decoded).unwrap()
            ))
        );
        let mut changed = cfg;
        changed.cmd.push("different".into());
        assert_ne!(expected, assigned_config_drive(&changed, &files).unwrap().1);
        changed.assigned_run_generation = None;
        assert!(assigned_config_drive(&changed, &files).is_err());
    }
}
