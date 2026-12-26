//! Creating a machine: the record, the disks, and the make that boots it.

use super::*;

/// One of the two locks of a seed create: shared or exclusive.
type SeedHold<'a> = (
    Option<tokio::sync::RwLockReadGuard<'a, ()>>,
    Option<tokio::sync::RwLockWriteGuard<'a, ()>>,
);

async fn seed_hold(lock: &tokio::sync::RwLock<()>, exclusive: bool) -> SeedHold<'_> {
    if exclusive {
        (None, Some(lock.write().await))
    } else {
        (Some(lock.read().await), None)
    }
}

impl Manager {
    // --- create ---

    /// The API's create (ADR 0048): answers once the machine is recorded, in `creating`; its
    /// image, disks and start follow in a task of its own, which leaves it running (or
    /// `created`), or in `error` with the reason. The caller waits with `/wait` or reads it.
    pub async fn create(&self, req: api::CreateMachineRequest) -> Result<api::Machine, MError> {
        let entire = std::time::Instant::now();
        let scope = self.inner.zfs.io_scope()?;
        scope
            .run(async {
                // Acquire worker admission before any uncertain warm ownership transfer.
                let child_scope = self.inner.zfs.io_scope()?;
                let (e, how) = match self.record(req, None).await {
                    Ok(recorded) => recorded,
                    Err(error) => {
                        // No make worker was dispatched, so settle this admission positively.
                        // Dropping an unconsumed scope is intentionally treated as uncertain.
                        child_scope.run(async {}).await;
                        return Err(error);
                    }
                };
                let made = self.view(&e);
                crate::profile::stage("create", "record", &made.id, 0, entire, true);
                self.spawn_make_admitted(child_scope, e, how);
                Ok(made)
            })
            .await
    }

    /// The exact reservation crosses the accepted record boundary synchronously, before
    /// the worker can be queued or admission closed. The worker owns it through settlement.
    pub(super) fn spawn_make_admitted(&self, scope: crate::zfs::IoScope, e: Arc<Entry>, how: Make) {
        let m = self.clone();
        let queued = self.make_queued(&e, &how);
        tokio::spawn(async move {
            if matches!(how, Make::Existing) {
                // Replay dispatched no work. Positively settle its reserved admission:
                // dropping it would fence the I/O drain until shutdown times out.
                scope.run(async {}).await;
                return;
            }
            let warm = e.snapshot().warm_slot.is_some();
            let operation = if matches!(how, Make::Assigned) {
                metrics::warm::Operation::Claim
            } else {
                metrics::warm::Operation::Prepare
            };
            let began = std::time::Instant::now();
            let result = scope.run(m.make_owned(&e, how, queued)).await;
            if warm {
                let outcome = if result.is_ok() {
                    metrics::warm::Outcome::Success
                } else {
                    metrics::warm::Outcome::Failure
                };
                m.inner
                    .stats
                    .warm
                    .lock()
                    .unwrap()
                    .observe(operation, outcome, began.elapsed());
            }
            match result {
                Ok(())
                | Err(MError::NotFound | MError::PullFailed(_) | MError::CreateFailed(_)) => {}
                Err(MError::BootFailed(v)) => {
                    tracing::warn!(machine = v.id, err = v.error, "boot failed")
                }
                Err(err) => {
                    tracing::error!(machine = e.snapshot().id, err = %err, "create's start failed")
                }
            }
        });
    }

    /// The create's first half, what it answers on: the spec checked, the source found (a
    /// fork's machine, a restore's backup), the name, an address, the namespace's quota and, when
    /// it starts, the host's memory taken, the record written in `creating`.
    pub(super) async fn record(
        &self,
        req: api::CreateMachineRequest,
        role: Option<Role>,
    ) -> Result<(Arc<Entry>, Make), MError> {
        self.check_cold_born_request(&req, false)?;
        let template = match (&req.sandbox_seed, &req.fork) {
            (Some(seed), _) => Some((&seed.machine_id, &seed.snapshot)),
            (None, Some(fork)) => fork.snapshot.as_ref().map(|s| (&fork.machine_id, s)),
            (None, None) => None,
        };
        // An accepted seed create replays without reading the source, so only a request with no
        // receipt needs its template verified (ADR 0117), and only while the pass runs.
        if let Some((source, snapshot)) = template {
            if self.unverified_template(source, snapshot).is_some()
                && matches!(templates::sandbox::replay(self, &req), Ok(None))
            {
                self.verify_template_now(source, snapshot).await?;
            }
        }
        let (exclusive, _warm) = match &req.sandbox_seed {
            Some(seed) => {
                let (exclusive, held) = self.seed_warm_admission(seed).await;
                (exclusive, Some(held))
            }
            None => (false, None),
        };
        let _admission = self.inner.namespace_lifecycle.read().await;
        // The second hold agrees with the first: one decision per create.
        let _sandbox = if req.sandbox_seed.is_some() {
            Some(seed_hold(&self.inner.sandbox_create_lock, exclusive).await)
        } else {
            None
        };
        self.record_with_warm_slot(req, role, None, false, exclusive)
            .await
    }

    /// A seed create's hold on `warm_lock` (ADR 0117), and whether both its holds are exclusive.
    /// Shared with other seed creates, which record independently, unless a ready unbound slot
    /// may serve it: the selector reserves that slot's assignment, one create at a time, so the
    /// create waits for every holder and takes both locks exclusively. The decision is made once,
    /// under the shared hold; a slot that turns ready after it is a missed accelerator.
    async fn seed_warm_admission(&self, seed: &api::SandboxSeed) -> (bool, SeedHold<'_>) {
        let shared = self.inner.warm_lock.read().await;
        if !self.unbound_slot_may_serve(seed) {
            return (false, (Some(shared), None));
        }
        drop(shared);
        (true, (None, Some(self.inner.warm_lock.write().await)))
    }

    /// The caller already holds namespace admission (a gateway put keeps it through boot).
    pub(super) async fn record_admitted(
        &self,
        req: api::CreateMachineRequest,
        role: Option<Role>,
    ) -> Result<(Arc<Entry>, Make), MError> {
        if req.sandbox_seed.is_some() {
            return Err(invalid(
                "sandbox create requires warm admission before namespace admission",
            ));
        }
        self.record_with_warm_slot(req, role, None, false, false)
            .await
    }

    pub(super) async fn record_warm_slot(
        &self,
        req: api::CreateMachineRequest,
        slot: warm::Slot,
    ) -> Result<(Arc<Entry>, Make), MError> {
        #[cfg(test)]
        self.inner
            .vmm
            .warm_test_barrier("warm_admission", "*")
            .await;
        let _admission = self.inner.namespace_lifecycle.read().await;
        self.record_with_warm_slot(req, None, Some(slot), false, false)
            .await
    }

    pub(in crate::machine) async fn record_with_warm_slot(
        &self,
        req: api::CreateMachineRequest,
        role: Option<Role>,
        warm_slot: Option<warm::Slot>,
        unbound_factory: bool,
        // A seed create holds both locks exclusively and may take an unbound slot.
        exclusive: bool,
    ) -> Result<(Arc<Entry>, Make), MError> {
        self.check_cold_born_request(&req, warm_slot.is_some() || unbound_factory)?;
        req.check_sandbox_seed().map_err(invalid)?;
        // The request's turn, to the end of the record: a retry waits for the durable writes,
        // then replays the machine they made.
        let _turn = match &req.sandbox_seed {
            Some(seed) => Some(
                self.inner
                    .sandbox_turns
                    .take(&req.namespace, &seed.request_id)
                    .await,
            ),
            None => None,
        };
        if let Some(previous) = templates::sandbox::replay(self, &req)? {
            return Ok((previous, Make::Existing));
        }
        if warm_slot.is_some()
            && (req.fork.as_ref().is_none_or(|f| f.snapshot.is_none()) || role.is_some())
        {
            return Err(invalid(
                "internal warm slot requires a strict named memory source",
            ));
        }
        check_namespace_id(&req.namespace)?;
        if req.volume.as_ref().is_some_and(|volume| {
            volume
                .from
                .as_ref()
                .is_some_and(|from| !api::valid_id(&from.lineage))
        }) {
            return Err(invalid("volume.from.lineage is not a valid id"));
        }
        if req
            .volume
            .as_ref()
            .is_some_and(|volume| volume.from.is_some())
            && (req.fork.is_some()
                || req.restore.is_some()
                || req.sandbox_seed.is_some()
                || req.template_build.is_some()
                || matches!(req.backup, Some(Some(_))))
        {
            return Err(invalid("volume.from cannot combine with a fork, restore, seed, template build or backup policy"));
        }

        let requested_class = classes::normalized(&req.runtime_class);
        if !requested_class.is_empty()
            && (req.template_build.is_some() || req.sandbox_seed.is_some() || warm_slot.is_some())
        {
            return Err(invalid(
                "a warm slot, a seed and a template build are of the default runtime class",
            ));
        }
        let template_birth = self.template_birth(&req, role)?;
        if let Some(rs) = &req.restore {
            if !api::valid_id(&rs.machine_id) {
                return Err(invalid("restore.machine_id is not a machine id"));
            }
        }
        if !api::valid_name(&req.name) {
            return Err(invalid("name must be a DNS label (a-z, 0-9, -)"));
        }
        if req.image.is_empty() && req.fork.is_none() && req.restore.is_none() {
            return Err(invalid("image is required"));
        }
        if req.fork.is_some() && req.restore.is_some() {
            return Err(invalid("fork and restore are one or the other"));
        }
        // A restore with no size takes the backup's; everything else says its size.
        let size_from_backup = req.restore.is_some() && req.size == api::Size::default();
        // What it runs, checked as a PATCH of it is (ADR 0024).
        let mut spec = req.spec();
        if size_from_backup
            || (req.fork.as_ref().is_some_and(|f| f.snapshot.is_some())
                && req.size == api::Size::default())
        {
            spec.size = None;
        }
        spec.check().map_err(invalid)?;
        if let Some(v) = &req.volume {
            if v.size_gb < 1 || !v.mount.starts_with('/') {
                return Err(invalid("volume needs size_gb >= 1 and an absolute mount"));
            }
        }
        api::parse_sleep(&req.sleep).map_err(invalid)?;
        check_limits(req.limits.as_ref())?;
        check_disk_limits(req.disk_limits.as_ref())?;
        if let Some(p) = &req.probes {
            p.check().map_err(invalid)?;
        }
        let restart = req.restart.clone().unwrap_or_default();
        // A cheap early answer, before a fork's or a restore's lookups; `add_machine` checks
        // again under the map's lock, where it counts.
        if let Some(e) = self.named(&req.namespace, &req.name) {
            return Err(self.name_taken_by(&e, &req));
        }
        let now = Utc::now();
        let mut rec = Record {
            id: new_id("m"),
            namespace: req.namespace.clone(),
            role,
            name: req.name.clone(),
            image: String::new(),
            image_key: String::new(),
            image_digest: String::new(),
            image_config_digest: String::new(),
            image_config: ImageConfig::default(),
            root_key: String::new(),
            entrypoint: req.entrypoint.clone(),
            cmd: req.cmd.clone(),
            env: req.env.clone(),
            files: req.files.clone(),
            size: req.size,
            runtime_class: requested_class.to_string(),
            volume: req.volume.clone(),
            volume_from: None,
            publishing: None,
            ports: req.ports.clone(),
            sleep: sleep_setting(&req.sleep),
            restart,
            probes: req.probes.clone().unwrap_or_default(),
            egress: req.egress.clone().unwrap_or_default(),
            gateway_policy: req.gateway_policy.clone().filter(|_| role.is_some()),
            gateway_verified_at: None,
            gateway_generation: req.gateway_generation,
            limits: req.limits.clone().unwrap_or_default(),
            egress_tag: None,
            disk_limits: req.disk_limits.clone().unwrap_or_default(),
            metadata: req.metadata.clone(),
            state: state::CREATING.into(),
            stopped_reason: String::new(),
            exit: None,
            error: String::new(),
            error_reason: String::new(),
            start: req.start.unwrap_or(true),
            from_source: req.fork.is_some() || req.restore.is_some() || req.sandbox_seed.is_some(),
            subnet_index: 0,
            host_num: 0,
            ip: String::new(),
            pid: 0,
            restarts: 0,
            recent_restarts: 0,
            restarting_at: None,
            boots: 0,
            created_at: now,
            updated_at: now,
            state_changed_at: now,
            started_at: None,
            stopped_at: None,
            last_used_at: None,
            console_offset: 0,
            suspended: false,
            suspend_synced: false,
            resuspend_intent: None,
            fork: None,
            policy_fork: None,
            backup_bytes: 0,
            backup: backups::schedule_of(&req.backup, &self.inner.cfg.backup, now)?,
            version: 0,
            pending: None,
            pending_since: None,
            init_version: String::new(),
            vmm_version: String::new(),
            boot_identity: None,
            boot_incarnation: None,
            template_birth: None,
            clone_origin: None,
            warm_slot,
            launch_identity: None,
            assigned_run: None,
            stopped_updates: BTreeMap::new(),
            rest: Default::default(),
            snapshots: Vec::new(),
            restoring: None,
        };
        if rec
            .volume
            .as_ref()
            .is_some_and(|volume| volume.from.is_some())
        {
            rec.backup = Schedule::default();
        }
        if let Some(birth) = template_birth {
            let service = birth.is_service();
            rec.template_birth = Some(birth);
            if !service {
                rec.egress = api::Egress {
                    mode: api::egress::NONE.into(),
                    ..Default::default()
                };
                rec.sleep = "never".into();
                rec.backup = Schedule::default();
                rec.entrypoint = Some(vec![]);
                if rec
                    .template_birth
                    .as_ref()
                    .is_some_and(|b| b.profile == guest::SANDBOX_READY_V1)
                {
                    // The builder's data drive is exactly the request's (checked against the recipe).
                    rec.cmd = Some(vec![]);
                } else {
                    rec.cmd = Some(templates::builder_config().cmd);
                }
            }
        }
        self.check_egress(&rec.egress, &rec.namespace, &rec.id)?;
        let mut src: Option<(Arc<Entry>, api::ForkSpec)> = None;
        let mut restore_from: Option<(api::Backup, Option<String>)> = None;
        if let Some(rs) = &req.restore {
            let b = self.find_backup(&rs.machine_id, &rs.backup).await?;
            // The key its streams and its record are under (ADR 0035); none in a backup in clear.
            let key = self.backup_key(&b, rs).await?;
            let was: Record = serde_json::from_value(backups::spec_of(&b, key.as_deref())?)
                .map_err(|e| invalid(format!("backup {}: machine record: {e}", b.id)))?;
            self.check_policy_source(&was)?;
            // The request says what it says; the backup fills the rest.
            inherit_run_config(&mut rec, &was);
            // A restore writes the backup's boot files again; a disk fork keeps the copied disk's.
            if rec.files.is_empty() {
                rec.files = was.files.clone();
            }
            rec.image = was.image;
            rec.image_key = was.image_key;
            rec.image_digest = was.image_digest;
            rec.image_config_digest = was.image_config_digest;
            rec.image_config = was.image_config;
            // The root disk comes from the backup: made from what it was made from.
            rec.root_key = was.root_key;
            rec.runtime_class = classes::inherited(
                &req.runtime_class,
                &was.runtime_class,
                "a restore",
                "the backup's",
            )?;
            if req.egress.is_none() {
                rec.egress = was.egress;
                self.check_egress(&rec.egress, &rec.namespace, &rec.id)?;
            }
            if req.limits.is_none() {
                rec.limits = was.limits;
            }
            if req.disk_limits.is_none() {
                rec.disk_limits = was.disk_limits;
            }
            if req.probes.is_none() {
                rec.probes = was.probes;
            }
            if rec.size == api::Size::default() {
                rec.size = was.size;
            }
            match (&rec.volume, &was.volume) {
                (None, Some(v)) => rec.volume = Some(v.clone()),
                (Some(a), Some(b)) if a.mount != b.mount => {
                    return Err(invalid("a restore keeps the backup's volume mount"))
                }
                (Some(a), Some(b)) if a.size_gb < b.size_gb => {
                    return Err(never_shrinks(a.size_gb, b.size_gb))
                }
                (Some(_), None) => return Err(invalid("the backup has no volume to restore")),
                _ => {}
            }
            if b.disks.iter().any(|d| d.disk == "data") != rec.volume.is_some() {
                return Err(invalid("the backup's disks and the volume do not match"));
            }
            check_size(&rec.size)?;
            restore_from = Some((b, key));
        } else if let Some(fork) = &req.fork {
            let s = self.own_entry(&fork.machine_id).map_err(|e| match e {
                MError::NotFound => invalid("fork source not found"),
                other => other,
            })?;
            let sr = s.snapshot();
            rec.policy_fork = self.fork_source_policy(fork, &sr, &rec)?;
            rec.runtime_class = classes::inherited(
                &req.runtime_class,
                &sr.runtime_class,
                "a fork",
                "its source's",
            )?;
            if fork.snapshot.is_some() {
                if unbound_factory {
                    self.unbound_warm_clone_spec(&req, &mut rec, &sr, fork)?;
                } else {
                    self.named_clone_spec(&req, &mut rec, &sr, fork)?;
                }
            } else {
                self.ordinary_operation(&sr)?;
                if !sr.has_disks() {
                    return Err(invalid(format!(
                        "fork source has no disks: it is {} {}",
                        sr.state, sr.error_reason
                    )));
                }
                if !req.image.is_empty() && req.image != sr.image {
                    return Err(invalid("a fork keeps its source's image"));
                }
                rec.image = sr.image.clone();
                rec.image_key = sr.image_key.clone();
                rec.image_digest = sr.image_digest.clone();
                rec.image_config_digest = sr.image_config_digest.clone();
                rec.image_config = sr.image_config.clone();
                // A fork runs what its source ran unless the request says otherwise (ADR 0097).
                inherit_run_config(&mut rec, &sr);
                match (&req.volume, &sr.volume) {
                    (None, v) => rec.volume = v.clone(),
                    (Some(a), Some(b)) if a.mount != b.mount => {
                        return Err(invalid("a fork keeps its source's volume mount"))
                    }
                    (Some(a), Some(b)) if a.size_gb < b.size_gb => {
                        return Err(never_shrinks(a.size_gb, b.size_gb))
                    }
                    _ => {}
                }
            }
            src = Some((s, fork.clone()));
        } else if let Some(seed) = &req.sandbox_seed {
            let source = self.own_entry(&seed.machine_id)?;
            self.check_policy_source(&source.snapshot())?;
            let fork = self.sandbox_clone_spec(&req, &mut rec, &source.snapshot())?;
            src = Some((source, fork));
        } else {
            rec.image = req.image.clone();
        }
        self.served_class(&rec.runtime_class)?;
        self.check_policy_ownership(rec.policy_admissible(), &rec.egress, &rec.namespace)?;
        if let (true, Some(class)) = (
            req.fork.as_ref().is_some_and(|f| f.snapshot.is_some()),
            self.memory_refusal(&rec),
        ) {
            return Err(MError::Refused(format!(
                "a memory fork needs a memory snapshot, and {class} takes none"
            )));
        }
        if req.sandbox_seed.is_some() {
            self.ensure_namespace(&req.namespace).await?;
            // Keep the optional assignment journal future off every create/fill caller's stack.
            // Only an exclusive create may take a slot; the others restore the seed.
            if exclusive {
                if let Some(entry) = Box::pin(self.select_unbound_assignment(&req)).await? {
                    return Ok((entry, Make::Assigned));
                }
            }
        }
        if rec.root_key.is_empty() {
            rec.root_key = rec.image_key.clone();
        }
        if let Some(v) = &rec.volume {
            self.room_on_pool(v.size_gb).await?;
        }
        let t = self.ensure_namespace(&req.namespace).await?;
        // A cold-born machine or a policy fork routed through a gateway is admitted under the
        // namespace's turn, which a gateway introduction or replacement also holds: what it was
        // checked against is what the gateway keeps until the machine's record is gone (ADR
        // 0143, 0176).
        let (e, publication) = {
            let _turn = match rec.egress.mode == api::egress::VIA && rec.policy_admissible() {
                true => Some(t.lock.lock().await),
                false => None,
            };
            if rec.egress.gateway_policy.is_some() {
                self.check_egress(&rec.egress, &rec.namespace, &rec.id)?;
            }
            let disk_fork = req.sandbox_seed.is_none()
                && req.fork.as_ref().is_some_and(|f| f.snapshot.is_none());
            self.add_machine(rec, &t).map_err(|err| match err {
                MError::HostMemoryRefused(detail) if !disk_fork => MError::Capacity(detail),
                other => other,
            })?
        };
        self.persist_sandbox_assignment(&e)?;
        if let Some(origin) = e.snapshot().clone_origin {
            let reserved = self
                .reserve_named_clone(
                    &origin.source_machine,
                    &origin.snapshot,
                    &e.snapshot().id,
                    &req.namespace,
                )
                .await;
            match reserved {
                Ok((artifact, _)) => {
                    let mut r = e.rec.lock().unwrap();
                    let ip = r.ip.clone();
                    let name = r.name.clone();
                    let origin = r.clone_origin.as_mut().unwrap();
                    origin.artifact = artifact;
                    origin.configure.hostname = name;
                    origin.configure.ip = format!("{ip}/24");
                    origin.configure.gateway = t.subnet.gateway().to_string();
                    origin.configure.dns = vec![t.subnet.gateway().to_string()];
                    origin.configure.mac = templates::clone_mac(&ip)?;
                }
                Err(error) if req.sandbox_seed.is_some() => {
                    e.set_state(state::ERROR, |r| {
                        r.error = error.to_string();
                        r.error_reason = reason::CREATE_FAILED.into();
                        None
                    });
                    self.inner
                        .store
                        .put_durable("machines", &e.snapshot().id, &e.snapshot())?;
                    self.finish_execution_mutation(&publication)?;
                    return Ok((e, Make::Existing));
                }
                Err(error) => {
                    self.remove_machine(&e);
                    return Err(error);
                }
            }
        }
        if e.snapshot().warm_slot.is_some()
            && e.snapshot()
                .clone_origin
                .as_ref()
                .is_some_and(|origin| origin.artifact.profile == guest::SANDBOX_READY_V1)
        {
            self.pin_launch_identity(&e)?;
        }
        self.freeze_sandbox_assignment(&e)?;
        let ip = e.snapshot().ip;
        let counted = match self.inner.net.count(&ip).await {
            Ok(()) => self.reserve_lineage(&e).await,
            Err(error) => Err(MError::Other(error.context("usage counters"))),
        };
        // Written before the answer: a machine the caller was told of survives a restart, and
        // a restart finds it `creating` and fails it (`recover`).
        if let Err(err) =
            counted.and_then(|()| self.save_execution_publication(&e).map_err(MError::from))
        {
            if req.sandbox_seed.is_some() {
                e.set_state(state::ERROR, |r| {
                    r.error = "sandbox assignment setup failed".into();
                    r.error_reason = reason::CREATE_FAILED.into();
                    None
                });
                self.inner
                    .store
                    .put_durable("machines", &e.snapshot().id, &e.snapshot())?;
                self.finish_execution_mutation(&publication)?;
                return Ok((e, Make::Existing));
            }
            if let Err(error) = self.release_lineage_reader(&e.snapshot()).await {
                tracing::warn!(machine = ip, %error, "lineage reader rollback");
            }
            self.remove_machine(&e);
            let _ = self.inner.net.uncount(&ip).await;
            let _ = self.inner.store.delete("machines", &e.snapshot().id);
            return Err(err);
        }
        let how = match (restore_from, src) {
            (Some((b, key)), _) => Make::Restore(Box::new(b), key),
            (None, Some((s, fork))) => Make::Fork(s, fork),
            (None, None) if e.snapshot().volume_from.is_some() => Make::Lineage,
            (None, None) => Make::Image,
        };
        self.finish_execution_mutation(&publication)?;
        Ok((e, how))
    }

    /// The create's second half (ADR 0048): the image pulled, without the machine's lock (a
    /// pull may take minutes, and a destroy meanwhile must not wait for it), then the disks
    /// made and the start done under it. A failure leaves the machine in `error` with the
    /// reason (`pull_failed`, `create_failed`, or the start's), its disks gone, for the caller
    /// to read and destroy; nothing is tried again. A machine destroyed meanwhile is left be.
    pub(super) async fn make_admitted(
        &self,
        scope: crate::zfs::IoScope,
        e: &Arc<Entry>,
        how: Make,
    ) -> Result<(), MError> {
        let (manager, entry) = (self.clone(), e.clone());
        let queued = self.make_queued(e, &how);
        // This task, including its lifecycle lock and children, outlives an observer.
        match tokio::spawn(async move { scope.run(manager.make_owned(&entry, how, queued)).await })
            .await
        {
            Ok(result) => result,
            // A lost make owner is not a settled error permitting caller cleanup.
            Err(_) => std::future::pending().await,
        }
    }

    /// The boot queue's place for a make, taken as the make is dispatched and kept until the
    /// boot leaves the gate or the make ends, by any exit. A replay boots nothing. A make that
    /// is not started counts only once a start is accepted while it runs (`creating`).
    pub(super) fn make_queued(&self, e: &Arc<Entry>, how: &Make) -> Option<boot_queue::BootQueued> {
        match how {
            Make::Existing => None,
            Make::Assigned => Some(self.boot_queued(e)),
            _ if e.snapshot().start => Some(self.boot_queued(e)),
            _ => Some(self.boot_unqueued(e)),
        }
    }

    async fn make_owned(
        &self,
        e: &Arc<Entry>,
        how: Make,
        mut queued: Option<boot_queue::BootQueued>,
    ) -> Result<(), MError> {
        if matches!(how, Make::Existing) {
            return Ok(());
        }
        if matches!(how, Make::Assigned) {
            let record = e.snapshot();
            let binding = record
                .clone_origin
                .as_ref()
                .and_then(|o| o.sandbox.as_ref())
                .ok_or_else(|| invalid("accepted assignment binding missing"))?;
            return self
                .start_destination_assignment(
                    &record.namespace,
                    &binding.request_id,
                    &binding.create_sha256,
                )
                .await
                .map(|_| ())
                .map_err(MError::Other);
        }
        let reference = e.snapshot().image;
        let image = match how {
            Make::Image | Make::Lineage => {
                let pulling = || {
                    e.note(
                        Ev::normal(reason::PULLING, format!("pulling {reference}"))
                            .data(json!({ "image": reference })),
                    )
                };
                // A destroy ends this create's wait and gives back its place in the boot
                // queue; the pull ends with it unless another caller wants the image.
                let gone = async {
                    e.left(state::CREATING).await;
                    queued.take();
                };
                match self
                    .inner
                    .images
                    .ensure_noting(&reference, pulling, gone)
                    .await
                {
                    Ok(im) => Some(im),
                    Err(_) if e.snapshot().state != state::CREATING => {
                        return Err(MError::NotFound)
                    }
                    Err(err) => {
                        let why = format!("pull {reference}: {err:#}");
                        // The image's, or its registry's: not a person's to fix here.
                        tracing::warn!(machine = e.snapshot().id, err = why, "pull failed");
                        return Err(self.create_failed(e, reason::PULL_FAILED, why).await);
                    }
                }
            }
            _ => None,
        };
        let _guard = e.lock.lock().await;
        // Declared after the lock, so dropped before it: the place is given back while the
        // lock is held, never after a later boot of this machine has taken its own.
        let _queued = queued;
        let id = e.snapshot().id;
        if !self.inner.machines.lock().unwrap().contains_key(&id)
            || e.snapshot().state != state::CREATING
        {
            return Err(MError::NotFound);
        }
        if let Some(im) = image {
            let mut r = e.rec.lock().unwrap();
            r.image_key = im.key.clone();
            r.root_key = im.key;
            r.image_digest = im.digest;
            r.image_config_digest = im.config_digest;
            r.image_config = im.config;
        }
        if let Err(error) = self.check_template_image(&e.snapshot()) {
            return Err(self
                .create_failed_locked(e, reason::CREATE_FAILED, error.to_string())
                .await);
        }
        let disks = std::time::Instant::now();
        let made = match &how {
            Make::Restore(b, key) => self.receive_disks(e, b, key.as_deref()).await,
            Make::Fork(src, fork) => self.make_disks(e, Some(src.as_ref()), Some(fork)).await,
            Make::Image | Make::Lineage => self.make_disks(e, None, None).await,
            Make::Existing | Make::Assigned => return Ok(()),
        };
        // A fork's or a restore's volume larger than its source's: its disk grows to it (ADR
        // 0040). A new volume is made at its size.
        let made = match made {
            Ok(()) if !matches!(how, Make::Image) => self.fit_volume(&e.snapshot()).await.map(drop),
            other => other,
        };
        if let Err(err) = made {
            let why = format!("disks: {err:#}");
            tracing::error!(machine = e.snapshot().id, err = why, "create failed");
            return Err(self
                .create_failed_locked(e, reason::CREATE_FAILED, why)
                .await);
        }
        crate::profile::stage("create", "disks", &id, 0, disks, true);
        let r = e.snapshot();
        let ev = match &how {
            Make::Restore(b, _) => Ev::normal(
                reason::RESTORED,
                format!("restored from backup {} of {}", b.id, b.machine_id),
            )
            .data(json!({ "from": b.machine_id, "backup": b.id })),
            Make::Fork(src, _) => {
                let from = src.snapshot().id;
                (if r
                    .fork
                    .as_ref()
                    .is_some_and(|f| f.copy_consistency.consistency == "unsynced")
                {
                    Ev::warning
                } else {
                    Ev::normal
                })(reason::FORKED, format!("forked from {from}"))
                .data(json!({ "from": from, "fork": r.fork }))
            }
            Make::Existing | Make::Assigned => return Ok(()),
            Make::Lineage => Ev::normal(
                reason::CREATED,
                "created with a fresh root and its lineage's data disk",
            ),
            Make::Image => Ev::normal(reason::CREATED, format!("created from {}", r.image))
                .data(json!({ "image": r.image, "digest": r.image_digest })),
        };
        if !r.start {
            e.set_state(state::CREATED, |_| Some(ev));
            self.save(e)?;
            return Ok(());
        }
        e.note(ev);
        self.save(e)?;
        match self.start_entry(e, true).await {
            // Refused before anything moved, so no state says it yet: its namespace's gateway did
            // not come up (`boot_failed`, its disks kept for a start), its quota, its `via`.
            Err(err) if e.snapshot().state == state::CREATING => {
                let (reason, why) = match &err {
                    MError::BootFailed(m) => (reason::BOOT_FAILED, m.error.clone()),
                    other => (reason::CREATE_FAILED, format!("start: {other}")),
                };
                if reason == reason::CREATE_FAILED {
                    tracing::error!(machine = e.snapshot().id, err = why, "create failed");
                }
                Err(self.create_failed_locked(e, reason, why).await)
            }
            // Its start failed and said so on the machine (`boot_failed`, `start_failed`).
            other => other,
        }
    }

    /// A create that did not get its machine made and started: the machine stays in `error`
    /// with `why` and the event `reason`. `pull_failed` and `create_failed` leave no disks
    /// (`has_disks`): the caller destroys it and creates again; `boot_failed` keeps them, for
    /// a start. The caller logs it, by whose it is.
    pub(super) async fn create_failed(
        &self,
        e: &Arc<Entry>,
        reason: &'static str,
        why: String,
    ) -> MError {
        let _guard = e.lock.lock().await;
        self.create_failed_locked(e, reason, why).await
    }

    async fn create_failed_locked(
        &self,
        e: &Arc<Entry>,
        reason: &'static str,
        why: String,
    ) -> MError {
        let r = e.snapshot();
        if !self.inner.machines.lock().unwrap().contains_key(&r.id) || r.state != state::CREATING {
            return MError::NotFound;
        }
        let z = &self.inner.zfs;
        if reason != reason::BOOT_FAILED && z.exists(&r.dataset()).await.unwrap_or(true) {
            if let Err(err) = z.destroy(&r.dataset()).await {
                tracing::warn!(machine = r.id, err = %err, "disks of a failed create");
            }
        }
        e.set_state(state::ERROR, |r| {
            r.error = why;
            r.error_reason = reason.into();
            r.start = false;
            r.stopped_at = Some(Utc::now());
            Some(Ev::warning(reason, r.error.clone()))
        });
        let _ = self.save(e);
        let m = Box::new(self.view(e));
        match reason {
            reason::PULL_FAILED => MError::PullFailed(m),
            reason::BOOT_FAILED => MError::BootFailed(m),
            _ => MError::CreateFailed(m),
        }
    }

    /// The namespace's machine of this name: what a create of the name answers, so a create sent
    /// again after no answer finds the one the first made (ADR 0048).
    pub(super) fn named(&self, namespace: &str, name: &str) -> Option<Arc<Entry>> {
        let machines = self.inner.machines.lock().unwrap();
        let found = machines.values().find(|e| {
            let r = e.rec.lock().unwrap();
            r.namespace == namespace && r.name == name && r.state != state::DESTROYING
        });
        found.cloned()
    }

    /// Gives the machine an address and registers it, within its namespace's quota (ADR 0025):
    /// a machine and its volume, and when its create starts it its size, which the host's
    /// memory must hold too (ADR 0048). Nothing on disk yet.
    pub(super) fn add_machine(
        &self,
        mut rec: Record,
        t: &Namespace,
    ) -> Result<(Arc<Entry>, execution_fence::MutationTicket), MError> {
        self.check_host_size(&rec.size)?;
        let mut machines = self.inner.machines.lock().unwrap();
        // A rename of the namespace (ADR 0056) swaps it under this lock: a create that read
        // the old name is repeated, not recorded in a namespace that is gone.
        if !self
            .inner
            .namespaces
            .lock()
            .unwrap()
            .contains_key(&t.rec.id)
        {
            return Err(MError::Conflict(format!(
                "namespace {} was renamed meanwhile: repeat the request",
                t.rec.id
            )));
        }
        if rec.is_gateway() && rec.gateway_policy.is_some() {
            self.check_policy_dependents(&machines, &rec.namespace, Some(&rec.id))?;
        }
        self.check_policy_ownership_in(
            &machines,
            rec.policy_admissible(),
            &rec.egress,
            &rec.namespace,
        )?;
        if self
            .inner
            .warm_names
            .lock()
            .unwrap()
            .contains_key(&(rec.namespace.clone(), rec.name.clone()))
        {
            return Err(MError::Conflict(
                "name reserved by a durable warm claim".into(),
            ));
        }
        if self.assignment_name_held(&rec.namespace, &rec.name, &rec.id) {
            return Err(MError::Conflict(
                "name reserved by a pending destination assignment".into(),
            ));
        }
        let taken = machines.values().find(|e| {
            let r = e.rec.lock().unwrap();
            r.namespace == rec.namespace && r.name == rec.name && r.state != state::DESTROYING
        });
        if let Some(e) = taken.cloned() {
            drop(machines);
            let asked = rec
                .policy_fork
                .as_ref()
                .map(|o| (&o.proof, o.source_machine.as_str(), Some(&rec.egress)));
            return Err(self.name_taken(&e, asked));
        }
        self.check_fork_namespace(&machines, &rec)?;
        let mut used = self.held_addresses(t.rec.subnet_index);
        for e in machines.values() {
            let r = e.rec.lock().unwrap();
            if r.namespace == t.rec.id {
                used.push(r.host_num as u32);
            }
        }
        if let Some(x) = self.quota_over(
            &machines,
            &rec.namespace,
            &api::Size::default(),
            &quota_need(&rec, false),
            t.rec.quota,
        ) {
            drop(machines);
            let ev = x.event(format!("create of {} refused: {x}", rec.name));
            self.inner.events.emit(ev.namespace(&rec.namespace));
            return Err(MError::Quota(x.to_string()));
        }
        if rec.start {
            self.admit_warm_policy(&machines, &rec)?;
            self.memory_admission(&machines)?;
            let (used, _) = self.committed_with_moves(&machines, None);
            admit_memory(
                used.memory_mb,
                self.capacity().memory_mb,
                host_memory(rec.size.memory_mb)?,
                true,
            )?;
            admit_cpu(
                used.cpu_millis(),
                self.capacity().cpu_millis(),
                rec.size.cpu_millis(),
            )?;
        }
        // The address a `via` policy in the tables names stays its gateway's, even once that
        // machine is gone: given to a new machine, it would be reachable through the policy.
        for (_, p) in self.inner.policies.lock().unwrap().values() {
            if let nft::Policy::Via { to, .. } = p {
                if let Ok(to) = to.parse::<Ipv4Addr>() {
                    if to.octets()[..3] == t.subnet.network.octets()[..3] {
                        used.push(to.octets()[3] as u32);
                    }
                }
            }
        }
        let n = netw::first_free(used, 2, 254).ok_or_else(|| {
            MError::Capacity(format!("namespace {} has no address left", t.rec.id))
        })?;
        rec.subnet_index = t.rec.subnet_index;
        rec.host_num = n as u8;
        rec.ip = t.subnet.host(n as u8)?.to_string();
        let id = rec.id.clone();
        if machines
            .keys()
            .any(|other| fc::fc_id(other) == fc::fc_id(&id))
        {
            return Err(MError::Conflict(
                "machine cgroup identity is already owned".into(),
            ));
        }
        let mutation = self.begin_execution_mutation(
            &[rec.namespace.clone()],
            execution_fence::MutationMode::Broaden,
        )?;
        self.inner.vmm.register_new(&id)?;
        let e = Entry::new(rec, self.inner.events.clone());
        machines.insert(id, e.clone());
        drop(machines);
        self.refresh_dns(t);
        Ok((e, mutation))
    }

    pub(super) fn remove_machine(&self, e: &Entry) {
        *e.removed.lock().unwrap() = true;
        let rec = e.snapshot();
        self.inner.machines.lock().unwrap().remove(&rec.id);
        self.inner
            .warm_names
            .lock()
            .unwrap()
            .retain(|_, id| id != &rec.id);
        if let Some(t) = self.namespace_of(&rec.namespace) {
            self.refresh_dns(&t);
        }
    }

    /// Clones the root disk and makes the data volume; for a fork, both from snapshots of the
    /// source taken now.
    async fn make_disks(
        &self,
        e: &Entry,
        src: Option<&Entry>,
        fork: Option<&api::ForkSpec>,
    ) -> Result<()> {
        let r = e.snapshot();
        let z = &self.inner.zfs;
        let copy_disks = src.is_some()
            && fork
                .map(|f| f.copy.is_empty() || f.copy == "disk")
                .unwrap_or(false);
        if copy_disks {
            // The source's lock (`Entry.lock` of the seed or fork source) protects what is read
            // here and, for a disk fork, the clone itself: a restore swaps the source's disks
            // under it (ADR 0031) and a tidy removes a fork snapshot nothing clones yet.
            //
            // A named memory clone is the exception. Its snapshot is held by a durable reader
            // (`READERS`), written by `reserve_named_clone` under this same lock before the
            // create was answered. While it exists, `destroy`, `restore_snapshot`,
            // `delete_snapshot`, `remake_root` and `tidy` refuse, each checking it under the
            // source's lock (`check_clone_readers`), and nothing else removes, rolls back or
            // renames the snapshot. So the lock is held only to validate and read the source,
            // then released before the `zfs clone`: creates from one seed clone in parallel.
            // Rule: take the lock to read or decide, never across a `zfs` command that the
            // reader already makes safe. Lock order is unchanged: the new machine's lock, then
            // the source's, and no other lock is taken under the source's.
            let src = src.unwrap();
            let src_lock = src.lock.lock().await;
            self.check_move_entry(src)?;
            let s = src.snapshot();
            if s.state == state::DESTROYING {
                return Err(anyhow!("fork source {} is being destroyed", s.id));
            }
            if let Some(snap) = &s.restoring {
                return Err(anyhow!(
                    "fork source {}: a restore to {snap} is unfinished",
                    s.id
                ));
            }
            if let Some(origin) = &r.clone_origin {
                let a = s
                    .snapshots
                    .iter()
                    .find(|snap| snap.id == origin.snapshot)
                    .and_then(|snap| snap.clone_artifact.as_ref())
                    .ok_or_else(|| anyhow!("named memory artifact is unavailable"))?;
                anyhow::ensure!(
                    a.generation == origin.artifact.generation,
                    "named memory artifact generation changed"
                );
                self.check_clone_reader(&s.id, origin, &r.id)?;
                e.rec.lock().unwrap().fork = Some(api::ForkOrigin {
                    machine_id: s.id.clone(),
                    copy_consistency: s
                        .snapshots
                        .iter()
                        .find(|snap| snap.id == origin.snapshot)
                        .map(|snap| snap.copy_consistency.clone())
                        .unwrap_or_default(),
                });
                drop(src_lock);
                let (source, root_snapshot, root) =
                    (s.root_dataset(), origin.snapshot.clone(), r.root_dataset());
                let cloned = async {
                    let started = std::time::Instant::now();
                    z.clone_snapshot(&source, &root_snapshot, &root).await?;
                    crate::profile::stage(
                        "named_memory_clone",
                        "disk_clone",
                        &r.id,
                        0,
                        started,
                        true,
                    );
                    anyhow::Ok(())
                };
                let sandbox = origin.sandbox.is_some() || r.launch_identity.is_some();
                if !sandbox || r.volume.is_none() {
                    return cloned.await;
                }
                // The two disks share only their parent dataset: it is made first, then both
                // at once (ADR 0198). Both end before either's error is returned, so a failed
                // create destroys nothing a command still works on.
                z.create_parent(&root).await?;
                let (cloned, volume) = tokio::join!(cloned, self.make_volume(&r));
                return cloned.and(volume);
            } else {
                if let Some(origin) = &r.policy_fork {
                    Self::recheck_policy_fork_source(origin, &s)?;
                }
                let snap = format!("fork-{}", r.id);
                let mut datasets = vec![s.root_dataset()];
                if r.volume.is_some() && z.exists(&s.data_dataset()).await? {
                    datasets.push(s.data_dataset());
                }
                let copy_consistency = self
                    .frozen_copy(
                        src,
                        &datasets,
                        &snap,
                        "fork",
                        fork.and_then(|f| f.consistency),
                    )
                    .await?;
                e.rec.lock().unwrap().fork = Some(api::ForkOrigin {
                    machine_id: s.id.clone(),
                    copy_consistency,
                });
                z.clone_snapshot(&s.root_dataset(), &snap, &r.root_dataset())
                    .await?;
                if r.volume.is_some() && z.exists(&s.data_dataset()).await? {
                    z.clone_snapshot(&s.data_dataset(), &snap, &r.data_dataset())
                        .await?;
                    return Ok(());
                }
            }
        } else {
            z.clone_snapshot(
                &format!("images/{}", r.image_key),
                image::SNAP,
                &r.root_dataset(),
            )
            .await?;
        }
        self.make_volume(&r).await
    }

    /// The machine's `/work` volume, when it has one: cloned from its lineage, or made and
    /// formatted.
    async fn make_volume(&self, r: &Record) -> Result<()> {
        let z = &self.inner.zfs;
        if let Some(v) = &r.volume {
            if let Some(generation) = r
                .volume_from
                .as_ref()
                .and_then(|from| from.generation.as_deref())
            {
                self.clone_lineage_volume(r, generation).await?;
                return Ok(());
            }
            let dev = z
                .create(&r.data_dataset(), (v.size_gb as u64) << 30)
                .await?;
            if r.template_birth
                .as_ref()
                .is_some_and(|b| b.profile == guest::SANDBOX_READY_V1)
            {
                self.check_sandbox_disk(r, &dev)?;
                return Ok(());
            }
            let mut formatter = crate::host_process::command("mkfs.ext4");
            formatter.args([
                "-q",
                "-F",
                "-L",
                "data",
                "-E",
                "lazy_itable_init=0,lazy_journal_init=0",
            ]);
            if r.launch_identity.is_some()
                || r.clone_origin.as_ref().is_some_and(|o| o.sandbox.is_some())
            {
                formatter.args(["-U", "random"]);
            }
            let formatting = crate::profile::span("data_mkfs", &r.id);
            let out = formatter
                .arg(&dev)
                .output()
                .await
                .context("run mkfs.ext4")?;
            drop(formatting);
            if !out.status.success() {
                return Err(anyhow!(
                    "mkfs.ext4 {}: {}",
                    dev.display(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            if r.launch_identity.is_some()
                || r.clone_origin.as_ref().is_some_and(|o| o.sandbox.is_some())
            {
                let _span = crate::profile::span("data_sync", &r.id);
                std::fs::File::open(&dev)?.sync_all()?;
                self.check_sandbox_disk(r, &dev)?;
            }
        }
        Ok(())
    }

    pub(super) fn check_host_size(&self, size: &api::Size) -> Result<(), MError> {
        check_size(size)?;
        host_memory(size.memory_mb)?;
        if size.cpu_millis() < size.vcpus.saturating_mul(1000)
            && self.inner.cfg.jailer.as_os_str().is_empty()
        {
            return Err(invalid(
                "fractional cpu_millis requires the jailer and cgroup v2",
            ));
        }
        Ok(())
    }

    // --- start ---

    /// `If-Match` (ADR 0019): the version the caller read, compared under the machine's lock,
    /// so nothing moves it between the check and the change. None: no condition.
    pub(super) fn check_version(&self, e: &Entry, at: Option<u64>) -> Result<(), MError> {
        self.check_move_entry(e)?;
        self.settle_stopped_update(e)?;
        match at {
            Some(v) if v != e.snapshot().version => Err(MError::Moved(Box::new(self.view(e)))),
            _ => Ok(()),
        }
    }
}

pub(super) fn check_size(size: &api::Size) -> Result<(), MError> {
    size.check().map_err(invalid)
}

/// Limits a request may set (ADR 0018); none is fine.
pub(super) fn check_limits(l: Option<&api::EgressLimits>) -> Result<(), MError> {
    match l.map(|l| l.check()) {
        Some(Err(e)) => Err(invalid(format!("limits.{e}"))),
        _ => Ok(()),
    }
}

/// Disk limits a request may set (ADR 0030); none is fine.
pub(super) fn check_disk_limits(l: Option<&api::DiskLimits>) -> Result<(), MError> {
    match l.map(|l| l.check()) {
        Some(Err(e)) => Err(invalid(format!("disk_limits.{e}"))),
        _ => Ok(()),
    }
}

/// What a machine made from another (a restore, a disk fork) runs when its request leaves
/// that out: the source's entrypoint, command and ports, and its environment under the
/// request's own variables. Not the files: every boot writes them again from the record, so a
/// fork that inherited them would undo what the guest changed after the copy. A value the request sets always wins, an empty command included
/// (`Some([])` is the image's own). Called with `rec` still holding only the request's values.
fn inherit_run_config(rec: &mut Record, from: &Record) {
    if rec.entrypoint.is_none() {
        rec.entrypoint = from.entrypoint.clone();
    }
    if rec.cmd.is_none() {
        rec.cmd = from.cmd.clone();
    }
    let mut env = from.env.clone();
    env.extend(std::mem::take(&mut rec.env));
    rec.env = env;
    if rec.ports.is_empty() {
        rec.ports = from.ports.clone();
    }
}
