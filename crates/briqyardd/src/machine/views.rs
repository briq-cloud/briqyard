//! Looking a machine up and presenting it, and the reservation of a host's memory and cpus for it.

use super::*;

#[derive(Debug)]
pub(super) enum ReserveError {
    Compute(MError),
    Other(MError),
}

impl From<MError> for ReserveError {
    fn from(error: MError) -> Self {
        Self::Other(error)
    }
}

impl From<ReserveError> for MError {
    fn from(error: ReserveError) -> Self {
        match error {
            ReserveError::Compute(error) | ReserveError::Other(error) => error,
        }
    }
}

impl Manager {
    // --- lookup and views ---

    pub(super) fn entry(&self, id: &str) -> Result<Arc<Entry>, MError> {
        self.check_move_machine(id)?;
        self.inner
            .machines
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .ok_or(MError::NotFound)
    }

    /// The machine a call that changes or runs something in it acts on: every such call of
    /// the API resolves its machine here. A namespace's gateway is read through the machine
    /// routes (get, logs, stats) and changed only through its namespace's.
    pub(super) fn own_entry(&self, id: &str) -> Result<Arc<Entry>, MError> {
        let e = self.entry(id)?;
        let r = e.rec.lock().unwrap();
        if r.is_gateway() {
            return Err(MError::Gateway(r.namespace.clone()));
        }
        drop(r);
        Ok(e)
    }

    pub(super) fn view(&self, e: &Entry) -> api::Machine {
        let r = e.snapshot();
        let published = self.assignment_publication_allowed(&r, e.identity_trusted.load(Relaxed));
        let running = r.state == state::RUNNING && published;
        let sleeps_at = if running && e.in_flight.load(Relaxed) == 0 {
            self.protected_sleeps_at(&r)
        } else {
            None
        };
        let (ready, probes_status) = {
            let run = e.probe.lock().unwrap();
            (
                running && run.ready && r.template_birth.as_ref().is_none_or(|b| b.is_service()),
                run.status.clone(),
            )
        };
        let waiting_restart = r.state == state::STOPPED && r.stopped_reason == stop::EXIT;
        api::Machine {
            fork: r.fork.clone(),
            policy_fork: r.policy_fork.as_ref().map(|p| api::PolicyFork {
                source_machine: p.source_machine.clone(),
                source_namespace: p.proof.source.namespace.clone(),
                source_policy: p.source_policy.clone(),
            }),
            template_profile: r.template_birth.as_ref().map(|b| b.profile.clone()),
            memory_origin: r.clone_origin.as_ref().map(|o| api::MemoryOrigin {
                source_machine: o.source_machine.clone(),
                snapshot: o.snapshot.clone(),
                source_host: o.artifact.source_host.clone(),
                ram_marker: o.artifact.ram_marker.clone(),
                generation: o.artifact.generation.clone(),
                stage: o.stage.as_str().into(),
                identity: o.identity.clone(),
            }),
            id: r.id.clone(),
            namespace: r.namespace.clone(),
            name: r.name.clone(),
            image: r.image.clone(),
            image_digest: r.image_digest.clone(),
            image_config_digest: r.image_config_digest.clone(),
            state: if warm::ready_slot(&r)
                && r.warm_slot.as_ref().is_some_and(|s| s.claimed.is_none())
            {
                state::WARM.into()
            } else if r.state == state::RUNNING && !published {
                state::STARTING.into()
            } else {
                r.state.clone()
            },
            stopped_reason: r.stopped_reason.clone(),
            exit: r.exit.clone(),
            error: r.error.clone(),
            error_reason: r.error_reason.clone(),
            ip: r.ip.clone(),
            hostname: r.hostname(),
            machine_host: r.machine_host(),
            size: r.size,
            runtime_class: api::class_name(&r.runtime_class).into(),
            volume: r.volume.clone(),
            volume_from: r.volume_from.as_deref().cloned(),
            ports: r.ports.clone(),
            sleep: r.sleep.clone(),
            restart: r.restart.clone(),
            restarts: r.restarts,
            restarting_at: r.restarting_at.filter(|_| waiting_restart),
            ready,
            probes: r.probes.clone(),
            probes_status,
            egress: r.egress.clone(),
            limits: self.inner.cfg.egress_limits.with(&r.limits).view(),
            egress_drops: e.meter.lock().unwrap().drops(),
            disk_limits: self.disk_rate(&r).view(),
            metadata: r.metadata.clone(),
            endpoints: self.endpoints_of(&r.id),
            created_at: r.created_at,
            updated_at: r.updated_at,
            state_changed_at: r.state_changed_at,
            started_at: r.started_at,
            stopped_at: r.stopped_at,
            last_used_at: r.last_used_at,
            sleeps_at,
            suspended: r.suspended,
            backup: r.backup.policy.clone(),
            last_backup_at: r.backup.last_at,
            next_backup_at: r.backup.next_at,
            version: r.version,
            pending: r.pending.as_ref().map(|p| p.view()),
            pending_since: r.pending_since,
            init_version: r.init_version.clone(),
            vmm_version: r.vmm_version.clone(),
            host: String::new(),
        }
    }

    pub fn get(&self, id: &str) -> Result<api::Machine, MError> {
        let e = self.entry(id)?;
        Ok(self.view(&e))
    }

    /// The namespace's machines, or every namespace's, those whose labels (`metadata`) match every
    /// selector (ADR 0025).
    pub fn list(&self, namespace: Option<&str>, labels: &[api::Label]) -> Vec<api::Machine> {
        let entries: Vec<Arc<Entry>> = self
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        let mut out: Vec<api::Machine> = entries
            .iter()
            .filter(|e| {
                let r = e.rec.lock().unwrap();
                r.is_namespaces()
                    && namespace.map(|t| r.namespace == t).unwrap_or(true)
                    && labels.iter().all(|l| l.matches(&r.metadata))
            })
            .map(|e| self.view(e))
            .collect();
        out.sort_by_key(|a| a.created_at);
        out
    }

    /// What running machines take (gateways included), how many run, and how many machines
    /// namespaces have (gateways not counted).
    pub fn usage(&self) -> (api::Capacity, usize, usize) {
        let machines = self.inner.machines.lock().unwrap();
        let (used, running) = self.committed_with_moves(&machines, None);
        let total = machines
            .values()
            .filter(|e| e.rec.lock().unwrap().is_namespaces())
            .count();
        (used, running, total)
    }

    /// Takes the machine's memory from the host and moves it to `starting`, as one step
    /// under the map's lock: two starts that read the same free memory cannot both take it,
    /// nor pass their namespace's quota together (ADR 0025). A pending change goes onto the record
    /// in that step (ADR 0024), its size the one reserved and counted, with `image` its new
    /// image, resolved. Its events are logged once that lock is let go: the log syncs to disk,
    /// and the map is every request's. Nothing else moves the machine meanwhile: its own lock
    /// is held.
    #[cfg(test)]
    pub(super) fn reserve(&self, e: &Entry, image: Option<image::Image>) -> Result<(), MError> {
        self.reserve_with_provenance(e, image, false)
            .map_err(Into::into)
    }

    pub(super) fn start_admission(
        &self,
        machines: &HashMap<String, Arc<Entry>>,
        e: &Entry,
        certify_memory_refusal: bool,
    ) -> Result<Option<quotas::Exceeded>, ReserveError> {
        let (id, namespace, size, own, own_host) = {
            let r = e.rec.lock().unwrap();
            let own = if commits_memory(&r) {
                r.size
            } else {
                api::Size::default()
            };
            (
                r.id.clone(),
                r.namespace.clone(),
                r.pending.as_ref().and_then(|p| p.size).unwrap_or(r.size),
                own,
                if e.commits_memory(&r) {
                    e.memory_charge(&r)
                } else {
                    0
                },
            )
        };
        if let Some(exceeded) = self.quota_refusal(machines, &namespace, &own, &size) {
            return Ok(Some(exceeded));
        }
        self.memory_admission_for(machines, own.memory_mb > 0)?;
        let (used, _) = self.committed_with_moves(machines, Some(&id));
        admit_cpu(
            used.cpu_millis().saturating_sub(own.cpu_millis()),
            self.capacity().cpu_millis(),
            size.cpu_millis(),
        )
        .map_err(ReserveError::Compute)?;
        admit_memory(
            used.memory_mb.saturating_sub(own_host),
            self.capacity().memory_mb,
            host_memory(size.memory_mb)?,
            certify_memory_refusal,
        )
        .map_err(ReserveError::Compute)?;
        Ok(None)
    }

    pub(super) fn reserve_with_provenance(
        &self,
        e: &Entry,
        image: Option<image::Image>,
        certify_memory_refusal: bool,
    ) -> Result<(), ReserveError> {
        let mut applied = None;
        // A memory snapshot taken under another Firecracker or host kernel is not loaded
        // (ADR 0027): this start is cold.
        let vmm = self.inner.vmm.version();
        let mut dropped = None;
        let over = {
            let machines = self.inner.machines.lock().unwrap();
            match self.start_admission(&machines, e, certify_memory_refusal)? {
                Some(x) => Some(x),
                None => {
                    *e.memory_protection.lock().unwrap() = None;
                    e.set_state(state::STARTING, |r| {
                        r.egress_tag = None;
                        r.error.clear();
                        r.error_reason.clear();
                        r.start = false;
                        r.pid = 0;
                        r.restarting_at = None;
                        applied = apply_pending(r, image);
                        let compatible = match (
                            &r.boot_identity,
                            self.inner.vmm.class_boot_identity(&r.runtime_class, false),
                        ) {
                            (Some(saved), Some(host)) => {
                                r.vmm_version == vmm && saved.compatible(&host)
                            }
                            (Some(_), None) => false,
                            (None, Some(_)) => false,
                            (None, None) => r.vmm_version == vmm,
                        };
                        if r.suspended && !compatible {
                            r.suspended = false;
                            dropped = Some(if r.vmm_version != vmm {
                                r.vmm_version.clone()
                            } else {
                                format!("{} (boot identity incompatible)", r.vmm_version)
                            });
                        }
                        None
                    });
                    self.inner
                        .stopped_move_compute
                        .lock()
                        .unwrap()
                        .remove(&e.rec.lock().unwrap().id);
                    None
                }
            }
        };
        if let Some(x) = over {
            e.note(x.event(format!("start refused: {x}")));
            let _ = self.save(e);
            return Err(MError::Quota(x.to_string()).into());
        }
        if let Some(fields) = applied {
            e.note(
                Ev::normal(reason::APPLIED, format!("{} applied", fields.join(", ")))
                    .data(json!({ "fields": fields })),
            );
        }
        let resume = e.snapshot().suspended;
        let ev = match (resume, dropped) {
            (true, _) => Ev::normal(reason::STARTING, "resuming from its memory snapshot")
                .data(json!({ "resume": true })),
            (false, None) => {
                Ev::normal(reason::STARTING, "booting").data(json!({ "resume": false }))
            }
            (false, Some(was)) => Ev::normal(
                reason::STARTING,
                format!("booting: its memory snapshot was taken under {was}, the host runs {vmm}"),
            )
            .data(json!({ "resume": false, "snapshot_vmm": was })),
        };
        e.note(ev);
        Ok(())
    }
}
