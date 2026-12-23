use super::*;

impl Manager {
    pub(in crate::machine) fn initial_memory_clone(&self, r: &Record) -> bool {
        r.clone_origin
            .as_ref()
            .is_some_and(|o| o.stage != CloneStage::Active)
    }

    pub(in crate::machine) fn clone_backing(&self, r: &Record) -> Result<Option<fc::MemoryClone>> {
        let Some(o) = r
            .clone_origin
            .as_ref()
            .filter(|o| o.stage != CloneStage::Active)
        else {
            return Ok(None);
        };
        let files = self.artifact_files(&o.source_machine, &o.snapshot, &o.artifact.generation)?;
        check_inode(&files[0], &o.artifact.state)?;
        check_inode(&files[1], &o.artifact.memory)?;
        Ok(Some(fc::MemoryClone {
            state: files[0].clone(),
            memory: files[1].clone(),
        }))
    }

    pub(in crate::machine) fn clone_stage(&self, e: &Entry, next: CloneStage) -> Result<()> {
        let mut reader: CloneReader = self
            .inner
            .store
            .get(READERS, &e.snapshot().id)?
            .ok_or_else(|| anyhow!("clone memory reader is missing"))?;
        {
            let mut r = e.rec.lock().unwrap();
            let unbound_launch = r.launch_identity.is_some();
            let origin = r
                .clone_origin
                .as_mut()
                .ok_or_else(|| anyhow!("clone origin is missing"))?;
            anyhow::ensure!(
                reader.generation == origin.artifact.generation
                    && reader.snapshot == origin.snapshot,
                "clone reader generation differs from origin"
            );
            let allowed = origin.stage == next
                || matches!(
                    (&origin.stage, &next),
                    (CloneStage::Reserved, CloneStage::Loading)
                        | (CloneStage::Loading, CloneStage::Configuring)
                        | (CloneStage::Loading, CloneStage::UnboundPaused)
                        | (CloneStage::UnboundPaused, CloneStage::Configuring)
                        | (CloneStage::Configuring, CloneStage::IdentityDone)
                        | (CloneStage::IdentityDone, CloneStage::Active)
                        | (CloneStage::IdentityDone, CloneStage::Paused)
                        | (CloneStage::Paused, CloneStage::Active)
                );
            anyhow::ensure!(allowed, "invalid clone stage transition");
            if origin.stage == CloneStage::UnboundPaused && next == CloneStage::Configuring {
                anyhow::ensure!(
                    unbound_launch
                        && origin.sandbox.as_ref().is_some_and(
                            |binding| binding.bind.is_some() && binding.ack_sha256.is_none()
                        ),
                    "unbound configuration requires a frozen destination binding"
                );
            }
            if next == CloneStage::UnboundPaused {
                anyhow::ensure!(
                    unbound_launch
                        && origin.artifact.profile == guest::SANDBOX_READY_V1
                        && origin.sandbox.is_none()
                        && origin.identity.is_none(),
                    "unbound pause requires an unassigned pristine launch"
                );
            }
            if next == CloneStage::Loading && origin.stage == CloneStage::Reserved {
                let boot = self
                    .inner
                    .vmm
                    .host_boot_id()
                    .filter(|id| fc::valid_host_boot_id(id))
                    .ok_or_else(|| {
                        anyhow!("host boot identity is unavailable; clone launch refused")
                    })?;
                origin.launch_host_boot_id = Some(boot);
            }
            origin.stage = next.clone();
        }
        if e.snapshot().launch_identity.is_some() {
            return self.persist_launch_transition(e, reader, next);
        }
        self.save(e)?;
        std::fs::File::open(self.inner.store.dir("machines"))?.sync_all()?;
        reader.stage = next;
        self.inner
            .store
            .put_durable(READERS, &reader.destination, &reader)
    }

    pub(in crate::machine) async fn template_builder_ready(
        &self,
        live: &fc::Vm,
        expected_marker: Option<&str>,
        profile: &str,
    ) -> Result<String> {
        let timeout = Duration::from_secs(self.inner.cfg.boot_timeout_sec.max(10));
        self.inner.guest.wait_ready(&live.vsock, timeout).await?;
        let pong = self.inner.guest.ping(&live.vsock).await?;
        anyhow::ensure!(
            pong.init_sha256 == self.inner.images.init_sha256(),
            "actual guest init executable differs from reviewed recipe"
        );
        let status = pong
            .clone_status
            .ok_or_else(|| anyhow!("template init omitted clone protocol"))?;
        // A parked service holds its workload frozen: its pid exists, its stage is `parked`.
        let service = profile == guest::SERVICE_READY_V1;
        anyhow::ensure!(
            (pong.main_pid != 0) == service
                && status.protocol == 1
                && status.profile == profile
                && status.stage == if service { "parked" } else { "builder" }
                && status.identity.is_none(),
            "template init is not at its pre-main barrier (profile {}, stage {}, pid {})",
            status.profile,
            status.stage,
            pong.main_pid
        );
        anyhow::ensure!(
            status.ram_marker.len() == 32 && expected_marker.is_none_or(|m| m == status.ram_marker),
            "restored init RAM marker differs from sealed artifact"
        );
        Ok(pong.version)
    }

    pub(in crate::machine) async fn configure_memory_clone(
        &self,
        e: &Entry,
        live: &fc::Vm,
    ) -> Result<String> {
        let machine = e.snapshot().id;
        let operation = if e.snapshot().warm_slot.is_some() {
            "warm_slot_fill"
        } else {
            "named_memory_clone"
        };
        let mut origin = e
            .snapshot()
            .clone_origin
            .ok_or_else(|| anyhow!("clone origin missing"))?;
        anyhow::ensure!(
            live.resumed
                && live.incarnation.is_some()
                && e.identity_trusted.load(Relaxed)
                && live.boot_identity.as_ref() == Some(&origin.artifact.boot_identity),
            "memory clone load/provenance is unconfirmed"
        );
        anyhow::ensure!(
            e.snapshot().launch_identity.is_none(),
            "unbound launch configuration requires a durable destination assignment"
        );
        let started = std::time::Instant::now();
        self.inner
            .vmm
            .resume(live)
            .await
            .context("resume into clone barrier")?;
        crate::profile::stage(
            operation,
            "resume_into_init",
            &machine,
            live.pid,
            started,
            true,
        );
        let version = self
            .template_builder_ready(
                live,
                Some(&origin.artifact.ram_marker),
                &origin.artifact.profile,
            )
            .await?;
        if origin.sandbox.is_some() {
            self.configure_sandbox_destination(e, live, origin).await?;
            return Ok(version);
        }
        // Queueing/disk load can take time. Freeze current wall time durably immediately
        // before the first configure, so delayed admission cannot start with a stale clock.
        if origin.stage == CloneStage::Loading {
            origin.configure.realtime_sec = Utc::now()
                .timestamp()
                .try_into()
                .context("host clock predates epoch")?;
            e.rec
                .lock()
                .unwrap()
                .clone_origin
                .as_mut()
                .unwrap()
                .configure = origin.configure.clone();
            self.clone_stage(e, CloneStage::Configuring)?;
        }
        let started = std::time::Instant::now();
        let configured = self
            .inner
            .guest
            .clone_control(
                &live.vsock,
                guest::Request {
                    op: "clone_configure_v1".into(),
                    clone_configure: Some(origin.configure.clone()),
                    ..Default::default()
                },
            )
            .await?;
        let identity = configured
            .identity
            .ok_or_else(|| anyhow!("clone identity acknowledgment missing"))?;
        let c = &origin.configure;
        anyhow::ensure!(
            configured.protocol == 1
                && configured.profile == origin.artifact.profile
                && configured.stage == "identity_done"
                && identity.generation == c.generation
                && identity.hostname == c.hostname
                && identity.ip == c.ip
                && identity.mac == c.mac
                && identity.machine_id.len() == 32
                && identity.machine_id.bytes().all(|v| v.is_ascii_hexdigit()),
            "clone acknowledged a different or incomplete identity"
        );
        if let Some(old) = origin.identity {
            anyhow::ensure!(
                old == identity,
                "clone identity changed after acknowledgment"
            );
        }
        e.rec
            .lock()
            .unwrap()
            .clone_origin
            .as_mut()
            .unwrap()
            .identity = Some(identity);
        // Durable identity before any unquarantine or activation request.
        self.clone_stage(e, CloneStage::IdentityDone)?;
        crate::profile::stage(
            operation,
            "identity_durable",
            &machine,
            live.pid,
            started,
            true,
        );
        Ok(version)
    }

    pub(in crate::machine) async fn activate_memory_clone(
        &self,
        e: &Entry,
        live: &fc::Vm,
    ) -> Result<String> {
        let entire = std::time::Instant::now();
        self.verify_live_launch(e, live)?;
        anyhow::ensure!(
            e.snapshot().launch_identity.is_none(),
            "unbound launch activation requires a durable destination assignment"
        );
        let operation = if e.snapshot().warm_slot.is_some() {
            "warm_claim"
        } else {
            "named_memory_clone"
        };
        let initial = e.snapshot();
        let paused = initial
            .clone_origin
            .as_ref()
            .is_some_and(|o| o.stage == CloneStage::Paused);
        if !paused {
            self.configure_memory_clone(e, live).await?;
        }
        self.activate_configured_clone(e, live, paused, operation, entire)
            .await
    }

    pub(in crate::machine) async fn activate_configured_clone(
        &self,
        e: &Entry,
        live: &fc::Vm,
        paused: bool,
        operation: &str,
        entire: std::time::Instant,
    ) -> Result<String> {
        self.verify_live_launch(e, live)?;
        if e.snapshot().launch_identity.is_some() {
            self.check_assigned_activation(e, live)?;
        }
        let r = e.snapshot();
        let machine = r.id;
        let origin = r
            .clone_origin
            .ok_or_else(|| anyhow!("clone origin missing"))?;
        anyhow::ensure!(
            e.identity_trusted.load(Relaxed)
                && live.incarnation.as_ref() == r.boot_incarnation.as_ref()
                && live.boot_identity.as_ref() == Some(&origin.artifact.boot_identity)
                && origin.identity.is_some(),
            "clone activation provenance or identity is unconfirmed"
        );
        let c = &origin.configure;
        if paused {
            let started = std::time::Instant::now();
            self.inner.vmm.resume_paused(live).await?;
            crate::profile::stage(
                operation,
                "resume_paused",
                &machine,
                live.pid,
                started,
                true,
            );
        }
        let started = std::time::Instant::now();
        self.activate_clone_network(&e.snapshot()).await?;
        crate::profile::stage(
            operation,
            "network_activate",
            &machine,
            live.pid,
            started,
            true,
        );
        let started = std::time::Instant::now();
        let activation = guest::Request {
            op: "clone_activate_v1".into(),
            clone_generation: c.generation.clone(),
            clone_activation_realtime_sec: Some(Utc::now().timestamp().try_into()?),
            realtime_ns: Some(crate::guestc::wall_clock_ns()?),
            ..Default::default()
        };
        if origin.sandbox.is_some() {
            let response = self
                .inner
                .guest
                .destination_control(&live.vsock, activation)
                .await?;
            sandbox::check_ack(&origin, &response, &["activating", "active"])?;
        } else {
            let activated = self
                .inner
                .guest
                .clone_control(&live.vsock, activation)
                .await?;
            if activated.stage == "hook_failed" {
                return Err(CloneHookFailed(
                    activated
                        .failure
                        .clone()
                        .unwrap_or_else(|| "resume hook failed".into()),
                )
                .into());
            }
            anyhow::ensure!(
                activated
                    .identity
                    .as_ref()
                    .is_some_and(|i| i.generation == c.generation)
                    && matches!(activated.stage.as_str(), "activating" | "active"),
                "clone activation generation mismatch"
            );
        }
        let wait = async {
            loop {
                let pong = self.inner.guest.ping(&live.vsock).await?;
                let ready = pong.clone_status.as_ref().is_some_and(|s| {
                    s.protocol == 1
                        && s.profile == origin.artifact.profile
                        && s.stage == "active"
                        && s.identity
                            .as_ref()
                            .is_some_and(|i| i.generation == c.generation)
                });
                if ready && origin.sandbox.is_some() {
                    sandbox::check_ack(&origin, &pong, &["active"])?;
                }
                if let Some(s) = pong
                    .clone_status
                    .as_ref()
                    .filter(|s| s.stage == "hook_failed")
                {
                    return Err(CloneHookFailed(
                        s.failure
                            .clone()
                            .unwrap_or_else(|| "resume hook failed".into()),
                    )
                    .into());
                }
                if ready && pong.main_pid > 0 {
                    return Ok::<_, anyhow::Error>(pong.version);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        // The resume hook has its own timeout, which the init enforces.
        let resume_s = origin
            .artifact
            .recipe
            .config
            .clone_hooks
            .as_ref()
            .map_or(0, |h| u64::from(h.resume_timeout_s) + 10);
        let version = tokio::time::timeout(
            Duration::from_secs(self.inner.cfg.boot_timeout_sec.max(10).max(resume_s)),
            wait,
        )
        .await
        .context("clone main-start barrier timeout")??;
        crate::profile::stage(operation, "main_started", &machine, live.pid, started, true);
        let started = std::time::Instant::now();
        let mut session = self
            .inner
            .guest
            .session(
                &live.vsock,
                guest::Request {
                    op: "exec".into(),
                    cmd: vec!["/bin/true".into()],
                    timeout_ms: 5000,
                    ..Default::default()
                },
            )
            .await?;
        let result = tokio::time::timeout(Duration::from_secs(10), guestc::collect(&mut session))
            .await
            .context("clone first command timeout")??;
        anyhow::ensure!(
            result.code == 0 && !result.timed_out,
            "clone first command failed"
        );
        self.clone_stage(e, CloneStage::Active)?;
        crate::profile::stage(
            operation,
            "first_exec_ready",
            &machine,
            live.pid,
            started,
            true,
        );
        crate::profile::stage(
            operation,
            "identity_activation_ready",
            &machine,
            live.pid,
            entire,
            true,
        );
        Ok(version)
    }
}

/// The resume hook of a service clone failed or timed out. The clone is never thawed.
#[derive(Debug)]
pub struct CloneHookFailed(pub String);

impl std::fmt::Display for CloneHookFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "clone {}", self.0)
    }
}

impl std::error::Error for CloneHookFailed {}
