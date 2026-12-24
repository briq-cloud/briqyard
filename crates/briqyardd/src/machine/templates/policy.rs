//! One reviewed public pre-main recipe. No caller-selected preparation shell or promotion.
use super::*;

const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
#[cfg(target_arch = "x86_64")]
pub(super) const ALPINE: &str = "docker.io/library/alpine@sha256:85f2b723e106c34644cd5851d7e81ee87da98ac54672b29947c052a45d31dc2f";
#[cfg(target_arch = "aarch64")]
pub(super) const ALPINE: &str = "docker.io/library/alpine@sha256:24bb3511a0db7b5114a4aee033c65a8a4148f39b7b80a398e548546db967a36f";

#[cfg(target_arch = "x86_64")]
pub(super) const ALPINE_CONFIG_DIGEST: &str =
    "sha256:706db57fb2063f39f69632c5b5c9c439633fda35110e65587c5d85553fd1cc38";
#[cfg(target_arch = "aarch64")]
pub(super) const ALPINE_CONFIG_DIGEST: &str =
    "sha256:171e65262c8018f8f09a360006af2acbb2c0c494cb2be933025b466ea3d672dc";

/// Immutable provenance written before the builder's first image pull or boot.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TemplateBirth {
    pub schema: u32,
    pub profile: String,
    pub namespace: String,
    pub image: String,
    pub init_sha256: String,
    /// `service-ready-v1` only: the immutable park and resume hooks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hooks: Option<guest::CloneHooks>,
}

impl TemplateBirth {
    /// A service builder boots and runs like a machine; the other profiles are quarantined.
    pub fn is_service(&self) -> bool {
        self.profile == guest::SERVICE_READY_V1
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloneOrigin {
    pub source_machine: String,
    pub snapshot: String,
    pub artifact: CloneArtifact,
    pub configure: guest::CloneConfigure,
    pub identity: Option<guest::CloneIdentity>,
    pub stage: CloneStage,
    #[serde(default)]
    pub mapping_exited: bool,
    /// Persisted before a VMM launch can begin, even before a PID is available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_host_boot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<sandbox::Binding>,
}

impl Manager {
    /// Availability describes implemented, configured profiles. Hardware correctness and
    /// performance still require native evidence; no qualification checkbox bypasses checks.
    pub fn named_memory_profiles(&self) -> Vec<String> {
        let cfg = &self.inner.cfg;
        let boot = self.inner.vmm.boot_identity(false);
        let available = cfg.templates.enabled
            && cfg.templates.init_ready_init_sha256.len() == 64
            && cfg.templates.init_ready_init_sha256 == self.inner.images.init_sha256()
            && !cfg.jailer.as_os_str().is_empty()
            && cfg.kernel_args.is_empty()
            && boot.as_ref().is_some_and(|i| i.compatible(i))
            && self.inner.vmm.cpu_fingerprint().is_some()
            && !self.inner.images.registries.iter().any(|(host, _, _)| {
                matches!(
                    host.as_str(),
                    "docker.io" | "index.docker.io" | "registry-1.docker.io"
                )
            });
        let mut profiles = if available {
            vec![guest::INIT_READY_V1.into()]
        } else {
            vec![]
        };
        if available && cfg.templates.service_ready {
            profiles.push(guest::SERVICE_READY_V1.into());
        }
        if self.sandbox_available() {
            profiles.push(guest::SANDBOX_READY_V1.into());
        }
        profiles
    }

    pub(in crate::machine) fn template_birth(
        &self,
        req: &api::CreateMachineRequest,
        role: Option<Role>,
    ) -> Result<Option<TemplateBirth>, MError> {
        let Some(profile) = &req.template_build else {
            return Ok(None);
        };
        if profile != guest::SERVICE_READY_V1 && req.clone_hooks.is_some() {
            return Err(invalid(
                "clone_hooks belong to the service-ready-v1 profile",
            ));
        }
        if profile == guest::SANDBOX_READY_V1 {
            return self.sandbox_birth(req, role).map(Some);
        }
        let bound = &self.inner.cfg.templates.init_ready_init_sha256;
        if !self
            .named_memory_profiles()
            .iter()
            .any(|supported| supported == profile)
        {
            return Err(invalid(
                "reviewed init-ready recipe/init/jailer is unavailable",
            ));
        }
        if profile == guest::SERVICE_READY_V1 {
            return self.service_birth(req, role).map(Some);
        }
        if req.image != ALPINE
            || req.size.vcpus != 1
            || req.size.memory_mb != 256
            || req.size.cpu_millis.is_some()
            || role.is_some()
            || req.fork.is_some()
            || req.restore.is_some()
            || req.volume.is_some()
            || req.entrypoint.is_some()
            || req.cmd.is_some()
            || !req.env.is_empty()
            || !req.files.is_empty()
            || !req.ports.is_empty()
            || req.limits.is_some()
            || req.disk_limits.is_some()
            || req.restart.is_some()
            || req.probes.is_some()
            || req.backup.is_some()
            || req.start == Some(false)
            || !matches!(req.sleep.as_str(), "" | "never")
            || req
                .egress
                .as_ref()
                .is_some_and(|e| e.mode != api::egress::NONE || e.via.is_some() || e.siblings)
            || self.inner.images.registries.iter().any(|(host, _, _)| {
                matches!(
                    host.as_str(),
                    "docker.io" | "index.docker.io" | "registry-1.docker.io"
                )
            })
        {
            return Err(invalid("template build requires the fixed public Alpine recipe without overrides, private registry credentials, or ingress"));
        }
        Ok(Some(TemplateBirth {
            schema: 1,
            profile: profile.clone(),
            namespace: req.namespace.clone(),
            image: req.image.clone(),
            init_sha256: bound.clone(),
            hooks: None,
        }))
    }

    /// A service builder is an ordinary running machine whose memory is sealed after its
    /// park hook. What a clone cannot rebuild is refused here, before anything is created.
    fn service_birth(
        &self,
        req: &api::CreateMachineRequest,
        role: Option<Role>,
    ) -> Result<TemplateBirth, MError> {
        let hooks = req
            .clone_hooks
            .clone()
            .ok_or_else(|| invalid("service-ready-v1 requires clone_hooks"))?;
        hooks.validate().map_err(|e| invalid(e.to_string()))?;
        if !classes::normalized(&req.runtime_class).is_empty() {
            return Err(invalid(
                "a service template builder runs in the default runtime class",
            ));
        }
        if req.image.is_empty()
            || role.is_some()
            || req.fork.is_some()
            || req.restore.is_some()
            || req.volume.is_some()
            || req.sandbox_seed.is_some()
            || req.start == Some(false)
            || !matches!(req.sleep.as_str(), "" | "never")
        {
            return Err(invalid(
                "a service template builder is an image without volume, fork, restore or sleep",
            ));
        }
        Ok(TemplateBirth {
            schema: 1,
            profile: guest::SERVICE_READY_V1.into(),
            namespace: req.namespace.clone(),
            image: req.image.clone(),
            init_sha256: self.inner.cfg.templates.init_ready_init_sha256.clone(),
            hooks: Some(hooks),
        })
    }

    pub(in crate::machine) fn check_template_image(&self, r: &Record) -> Result<()> {
        let Some(birth) = &r.template_birth else {
            return Ok(());
        };
        if birth.profile == guest::SANDBOX_READY_V1 {
            return self.check_sandbox_builder(r);
        }
        if birth.is_service() {
            anyhow::ensure!(
                birth.schema == 1
                    && birth.namespace == r.namespace
                    && birth.image == r.image
                    && birth.init_sha256 == self.inner.images.init_sha256()
                    && birth.hooks.as_ref().is_some_and(|h| h.validate().is_ok())
                    && classes::normalized(&r.runtime_class).is_empty()
                    && r.volume.is_none()
                    && r.pending.is_none()
                    && r.clone_origin.is_none(),
                "service template provenance mismatch"
            );
            return Ok(());
        }
        let cfg = &r.image_config;
        anyhow::ensure!(
            birth.schema == 1
                && birth.profile == guest::INIT_READY_V1
                && birth.namespace == r.namespace
                && birth.image == ALPINE
                && r.image == ALPINE
                && r.image_digest == ALPINE.split('@').nth(1).unwrap_or("")
                && r.image_config_digest == ALPINE_CONFIG_DIGEST
                && birth.init_sha256 == self.inner.images.init_sha256()
                && r.image_key == self.inner.images.key(&r.image_digest)
                && cfg.entrypoint.is_empty()
                && cfg.cmd == ["/bin/sh"]
                && cfg.env == BTreeMap::from([("PATH".into(), PATH.into())])
                && cfg.workdir == "/"
                && cfg.user.is_empty()
                && cfg.volumes.is_empty()
                && cfg.exposed_ports.is_empty()
                && r.size.vcpus == 1
                && r.size.memory_mb == 256
                && r.size.cpu_millis.is_none()
                && r.entrypoint.as_ref().is_some_and(|v| v.is_empty())
                && r.cmd.as_ref() == Some(&builder_config().cmd)
                && r.pending.is_none()
                && r.root_key == r.image_key
                && r.backup.policy.is_none()
                && r.egress.mode == api::egress::NONE
                && r.volume.is_none()
                && r.env.is_empty()
                && r.files.is_empty()
                && r.ports.is_empty(),
            "reviewed template image/config/provenance mismatch"
        );
        Ok(())
    }

    /// An ordinary stop, and one of a sealed sandbox seed: its clones read the sealed files, not
    /// its process, so a request may end that and give its memory back (ADR 0192). Only that:
    /// no suspend, and nothing starts it again. Sealed means recorded with its bytes verified,
    /// not that a new clone would be admitted: a seed an earlier build sealed may admit none
    /// while its clones still read it.
    pub(in crate::machine) fn stop_operation(
        &self,
        r: &Record,
        why: &str,
        suspend: bool,
    ) -> Result<(), MError> {
        if why == stop::USER && !suspend && self.has_verified_seed(r) {
            return Ok(());
        }
        self.ordinary_operation(r)
    }

    fn has_verified_seed(&self, r: &Record) -> bool {
        let verified = self.inner.verified_templates.lock().unwrap();
        seed_artifacts(r).any(|(snapshot, a)| {
            verified.contains(&(r.id.clone(), snapshot.into(), a.generation.clone()))
        })
    }

    /// Before a seed's stop: verifies now what the start's pass has not reached, as a clone
    /// read does. One that fails is logged there, and the stop's own gate decides. Call it
    /// before taking any lock.
    pub(in crate::machine) async fn verify_seed_now(&self, r: &Record) {
        for (snapshot, _) in seed_artifacts(r) {
            let _ = self.verify_template_now(&r.id, snapshot).await;
        }
    }

    pub(in crate::machine) fn ordinary_operation(&self, r: &Record) -> Result<(), MError> {
        if r.launch_identity.is_some() {
            let entry = self.entry(&r.id)?;
            if !self.assignment_publication_allowed(r, entry.identity_trusted.load(Relaxed)) {
                return Err(MError::Conflict(
                    "assigned VMM ownership and continuity are not verified".into(),
                ));
            }
        }
        if r.template_birth.as_ref().is_some_and(|b| !b.is_service()) {
            return Err(MError::Conflict(
                "sealed template builder permits status, memory seal and destroy only".into(),
            ));
        }
        if r.clone_origin
            .as_ref()
            .is_some_and(|o| o.stage != CloneStage::Active)
        {
            return Err(MError::Conflict(
                "memory clone has not crossed its activation barrier".into(),
            ));
        }
        Ok(())
    }
}

/// A sandbox builder: the machine a seed is sealed from.
pub(in crate::machine) fn is_seed(r: &Record) -> bool {
    r.template_birth
        .as_ref()
        .is_some_and(|b| b.profile == guest::SANDBOX_READY_V1)
}

/// A sandbox builder's sealed artifacts, by snapshot: what its clones are made from. None for
/// any other machine.
pub(in crate::machine) fn seed_artifacts(
    r: &Record,
) -> impl Iterator<Item = (&str, &CloneArtifact)> {
    let seed = is_seed(r);
    r.snapshots
        .iter()
        .filter(move |_| seed)
        .filter_map(|s| Some((s.id.as_str(), s.clone_artifact.as_ref()?)))
}

pub(in crate::machine) fn builder_config() -> guest::Config {
    guest::Config {
        template_profile: Some(guest::INIT_READY_V1.into()),
        cmd: vec!["/bin/sleep".into(), "2147483647".into()],
        env: BTreeMap::from([("PATH".into(), PATH.into())]),
        workdir: "/".into(),
        stop_timeout_sec: 10,
        ..Default::default()
    }
}
