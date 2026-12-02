//! Named snapshot memory backing and its durable readers. No public build policy is
//! enabled here: publication must be reached only after reviewed builder enforcement.
use super::*;
use sha2::{Digest, Sha256};
use std::os::unix::fs::{MetadataExt, PermissionsExt};

pub(super) const READERS: &str = "clone-readers";

/// A template's machine, snapshot and artifact generation.
pub(super) type TemplateKey = (String, String, String);
/// The result of one hashing of a template, shared with whoever waited for it.
pub(super) type TemplateFlight = Arc<Mutex<Option<Result<(), String>>>>;

mod policy;
pub(super) mod sandbox;
pub(super) use policy::*;
mod create;
mod start;
pub(super) use create::clone_mac;
pub(super) use start::CloneHookFailed;
mod recovery;
mod sealing;

/// The resolved workload held by a named memory artifact, independent of later edits.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloneRecipe {
    pub image: String,
    pub image_digest: String,
    #[serde(default)]
    pub image_config_digest: String,
    pub image_key: String,
    pub size: api::Size,
    #[serde(default)]
    pub root_disk_gb: u32,
    pub config: guest::Config,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ArtifactFile {
    pub bytes: u64,
    pub sha256: String,
    /// `st_dev` at sealing, for diagnosis only: ZFS gives a dataset another device number
    /// at each mount, so a reboot changes it. Kept so a rollback can still read the manifest.
    pub device: u64,
    pub inode: u64,
}

impl ArtifactFile {
    /// Same file with the same bytes. The inode survives a remount; the device does not.
    fn matches(&self, actual: &ArtifactFile) -> bool {
        self.bytes == actual.bytes && self.sha256 == actual.sha256 && self.inode == actual.inode
    }
}

/// Kept on the existing SnapshotRec, additive to the legacy memory-spec digest.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloneArtifact {
    pub schema: u32,
    pub generation: String,
    pub profile: String,
    #[serde(default)]
    pub ram_marker: String,
    pub namespace: String,
    pub source_host: String,
    pub init_sha256: String,
    pub init_protocol: u32,
    pub cpu_fingerprint: String,
    pub boot_identity: fc::BootIdentity,
    pub recipe: CloneRecipe,
    pub state: ArtifactFile,
    pub memory: ArtifactFile,
}
// SnapshotRec equality is used for compatibility tests; resolved config has no Eq.
impl PartialEq for CloneArtifact {
    fn eq(&self, other: &Self) -> bool {
        serde_json::to_value(self).ok() == serde_json::to_value(other).ok()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloneStage {
    Reserved,
    Loading,
    Configuring,
    IdentityDone,
    Paused,
    UnboundPaused,
    Active,
}

impl CloneStage {
    pub(super) fn as_str(&self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::Loading => "loading",
            Self::Configuring => "configuring",
            Self::IdentityDone => "identity_done",
            Self::Paused => "paused",
            Self::UnboundPaused => "unbound_paused",
            Self::Active => "active",
        }
    }
}

/// Reserved before disk/jail/load work, retained for every possible live mapping.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct CloneReader {
    pub source_machine: String,
    pub snapshot: String,
    pub generation: String,
    pub destination: String,
    pub namespace: String,
    pub stage: CloneStage,
}

impl Manager {
    pub(super) fn clone_readers(&self) -> Result<Vec<CloneReader>> {
        self.inner.store.list(READERS)
    }

    /// Caller holds the source entry lock, shared with reserve_named_clone. Missing or
    /// corrupt reference records refuse cleanup rather than treating uncertainty as zero.
    pub(super) fn check_clone_readers(
        &self,
        source: &str,
        snapshot: Option<&str>,
    ) -> Result<(), MError> {
        if self
            .clone_readers()?
            .iter()
            .any(|r| r.source_machine == source && snapshot.is_none_or(|s| r.snapshot == s))
        {
            return Err(MError::Conflict(
                "named memory snapshot still has clone readers".into(),
            ));
        }
        Ok(())
    }

    /// What lets `make_disks` clone a named snapshot without the source's lock: the destination's
    /// durable reader names this source, snapshot and generation. `reserve_named_clone` wrote
    /// it under that lock, and every operation that could remove, roll back or replace the
    /// snapshot checks it under that lock (`check_clone_readers`). Without it, refuse.
    pub(super) fn check_clone_reader(
        &self,
        source: &str,
        origin: &CloneOrigin,
        destination: &str,
    ) -> Result<()> {
        let held = self
            .inner
            .store
            .get::<CloneReader>(READERS, destination)?
            .is_some_and(|r| {
                r.source_machine == source
                    && r.snapshot == origin.snapshot
                    && r.generation == origin.artifact.generation
                    && r.destination == destination
            });
        anyhow::ensure!(
            held,
            "clone {destination} holds no reader of {source}/{}",
            origin.snapshot
        );
        Ok(())
    }

    pub(super) fn artifact_files(
        &self,
        source: &str,
        snapshot: &str,
        generation: &str,
    ) -> Result<[PathBuf; 2]> {
        for id in [source, snapshot, generation] {
            anyhow::ensure!(api::valid_id(id), "invalid memory artifact identity");
        }
        let dir = self
            .inner
            .cfg
            .jail_base()
            .join("memory-artifacts")
            .join(source)
            .join(snapshot);
        Ok(["state", "mem"].map(|ext| dir.join(format!("{generation}.{ext}"))))
    }

    /// Validates only metadata/identity on the hot path: file bytes were checked once at
    /// publication or daemon startup. Never hash RAM per clone or fall back to a copy.
    pub(super) async fn reserve_named_clone(
        &self,
        source: &str,
        snapshot: &str,
        destination: &str,
        namespace: &str,
    ) -> Result<(CloneArtifact, [PathBuf; 2]), MError> {
        if self.named_memory_profiles().is_empty() {
            return Err(invalid(
                "reviewed named memory profile is disabled or unavailable",
            ));
        }
        if !api::valid_id(destination) {
            return Err(invalid("invalid clone destination"));
        }
        self.verify_template_now(source, snapshot).await?;
        let e = self.own_entry(source)?;
        let _source_lock = e.lock.lock().await;
        let r = e.snapshot();
        if r.namespace != namespace
            && !r
                .template_birth
                .as_ref()
                .is_some_and(|b| b.profile == guest::SANDBOX_READY_V1)
        {
            return Err(invalid("memory clone requires the same namespace owner"));
        }
        if r.state == state::DESTROYING {
            return Err(MError::BadState(r.state));
        }
        let s = r
            .snapshots
            .iter()
            .find(|s| s.id == snapshot || s.name.as_deref() == Some(snapshot))
            .ok_or_else(|| MError::NoSnapshot(snapshot.into()))?;
        let (artifact, files) = self.checked_clone_artifact(&r, s, namespace)?;
        let a = &artifact;
        let reader = CloneReader {
            source_machine: source.into(),
            snapshot: s.id.clone(),
            generation: a.generation.clone(),
            destination: destination.into(),
            namespace: namespace.into(),
            stage: CloneStage::Reserved,
        };
        if let Some(old) = self.inner.store.get::<CloneReader>(READERS, destination)? {
            if old.source_machine != reader.source_machine
                || old.snapshot != reader.snapshot
                || old.generation != reader.generation
                || old.namespace != reader.namespace
            {
                return Err(MError::Conflict(
                    "clone destination already holds a different memory reference".into(),
                ));
            }
        } else {
            self.inner
                .store
                .put_durable(READERS, destination, &reader)?;
        }
        Ok((a.clone(), files))
    }

    /// The same provenance validator serves clone reservation and paused pool placement.
    pub(super) fn checked_clone_artifact(
        &self,
        r: &Record,
        s: &SnapshotRec,
        namespace: &str,
    ) -> Result<(CloneArtifact, [PathBuf; 2]), MError> {
        let a = s
            .clone_artifact
            .as_ref()
            .ok_or_else(|| invalid("snapshot is not a sealed memory template"))?;
        let sandbox = a.profile == guest::SANDBOX_READY_V1;
        let service = a.profile == guest::SERVICE_READY_V1;
        if (r.namespace != namespace && !sandbox)
            || r.state == state::DESTROYING
            || !self.named_memory_profiles().iter().any(|p| p == &a.profile)
        {
            return Err(invalid(
                "template owner or qualified profile is unavailable",
            ));
        }
        if s.memory.is_none()
            || a.schema != 1
            || (!sandbox && !service && a.profile != guest::INIT_READY_V1)
            || a.init_protocol != 1
            || a.recipe.root_disk_gb == 0
            || a.recipe.root_disk_gb != self.inner.cfg.root_disk_gb
            || a.ram_marker.len() != 32
            || (!sandbox
                && !service
                && (a.recipe.image != ALPINE
                    || a.recipe.image_digest != ALPINE.split('@').nth(1).unwrap_or("")
                    || a.recipe.image_config_digest != ALPINE_CONFIG_DIGEST))
            || a.namespace != r.namespace
            || a.source_host != self.inner.host_id
            || a.init_sha256 != self.inner.images.init_sha256()
            || self.inner.vmm.cpu_fingerprint().as_deref() != Some(a.cpu_fingerprint.as_str())
        {
            return Err(invalid(
                "memory template provenance/profile is incompatible",
            ));
        }
        if sandbox {
            self.check_sandbox_artifact(r, a)?;
        }
        if !self.inner.verified_templates.lock().unwrap().contains(&(
            r.id.clone(),
            s.id.clone(),
            a.generation.clone(),
        )) {
            return Err(invalid(
                "memory template has not passed artifact recovery verification",
            ));
        }
        let current = self
            .inner
            .vmm
            .boot_identity(a.boot_identity.device_profile == fc::REPORTING_PROFILE);
        if current.as_ref() != Some(&a.boot_identity) {
            return Err(invalid("memory template boot identity is incompatible"));
        }
        let files = self.artifact_files(&r.id, &s.id, &a.generation)?;
        check_inode(&files[0], &a.state)?;
        check_inode(&files[1], &a.memory)?;
        Ok((a.clone(), files))
    }

    /// Recovery verifies bytes before enabling clone reads. Corruption retains its files
    /// and readers, while leaving the artifact unavailable; unrelated machines can recover.
    /// Hashing gigabytes is slow, so the start does not wait for it: the gate on
    /// `verified_templates` refuses each template's clone reads until its own bytes pass, a
    /// clone read verifies its own template at once (`verify_template_now`), and nothing else at
    /// start reads the set (adoption checks the reader records, not the set).
    pub(super) fn verify_clone_artifacts_in_background(&self) -> tokio::task::JoinHandle<()> {
        self.inner.template_verification.store(true, Relaxed);
        let manager = self.clone();
        tokio::task::spawn_blocking(move || {
            if manager.verify_clone_artifacts() {
                manager.inner.template_verification.store(false, Relaxed);
            }
        })
    }

    /// The process is stopping: the pass ends at the next chunk it reads and leaves the rest
    /// of the templates unverified, because runtime teardown waits for a blocking task and the
    /// next daemon verifies them again. Never reset: a stopping process does not start again.
    /// A stopped pass keeps `template_verification` set: the templates it did not reach are
    /// unverified, not failed, and the ticks that run until the process ends must not drain
    /// their warm slots.
    pub fn stop_template_verification(&self) {
        self.inner.template_verification_stop.store(true, Relaxed);
    }

    /// False when the pass was stopped before it reached every template.
    pub(super) fn verify_clone_artifacts(&self) -> bool {
        let phase = std::time::Instant::now();
        let (mut templates, mut verified, mut stopped) = (0, 0, false);
        let stop = &self.inner.template_verification_stop;
        let entries: Vec<_> = self
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        'templates: for e in entries {
            let r = e.snapshot();
            for s in &r.snapshots {
                let Some(a) = &s.clone_artifact else {
                    continue;
                };
                if stop.load(Relaxed) {
                    stopped = true;
                    break 'templates;
                }
                templates += 1;
                #[cfg(test)]
                let held = self.inner.template_verification_hold.lock().unwrap().take();
                #[cfg(test)]
                if let Some(release) = held {
                    let _ = release.recv_timeout(Duration::from_secs(10));
                }
                match self.verify_template((r.id.clone(), s.id.clone(), a.generation.clone()), a) {
                    Ok(()) => verified += 1,
                    Err(_) if stop.load(Relaxed) => {
                        stopped = true;
                        break 'templates;
                    }
                    Err(error) => {
                        // A delete while the bytes were read removes the files: not corruption.
                        let listed =
                            self.inner
                                .machines
                                .lock()
                                .unwrap()
                                .get(&r.id)
                                .is_some_and(|e| {
                                    e.snapshot().snapshots.iter().any(|x| {
                                        x.id == s.id
                                            && x.clone_artifact
                                                .as_ref()
                                                .is_some_and(|c| c.generation == a.generation)
                                    })
                                });
                        if listed {
                            tracing::error!(machine = r.id, snapshot = s.id, err = %error, "memory template unavailable; backing retained");
                        }
                    }
                }
            }
        }
        tracing::info!(
            phase = "verify_clone_artifacts",
            templates,
            verified,
            stopped,
            elapsed_ms = phase.elapsed().as_millis() as u64,
            "startup phase"
        );
        !stopped
    }

    /// Hashes one template's files and, when they match the manifest, adds it to
    /// `verified_templates`. One thread hashes a template at a time: the pass and any clone
    /// reads that arrive meanwhile wait for that thread and share its result. Blocking.
    fn verify_template(&self, key: TemplateKey, a: &CloneArtifact) -> Result<(), String> {
        if self.inner.verified_templates.lock().unwrap().contains(&key) {
            return Ok(());
        }
        let flight = self
            .inner
            .template_flights
            .lock()
            .unwrap()
            .entry(key.clone())
            .or_default()
            .clone();
        let mut shared = flight.lock().unwrap();
        if let Some(result) = shared.clone() {
            return result;
        }
        if self.inner.verified_templates.lock().unwrap().contains(&key) {
            return Ok(());
        }
        #[cfg(test)]
        self.inner.template_hashes.fetch_add(1, Relaxed);
        let stop = &self.inner.template_verification_stop;
        let result = (|| -> Result<()> {
            let files = self.artifact_files(&key.0, &key.1, &a.generation)?;
            anyhow::ensure!(
                a.state.matches(&fingerprint_until(&files[0], stop)?),
                "template state differs from manifest"
            );
            anyhow::ensure!(
                a.memory.matches(&fingerprint_until(&files[1], stop)?),
                "template memory differs from manifest"
            );
            Ok(())
        })()
        .map_err(|error| format!("{error:#}"));
        if result.is_ok() {
            self.inner
                .verified_templates
                .lock()
                .unwrap()
                .insert(key.clone());
        }
        *shared = Some(result.clone());
        self.inner.template_flights.lock().unwrap().remove(&key);
        result
    }

    /// The template of `source`'s snapshot (an id or a name) while the pass has not verified
    /// it; none once it is verified, when the pass is over or when it names no template.
    pub(super) fn unverified_template(
        &self,
        source: &str,
        snapshot: &str,
    ) -> Option<(TemplateKey, CloneArtifact)> {
        if !self.inner.template_verification.load(Relaxed) {
            return None;
        }
        let r = self.entry(source).ok()?.snapshot();
        let s = r
            .snapshots
            .iter()
            .find(|s| s.id == snapshot || s.name.as_deref() == Some(snapshot))?;
        let a = s.clone_artifact.as_ref()?;
        let key = (r.id.clone(), s.id.clone(), a.generation.clone());
        (!self.inner.verified_templates.lock().unwrap().contains(&key)).then(|| (key, a.clone()))
    }

    /// A clone read of a template the pass has not reached verifies that template itself, off
    /// the async runtime, so a request that arrives while the pass runs is served as one that
    /// waited for the start was, and waits only for its own template. Call it before taking any
    /// lock. A mismatch is the refusal the gate gives after the pass.
    pub(super) async fn verify_template_now(
        &self,
        source: &str,
        snapshot: &str,
    ) -> Result<(), MError> {
        let Some((key, artifact)) = self.unverified_template(source, snapshot) else {
            return Ok(());
        };
        let manager = self.clone();
        let verified = tokio::task::spawn_blocking(move || manager.verify_template(key, &artifact))
            .await
            .map_err(|error| MError::Other(anyhow!("template verification task: {error}")))?;
        verified.map_err(|error| {
            if self.inner.template_verification_stop.load(Relaxed) {
                return MError::Conflict("the daemon is stopping; retry on the next one".into());
            }
            tracing::error!(machine = source, snapshot, err = %error, "memory template unavailable; backing retained");
            invalid("memory template has not passed artifact recovery verification")
        })
    }

    /// A closed watcher channel is not proof of process exit. Backing references survive
    /// until verified exit AND the caller's local disk/jail cleanup have completed.
    pub(super) fn release_clone_reader(
        &self,
        destination: &str,
        exited: &tokio::sync::watch::Receiver<bool>,
    ) -> Result<()> {
        anyhow::ensure!(
            *exited.borrow(),
            "clone VMM exit is unconfirmed; retaining memory reader"
        );
        anyhow::ensure!(
            !self.inner.cfg.run_dir().join(destination).exists()
                && !fc::jail_root(&self.inner.cfg.jail_base(), destination).exists(),
            "clone local backing cleanup is incomplete; retaining memory reader"
        );
        self.inner.store.delete_durable(READERS, destination)
    }
}

fn check_inode(path: &Path, expected: &ArtifactFile) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    anyhow::ensure!(
        meta.is_file()
            && meta.len() == expected.bytes
            && meta.ino() == expected.inode
            && meta.permissions().mode() & 0o222 == 0,
        "immutable memory artifact metadata changed"
    );
    Ok(())
}
pub(in crate::machine) fn fingerprint(path: &Path) -> Result<ArtifactFile> {
    fingerprint_until(path, &AtomicBool::new(false))
}

/// The hashing ends with an error at the first chunk read after `stop` is set.
fn fingerprint_until(path: &Path, stop: &AtomicBool) -> Result<ArtifactFile> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path)?;
    anyhow::ensure!(meta.is_file(), "memory artifact is not a regular file");
    let mut f = std::fs::File::open(path)?;
    let mut digest = Sha256::new();
    let mut buf = [0u8; 256 * 1024];
    loop {
        anyhow::ensure!(!stop.load(Relaxed), "hashing stopped");
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        digest.update(&buf[..n]);
    }
    Ok(ArtifactFile {
        bytes: meta.len(),
        sha256: hex::encode(digest.finalize()),
        device: meta.dev(),
        inode: meta.ino(),
    })
}

#[cfg(test)]
mod service_tests;
#[cfg(test)]
pub(in crate::machine) mod tests;
