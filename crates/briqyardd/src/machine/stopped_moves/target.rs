use super::source::{copy_move_disk, DISK_STREAM_DEADLINE};
use super::start_admission::quiet_stopped_record;
use super::target_reserve::{TargetPlan, TARGET_PLANS};
use super::*;
use briqyard_api::{
    move_reader::Format,
    move_writer::{DiskProof, DiskRole, Intent, TargetReady},
};
use std::num::NonZeroU64;
use tokio::io::AsyncRead;

pub(super) const TARGET_INPUTS: &str = "stopped-move-target-inputs";
pub(super) const TARGET_READY: &str = "stopped-move-target-ready";
const TARGET_ABORTS: &str = "stopped-move-target-aborts";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TargetInput {
    pub(super) manifest: SourceManifest,
    pub(super) parent_guid: NonZeroU64,
}

impl Manager {
    pub async fn accept_stopped_move_disk(
        &self,
        machine: &str,
        operation: &str,
        role: DiskRole,
        source_key: String,
        reader: impl AsyncRead + Unpin + Send + 'static,
    ) -> Result<(), MError> {
        let input = self
            .inner
            .store
            .get::<TargetInput>(TARGET_INPUTS, machine)?
            .filter(|input| {
                input.manifest.intent.identity.machine == machine
                    && input.manifest.intent.identity.operation == operation
            })
            .ok_or(MError::MoveUnresolved)?;
        let proof = input
            .manifest
            .disks
            .iter()
            .find(|proof| proof.role == role)
            .cloned()
            .ok_or(MError::MoveUnresolved)?;
        self.receive_stopped_move_disk(input.manifest.intent, proof, source_key, reader)
            .await
    }

    pub async fn abort_stopped_move_target(&self, intent: Intent) -> Result<HostMove, MError> {
        if !intent.valid()
            || intent.target.daemon != self.inner.host_id
            || self.recovery_fault().is_some()
            || self.started().at == api::DaemonStart::default().at
            || !crate::assignment_compatibility::stopped_move_floor_present(
                &self.inner.cfg.state_dir(),
            )?
        {
            return Err(MError::MoveUnresolved);
        }
        let turn = self.stopped_move_turn(&intent.identity.machine)?;
        let manager = self.clone();
        tokio::spawn(async move {
            let _turn = turn;
            let _io = manager.inner.zfs.io_scope()?;
            manager.abort_move_target(&intent).await
        })
        .await
        .map_err(anyhow::Error::from)?
    }

    async fn abort_move_target(&self, intent: &Intent) -> Result<HostMove, MError> {
        let id = &intent.identity;
        let store = &self.inner.store;
        let zfs = &self.inner.zfs;
        let before = store.get::<HostMove>(RECORDS, &id.machine)?;
        let prior = store.get::<Intent>(TARGET_ABORTS, &id.machine)?;
        if prior.as_ref().is_some_and(|old| old != intent)
            || before.as_ref().is_some_and(|old| {
                old.identity != *id
                    || !matches!(
                        old.phase,
                        HostPhase::TargetStaged | HostPhase::TargetAborted
                    )
            })
            || zfs.exists(&format!("m/{}", id.machine)).await?
        {
            return Err(MError::MoveUnresolved);
        }
        let plan = store.get::<TargetPlan>(TARGET_PLANS, &id.machine)?;
        if plan.as_ref().is_some_and(|plan| plan.intent != *intent)
            || before
                .as_ref()
                .is_some_and(|before| before.phase == HostPhase::TargetStaged)
                && plan.is_none()
        {
            return Err(MError::MoveUnresolved);
        }
        let parent = target_parent(intent);
        let mut guid = before
            .as_ref()
            .and_then(|before| before.cleanup_parent_guid);
        if guid.is_none() && zfs.exists(&parent).await? {
            let plan = plan.as_ref().ok_or(MError::MoveUnresolved)?;
            if !matches!(
                before.as_ref().map(|before| before.phase),
                Some(HostPhase::TargetStaged)
            ) {
                return Err(MError::MoveUnresolved);
            }
            guid = NonZeroU64::new(
                zfs.reserve_move_parent(&parent, &plan.claim()?, plan.disk_reservation())
                    .await?,
            );
        }
        let aborted = HostMove {
            format: Format::V1,
            identity: id.clone(),
            daemon: self.inner.host_id.clone(),
            phase: HostPhase::TargetAborted,
            cleanup_parent_guid: guid,
        };
        {
            let _transition = self
                .inner
                .namespace_lifecycle
                .try_write()
                .map_err(|_| MError::MoveUnresolved)?;
            let mut moves = MoveReaders::load(store, &self.inner.host_id)?;
            let machines = self.inner.machines.lock().unwrap();
            if moves.records.get(&id.machine) != before.as_ref()
                || machines.contains_key(&id.machine)
                || store.get::<Record>("machines", &id.machine)?.is_some()
                || (before.is_none() && self.namespace_of(&id.namespace).is_some())
            {
                return Err(MError::MoveUnresolved);
            }
            if prior.is_none() {
                store.put_durable(TARGET_ABORTS, &id.machine, intent)?;
            } else {
                store.sync_dir(TARGET_ABORTS)?;
            }
            if before.as_ref() != Some(&aborted) {
                moves.records.insert(id.machine.clone(), aborted.clone());
                let moves = MoveReaders::from_records(
                    moves.records,
                    moves.address_holds.records,
                    &self.inner.host_id,
                )?;
                store.put_durable_published(RECORDS, &id.machine, &aborted, || {
                    *self.inner.stopped_moves.lock().unwrap() = moves;
                })?;
            } else {
                store.sync_dir(RECORDS)?;
            }
            self.inner
                .stopped_move_compute
                .lock()
                .unwrap()
                .remove(&id.machine);
        }
        self.prove_private_move_parent_absent(&aborted).await?;
        Ok(aborted)
    }

    pub async fn bind_stopped_move_target_input(
        &self,
        manifest: SourceManifest,
    ) -> Result<(), MError> {
        let intent = &manifest.intent;
        let id = &intent.identity;
        let _turn = self.stopped_move_turn(&id.machine)?;
        let store = &self.inner.store;
        let plan = store
            .get::<TargetPlan>(TARGET_PLANS, &id.machine)?
            .ok_or(MError::MoveUnresolved)?;
        let stage = store
            .get::<HostMove>(RECORDS, &id.machine)?
            .ok_or(MError::MoveUnresolved)?;
        let parent_guid = stage.cleanup_parent_guid.ok_or(MError::MoveUnresolved)?;
        if self.recovery_fault().is_some()
            || !intent.valid()
            || stage.identity != *id
            || stage.daemon != self.inner.host_id
            || intent.target.daemon != self.inner.host_id
            || stage.phase != HostPhase::TargetStaged
            || plan.intent != *intent
            || !valid_target_manifest(&manifest)
            || plan.offer != manifest.offer()?
            || self.move_backup_scope(&manifest.record)? != manifest.backup_scope
            || self.inner.zfs.guid(&target_parent(intent)).await? != parent_guid.get()
        {
            return Err(MError::MoveUnresolved);
        }
        for kind in [RECORDS, TARGET_PLANS, crate::store::NAMESPACES, "endpoints"] {
            store.sync_dir(kind)?;
        }
        let machine = id.machine.clone();
        if let Some(prior) = store.get::<TargetInput>(TARGET_INPUTS, &machine)? {
            if prior.parent_guid != parent_guid || prior.manifest.digest()? != manifest.digest()? {
                return Err(MError::MoveUnresolved);
            }
            store.sync_dir(TARGET_INPUTS)?;
        } else {
            store.put_durable(
                TARGET_INPUTS,
                &machine,
                &TargetInput {
                    manifest,
                    parent_guid,
                },
            )?;
        }
        Ok(())
    }

    pub async fn receive_stopped_move_disk(
        &self,
        intent: Intent,
        proof: DiskProof,
        source_key: String,
        reader: impl AsyncRead + Unpin + Send + 'static,
    ) -> Result<(), MError> {
        let turn = self.stopped_move_turn(&intent.identity.machine)?;
        let stream = self.stopped_move_stream_turn()?;
        let manager = self.clone();
        tokio::spawn(async move {
            let _turn = turn;
            let _stream = stream;
            let zfs = &manager.inner.zfs;
            let _io = zfs.io_scope()?;
            let input = manager.target_input(&intent).await?;
            if !input.manifest.disks.contains(&proof)
                || api::poolkey::id(&source_key).as_deref()
                    != Some(input.manifest.source_key_id.as_str())
            {
                return Err(MError::MoveUnresolved);
            }
            let limit = proof.stream_limit().ok_or(MError::MoveUnresolved)?;
            let disk = target_disk(&intent, proof.role);
            if zfs.exists(&disk).await? {
                // A replay sends a received disk again: take the stream to its end, or the
                // source still holds the machine when the next disk is asked for.
                tokio::time::timeout(
                    DISK_STREAM_DEADLINE,
                    copy_move_disk(reader, tokio::io::sink(), limit),
                )
                .await
                .map_err(anyhow::Error::from)??;
            } else {
                zfs.receive_new_with(&disk, move |writer| async move {
                    tokio::time::timeout(
                        DISK_STREAM_DEADLINE,
                        copy_move_disk(reader, writer, limit),
                    )
                    .await?
                })
                .await?;
            }
            manager.verify_target_disk(&intent, &proof).await?;
            if !zfs.inherits_pool_key(&disk).await? {
                zfs.inherit_move_key(&disk, &source_key).await?;
            }
            if !zfs.inherits_pool_key(&disk).await? {
                return Err(MError::MoveUnresolved);
            }
            Ok(())
        })
        .await
        .map_err(anyhow::Error::from)?
    }

    pub async fn stopped_move_target_ready(&self, intent: &Intent) -> Result<TargetReady, MError> {
        let _turn = self.stopped_move_turn(&intent.identity.machine)?;
        let input = self.target_input(intent).await?;
        let zfs = &self.inner.zfs;
        for disk in &input.manifest.disks {
            self.verify_target_disk(intent, disk).await?;
            if !zfs
                .inherits_pool_key(&target_disk(intent, disk.role))
                .await?
            {
                return Err(MError::MoveUnresolved);
            }
        }
        if input.manifest.record.volume.is_none()
            && zfs.exists(&target_disk(intent, DiskRole::Data)).await?
        {
            return Err(MError::MoveUnresolved);
        }
        let ready = TargetReady {
            intent: intent.clone(),
            stage_parent_guid: input.parent_guid,
            source_manifest_sha256: input.manifest.digest()?,
        };
        let store = &self.inner.store;
        let machine = &intent.identity.machine;
        if let Some(prior) = store.get::<TargetReady>(TARGET_READY, machine)? {
            if prior != ready {
                return Err(MError::MoveUnresolved);
            }
            store.sync_dir(TARGET_READY)?;
        } else {
            store.put_durable(TARGET_READY, machine, &ready)?;
        }
        Ok(ready)
    }

    async fn target_input(&self, intent: &Intent) -> Result<TargetInput, MError> {
        let id = &intent.identity;
        let store = &self.inner.store;
        if !intent.valid()
            || intent.target.daemon != self.inner.host_id
            || self.recovery_fault().is_some()
        {
            return Err(MError::MoveUnresolved);
        }
        let staged = store
            .get::<HostMove>(RECORDS, &id.machine)?
            .ok_or(MError::MoveUnresolved)?;
        let input = store
            .get::<TargetInput>(TARGET_INPUTS, &id.machine)?
            .ok_or(MError::MoveUnresolved)?;
        if staged.identity != *id
            || staged.daemon != self.inner.host_id
            || staged.phase != HostPhase::TargetStaged
            || staged.cleanup_parent_guid != Some(input.parent_guid)
            || input.manifest.intent != *intent
            || !valid_target_manifest(&input.manifest)
            || self.move_backup_scope(&input.manifest.record)? != input.manifest.backup_scope
            || self.inner.zfs.guid(&target_parent(intent)).await? != input.parent_guid.get()
        {
            return Err(MError::MoveUnresolved);
        }
        store.sync_dir(RECORDS)?;
        store.sync_dir(TARGET_INPUTS)?;
        Ok(input)
    }

    pub(super) async fn verify_target_disk(
        &self,
        intent: &Intent,
        proof: &DiskProof,
    ) -> Result<(), MError> {
        let zfs = &self.inner.zfs;
        let disk = target_disk(intent, proof.role);
        let snap = &intent.identity.operation;
        if !matches!(zfs.snapshots(&disk).await?.as_slice(), [found] if found == snap)
            || zfs.guid(&format!("{disk}@{snap}")).await? != proof.snapshot_guid.get()
            || zfs.volsize(&disk).await? != proof.logical_bytes.get()
        {
            return Err(MError::MoveUnresolved);
        }
        Ok(())
    }
}

fn valid_target_manifest(manifest: &SourceManifest) -> bool {
    let id = &manifest.intent.identity;
    let record = &manifest.record;
    let roles = match manifest.disks.as_slice() {
        [root] => root.role == DiskRole::Root && manifest.record.volume.is_none(),
        [root, data] => {
            root.role == DiskRole::Root
                && data.role == DiskRole::Data
                && manifest.record.volume.is_some()
                && root.snapshot_guid != data.snapshot_guid
        }
        _ => false,
    };
    roles
        && manifest
            .disks
            .iter()
            .all(|disk| disk.stream_limit().is_some())
        && record.id == id.machine
        && record.namespace == id.namespace
        && record.version == id.stopped_version
        && quiet_stopped_record(record)
        && manifest.namespace.id == id.namespace
        && manifest.namespace.subnet_index == record.subnet_index
        && manifest.namespace.quota == api::Quota::default()
        && manifest.endpoints.len() == id.endpoints.len()
        && manifest
            .endpoints
            .iter()
            .zip(&id.endpoints)
            .all(|(endpoint, id)| {
                endpoint.id == *id
                    && endpoint.machine_id == record.id
                    && endpoint.namespace == record.namespace
                    && endpoint.port != 0
                    && matches!(
                        (
                            endpoint.protocol.as_str(),
                            endpoint.host_port,
                            endpoint.host.is_empty()
                        ),
                        ("tcp", Some(1..=u16::MAX), true) | ("http", None, false)
                    )
            })
}

pub(super) fn target_parent(intent: &Intent) -> String {
    format!("moves/target/{}", intent.identity.operation)
}

pub(super) fn target_disk(intent: &Intent, role: DiskRole) -> String {
    format!("{}/{}", target_parent(intent), role.name())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::tests::{harness, record};
    use briqyard_api::move_reader::{Format, HostLossPredecessor, MoveIdentity};
    use briqyard_api::move_writer::Participant;

    #[tokio::test]
    async fn stopped_move_target_ready_requires_both_exact_rekeyed_disks() {
        let h = harness("10.64.0.0/22", 4096).await;
        let m = &h.m;
        let namespace = h.namespace("t1").rec;
        let mut machine = record();
        machine.id = "m_staged".into();
        machine.state = state::STOPPED.into();
        machine.version = 42;
        machine.subnet_index = namespace.subnet_index;
        machine.volume = Some(api::VolumeSpec {
            size_gb: 1,
            mount: "/data".into(),
            from: None,
        });
        let member = |daemon: &str, url: &str| Participant {
            daemon: daemon.into(),
            url: url.into(),
            registration: HostLossPredecessor {
                tls_fingerprint: "a".repeat(64),
                enrollment_id: None,
            },
        };
        let intent = Intent {
            epoch: "epoch_moves".into(),
            caller_digest: "a".repeat(64),
            identity: MoveIdentity {
                operation: "mv_ready".into(),
                machine: machine.id.clone(),
                namespace: machine.namespace.clone(),
                stopped_version: machine.version,
                source: "fleet_source".into(),
                target: "fleet_target".into(),
                endpoints: Vec::new(),
            },
            source: member("source_daemon", "https://source.invalid"),
            target: member(m.host_id(), "https://target.invalid"),
        };
        let store = &m.inner.store;
        let disk_zfs = &m.inner.zfs;
        let mut disks = Vec::new();
        for role in [DiskRole::Root, DiskRole::Data] {
            let disk = target_disk(&intent, role);
            disk_zfs.create(&disk, 1 << 20).await.unwrap();
            disk_zfs
                .snapshot(&disk, &intent.identity.operation)
                .await
                .unwrap();
            disks.push(DiskProof {
                role,
                snapshot_guid: NonZeroU64::new(
                    disk_zfs
                        .guid(&format!("{disk}@{}", intent.identity.operation))
                        .await
                        .unwrap(),
                )
                .unwrap(),
                logical_bytes: NonZeroU64::new(1 << 20).unwrap(),
            });
        }
        let parent_guid =
            NonZeroU64::new(disk_zfs.guid(&target_parent(&intent)).await.unwrap()).unwrap();
        let input = TargetInput {
            manifest: SourceManifest {
                intent: intent.clone(),
                parent_guid: NonZeroU64::new(7).unwrap(),
                source_key_id: api::poolkey::id(&"c".repeat(64)).unwrap(),
                backup_scope: None,
                disks,
                record: machine,
                namespace,
                endpoints: Vec::new(),
            },
            parent_guid,
        };
        let id = &intent.identity.machine;
        store.put_durable(TARGET_INPUTS, id, &input).unwrap();
        store
            .put_durable(
                RECORDS,
                id,
                &HostMove {
                    format: Format::V1,
                    identity: intent.identity.clone(),
                    daemon: m.host_id().into(),
                    phase: HostPhase::TargetStaged,
                    cleanup_parent_guid: Some(parent_guid),
                },
            )
            .unwrap();
        *m.inner.stopped_moves.lock().unwrap() = MoveReaders::load(store, m.host_id()).unwrap();
        assert!(matches!(
            m.start(id, None).await,
            Err(MError::MoveUnresolved)
        ));
        h.pool.answer("encryptionroot", "-\n");
        assert!(matches!(
            m.stopped_move_target_ready(&intent).await,
            Err(MError::MoveUnresolved)
        ));
        h.pool.answer("encryptionroot", "byard\n");
        let receipt = m.stopped_move_target_ready(&intent).await.unwrap();
        assert_eq!(m.stopped_move_target_ready(&intent).await.unwrap(), receipt);
        // A replay sends a received disk again, and its source holds the machine until the
        // stream is taken to its end.
        let (mut source, target) = tokio::io::duplex(4096);
        let sent = tokio::spawn(async move {
            tokio::io::AsyncWriteExt::write_all(&mut source, &[1; 1 << 16]).await
        });
        let root = DiskProof {
            role: DiskRole::Root,
            snapshot_guid: NonZeroU64::new(
                disk_zfs
                    .guid(&format!(
                        "{}@mv_ready",
                        target_disk(&intent, DiskRole::Root)
                    ))
                    .await
                    .unwrap(),
            )
            .unwrap(),
            logical_bytes: NonZeroU64::new(1 << 20).unwrap(),
        };
        m.receive_stopped_move_disk(intent.clone(), root, "c".repeat(64), target)
            .await
            .unwrap();
        sent.await.unwrap().expect("the whole stream is taken");
        disk_zfs
            .grow(&target_disk(&intent, DiskRole::Data), 2 << 20)
            .await
            .unwrap();
        assert!(matches!(
            m.stopped_move_target_ready(&intent).await,
            Err(MError::MoveUnresolved)
        ));
    }
}
