use super::*;
use crate::machine::views::ReserveError;
use crate::store::NAMESPACES;
use briqyard_api::move_reader::Format;
use briqyard_api::move_writer::{DiskProof, DiskRole, Intent};
use std::collections::BTreeSet;
use std::num::NonZeroU64;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(super) const SOURCE_INTENTS: &str = "stopped-move-source-intents";
pub(super) const SOURCE_MANIFESTS: &str = "stopped-move-source-manifests";
pub(super) const DISK_STREAM_DEADLINE: Duration = Duration::from_secs(20 * 60);

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceManifest {
    pub intent: Intent,
    pub parent_guid: NonZeroU64,
    pub source_key_id: String,
    pub backup_scope: Option<String>,
    pub disks: Vec<DiskProof>,
    pub(crate) record: Record,
    pub(crate) namespace: NamespaceRec,
    pub(crate) endpoints: Vec<EndpointRec>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceOffer {
    pub identity: MoveIdentity,
    pub size: api::Size,
    pub root_bytes: NonZeroU64,
    pub data_bytes: Option<NonZeroU64>,
    pub backup_scope: Option<String>,
    pub namespace_created_at: DateTime<Utc>,
    pub endpoints: Vec<EndpointRec>,
}

impl SourceManifest {
    pub(in crate::machine) fn digest(&self) -> anyhow::Result<String> {
        use sha2::{Digest, Sha256};
        let mut value = serde_json::to_value(self)?;
        value.sort_all_objects();
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(&value)?)))
    }

    pub(super) fn offer(&self) -> Result<SourceOffer, MError> {
        let [root, remaining @ ..] = self.disks.as_slice() else {
            return Err(MError::MoveUnresolved);
        };
        let data_bytes = match (root.role, remaining, self.record.volume.is_some()) {
            (DiskRole::Root, [], false) => None,
            (DiskRole::Root, [data], true) if data.role == DiskRole::Data => {
                Some(data.logical_bytes)
            }
            _ => return Err(MError::MoveUnresolved),
        };
        Ok(SourceOffer {
            identity: self.intent.identity.clone(),
            size: self.record.size,
            root_bytes: root.logical_bytes,
            data_bytes,
            backup_scope: self.backup_scope.clone(),
            namespace_created_at: self.namespace.created_at,
            endpoints: self.endpoints.clone(),
        })
    }
}

impl Manager {
    pub async fn stopped_move_source_offer(
        &self,
        identity: &MoveIdentity,
    ) -> Result<SourceOffer, MError> {
        if !identity.valid()
            || self
                .stopped_move_start_refusal(&identity.machine, identity.stopped_version)?
                .is_none()
        {
            return Err(MError::MoveUnresolved);
        }
        let entry = self.own_entry(&identity.machine)?;
        let (_backup, _entry) = entry.lock_with_turn().await;
        self.check_move_entry(&entry)?;
        let record = entry.snapshot();
        if record.version != identity.stopped_version
            || record.namespace != identity.namespace
            || !self.quiet_stopped_move_source(&entry, &record)
        {
            return Err(MError::MoveUnresolved);
        }
        let store = &self.inner.store;
        let namespace = store
            .get::<NamespaceRec>(NAMESPACES, &identity.namespace)?
            .ok_or(MError::MoveUnresolved)?;
        let endpoints = self.source_endpoint_rows(identity)?;
        let root_bytes = self.source_move_disk_bytes(&record.root_dataset()).await?;
        let data_bytes = if record.volume.is_some() {
            Some(self.source_move_disk_bytes(&record.data_dataset()).await?)
        } else {
            None
        };
        Ok(SourceOffer {
            identity: identity.clone(),
            size: record.size,
            root_bytes,
            data_bytes,
            backup_scope: self.move_backup_scope(&record)?,
            namespace_created_at: namespace.created_at,
            endpoints,
        })
    }

    async fn source_move_disk_bytes(&self, disk: &str) -> Result<NonZeroU64, MError> {
        let zfs = &self.inner.zfs;
        if !zfs.exists(disk).await?
            || !zfs.snapshots(disk).await?.is_empty()
            || !zfs.inherits_pool_key(disk).await?
        {
            return Err(MError::Conflict(
                "stopped-move source backing is not eligible".into(),
            ));
        }
        NonZeroU64::new(zfs.volsize(disk).await?)
            .filter(|bytes| bytes.get() <= DiskProof::MAX_LOGICAL_BYTES)
            .ok_or(MError::MoveUnresolved)
    }

    fn source_endpoint_rows(&self, id: &MoveIdentity) -> Result<Vec<EndpointRec>, MError> {
        let store = &self.inner.store;
        let mut endpoints = Vec::new();
        for endpoint in &id.endpoints {
            let row = store
                .get::<EndpointRec>("endpoints", endpoint)?
                .ok_or(MError::MoveUnresolved)?;
            if row.id != *endpoint || row.machine_id != id.machine || row.namespace != id.namespace
            {
                return Err(MError::MoveUnresolved);
            }
            endpoints.push(row);
        }
        Ok(endpoints)
    }

    pub(super) fn move_backup_scope(&self, record: &Record) -> Result<Option<String>, MError> {
        if record.backup.policy.is_none() {
            return Ok(None);
        }
        use sha2::{Digest, Sha256};
        let backup = &self.inner.cfg.backup;
        if !backup.store.starts_with("s3://") {
            return Err(MError::MoveUnresolved);
        }
        let binding = serde_json::to_vec(&(&backup.store, &backup.endpoint, &backup.region))
            .map_err(anyhow::Error::from)?;
        Ok(Some(hex::encode(Sha256::digest(binding))))
    }

    pub async fn hold_stopped_move_source(&self, intent: &Intent) -> Result<HostMove, MError> {
        if !intent.valid() || intent.source.daemon != self.inner.host_id {
            return Err(invalid("stopped-move intent does not name this source"));
        }
        if self.recovery_fault().is_some()
            || self.started().at == api::DaemonStart::default().at
            || !crate::assignment_compatibility::stopped_move_floor_present(
                &self.inner.cfg.state_dir(),
            )?
        {
            return Err(MError::MoveUnresolved);
        }
        let id = &intent.identity;
        let _turn = self.stopped_move_turn(&id.machine)?;
        {
            let _transition = self
                .inner
                .namespace_lifecycle
                .try_write()
                .map_err(|_| MError::MoveUnresolved)?;
            if let Some(held) = self.replay_source_hold(intent)? {
                return Ok(held);
            }
        }
        let moved_on = || {
            MError::Conflict("stopped-move source is no longer the machine the claim names".into())
        };
        let e = match self.own_entry(&id.machine) {
            Err(MError::NotFound) => return Err(moved_on()),
            entry => entry?,
        };
        let (_backup_turn, _entry_turn) = e.lock_with_turn().await;
        let record = e.snapshot();
        if record.version != id.stopped_version
            || record.namespace != id.namespace
            || !self.quiet_stopped_move_source(&e, &record)
        {
            return Err(moved_on());
        }
        self.check_move_machine(&id.machine)?;
        self.require_empty_move_backups(&id.machine).await?;
        self.check_clone_readers(&id.machine, None)?;
        let mut disks = vec![record.root_dataset()];
        if record.volume.is_some() {
            disks.push(record.data_dataset());
        }
        for disk in disks {
            self.source_move_disk_bytes(&disk).await?;
        }
        self.move_backup_scope(&record)?;

        let _transition = self
            .inner
            .namespace_lifecycle
            .try_write()
            .map_err(|_| MError::MoveUnresolved)?;
        if let Some(held) = self.replay_source_hold(intent)? {
            return Ok(held);
        }
        let record = e.snapshot();
        if record.version != id.stopped_version
            || record.namespace != id.namespace
            || !self.quiet_stopped_move_source(&e, &record)
        {
            return Err(moved_on());
        }
        self.refuse_unresolved_rename(&id.namespace)
            .map_err(|_| MError::MoveUnresolved)?;
        let Some(namespace) = self.namespace_of(&id.namespace) else {
            return Err(moved_on());
        };
        if namespace.rec.quota != api::Quota::default()
            || namespace.rec.subnet_index != record.subnet_index
        {
            return Err(moved_on());
        }
        self.check_move_namespace(&id.namespace)?;
        self.check_host_size(&record.size)?;
        {
            let machines = self.inner.machines.lock().unwrap();
            if !machines
                .get(&id.machine)
                .is_some_and(|current| Arc::ptr_eq(current, &e))
                || machines.iter().any(|(other, entry)| {
                    *other != id.machine && entry.rec.lock().unwrap().namespace == id.namespace
                })
            {
                return Err(moved_on());
            }
            match self.start_admission(&machines, &e, false) {
                Err(ReserveError::Compute(_)) => {}
                Err(ReserveError::Other(error)) => return Err(error),
                Ok(_) => {
                    return Err(MError::Conflict(
                        "stopped-move source no longer refuses compute admission".into(),
                    ))
                }
            }
        }
        let endpoints = self.inner.endpoints.lock().unwrap();
        let actual: BTreeSet<_> = endpoints
            .values()
            .filter(|row| row.machine_id == id.machine)
            .map(|row| row.id.as_str())
            .collect();
        if actual != id.endpoints.iter().map(String::as_str).collect() {
            return Err(moved_on());
        }
        let mut moves = MoveReaders::load(&self.inner.store, &self.inner.host_id)?;
        self.check_projected_source_holds(&moves, id, &endpoints)?;
        let hold = HostMove {
            format: Format::V1,
            identity: id.clone(),
            daemon: self.inner.host_id.clone(),
            phase: HostPhase::SourceHeld,
            cleanup_parent_guid: None,
        };
        if moves
            .records
            .insert(id.machine.clone(), hold.clone())
            .is_some()
        {
            return Err(MError::MoveUnresolved);
        }
        let moves = MoveReaders::from_records(
            moves.records,
            moves.address_holds.records,
            &self.inner.host_id,
        )?;
        let fence = self.inner.execution_fence.lock().unwrap();
        fence
            .ensure_never_tracked(&id.namespace)
            .map_err(|_| moved_on())?;
        let store = &self.inner.store;
        if store
            .get::<serde_json::Value>("machines", &id.machine)?
            .map(without_last_use)
            != Some(without_last_use(
                serde_json::to_value(&record).map_err(anyhow::Error::from)?,
            ))
        {
            return Err(MError::MoveUnresolved);
        }
        for kind in ["machines", "endpoints", NAMESPACES] {
            store.sync_dir(kind)?;
        }
        if let Some(existing) = store.get::<Intent>(SOURCE_INTENTS, &id.machine)? {
            if existing != *intent {
                return Err(MError::MoveUnresolved);
            }
            store.sync_dir(SOURCE_INTENTS)?;
        } else {
            store.put_durable(SOURCE_INTENTS, &id.machine, intent)?;
        }
        let mut published = false;
        let persisted = store.put_durable_published(RECORDS, &id.machine, &hold, || {
            *self.inner.stopped_moves.lock().unwrap() = moves;
            published = true;
        });
        drop(fence);
        drop(endpoints);
        if published {
            self.inner.machines.lock().unwrap().remove(&id.machine);
            self.refresh_dns(&namespace);
        }
        persisted?;
        Ok(hold)
    }

    fn replay_source_hold(&self, intent: &Intent) -> Result<Option<HostMove>, MError> {
        let store = &self.inner.store;
        let machine = &intent.identity.machine;
        let Some(held) = store.get::<HostMove>(RECORDS, machine)? else {
            return Ok(None);
        };
        if held.identity != intent.identity
            || held.daemon != self.inner.host_id
            || held.phase != HostPhase::SourceHeld
            || store.get::<Intent>(SOURCE_INTENTS, machine)?.as_ref() != Some(intent)
        {
            return Err(MError::MoveUnresolved);
        }
        store.sync_dir(SOURCE_INTENTS)?;
        store.sync_dir(RECORDS)?;
        Ok(Some(held))
    }

    pub async fn snapshot_stopped_move_source(
        &self,
        intent: &Intent,
    ) -> Result<SourceManifest, MError> {
        let turn = self.stopped_move_turn(&intent.identity.machine)?;
        let manager = self.clone();
        let intent = intent.clone();
        tokio::spawn(async move {
            let _turn = turn;
            let _io = manager.inner.zfs.io_scope()?;
            manager.source_manifest(&intent).await
        })
        .await
        .map_err(anyhow::Error::from)?
    }

    pub async fn send_stopped_move_disk(
        &self,
        intent: Intent,
        proof: DiskProof,
        writer: impl AsyncWrite + Unpin + Send + 'static,
    ) -> Result<u64, MError> {
        let turn = self.stopped_move_turn(&intent.identity.machine)?;
        let stream = self.stopped_move_stream_turn()?;
        let manager = self.clone();
        tokio::spawn(async move {
            let _turn = turn;
            let _stream = stream;
            let zfs = &manager.inner.zfs;
            let _io = zfs.io_scope()?;
            let manifest = manager.source_manifest(&intent).await?;
            if !manifest.disks.contains(&proof) {
                return Err(MError::MoveUnresolved);
            }
            let limit = proof.stream_limit().ok_or(MError::MoveUnresolved)?;
            let disk = manifest.record.disk_dataset(proof.role.name());
            let sent = zfs
                .send_with(
                    &disk,
                    &intent.identity.operation,
                    None,
                    move |reader| async move {
                        tokio::time::timeout(
                            DISK_STREAM_DEADLINE,
                            copy_move_disk(reader, writer, limit),
                        )
                        .await?
                    },
                )
                .await?;
            Ok(sent)
        })
        .await
        .map_err(anyhow::Error::from)?
    }

    async fn source_manifest(&self, intent: &Intent) -> Result<SourceManifest, MError> {
        if self.recovery_fault().is_some() || self.replay_source_hold(intent)?.is_none() {
            return Err(MError::MoveUnresolved);
        }
        let store = &self.inner.store;
        let identity = &intent.identity;
        let zfs = &self.inner.zfs;
        let record = store
            .get::<Record>("machines", &identity.machine)?
            .ok_or(MError::MoveUnresolved)?;
        if record.id != identity.machine
            || record.namespace != identity.namespace
            || record.version != identity.stopped_version
            || record.state != state::STOPPED
            || record.pid != 0
        {
            return Err(MError::MoveUnresolved);
        }
        let namespace = store
            .get::<NamespaceRec>(NAMESPACES, &identity.namespace)?
            .ok_or(MError::MoveUnresolved)?;
        let endpoints = self.source_endpoint_rows(identity)?;
        let mut candidates = vec![(DiskRole::Root, record.root_dataset())];
        if record.volume.is_some() {
            candidates.push((DiskRole::Data, record.data_dataset()));
        }
        let snap = &identity.operation;
        let mut present = 0;
        for (_, disk) in &candidates {
            if zfs.snapshots(disk).await?.iter().any(|found| found == snap) {
                present += 1;
            }
        }
        let prior = store.get::<SourceManifest>(SOURCE_MANIFESTS, &identity.machine)?;
        if present == 0 && prior.is_none() {
            let names = candidates
                .iter()
                .map(|(_, disk)| disk.clone())
                .collect::<Vec<_>>();
            zfs.snapshot_all(&names, snap).await?;
        } else if present != candidates.len() {
            return Err(MError::MoveUnresolved);
        }
        let mut disks = Vec::new();
        for (role, disk) in candidates {
            if !zfs.inherits_pool_key(&disk).await? {
                return Err(MError::MoveUnresolved);
            }
            let proof = DiskProof {
                role,
                snapshot_guid: NonZeroU64::new(zfs.guid(&format!("{disk}@{snap}")).await?)
                    .ok_or(MError::MoveUnresolved)?,
                logical_bytes: NonZeroU64::new(zfs.volsize(&disk).await?)
                    .ok_or(MError::MoveUnresolved)?,
            };
            proof.stream_limit().ok_or(MError::MoveUnresolved)?;
            disks.push(proof);
        }
        let source_key_id = {
            let key = crate::poolkey::pool_key(&self.inner.cfg).await?;
            zfs.check_key(&key).await?;
            api::poolkey::id(&key).ok_or(MError::MoveUnresolved)?
        };
        let manifest = SourceManifest {
            intent: intent.clone(),
            parent_guid: NonZeroU64::new(zfs.guid(&record.dataset()).await?)
                .ok_or(MError::MoveUnresolved)?,
            source_key_id,
            backup_scope: self.move_backup_scope(&record)?,
            disks,
            record,
            namespace,
            endpoints,
        };
        if let Some(prior) = prior {
            if serde_json::to_value(&prior).map_err(anyhow::Error::from)?
                != serde_json::to_value(&manifest).map_err(anyhow::Error::from)?
            {
                return Err(MError::MoveUnresolved);
            }
            store.sync_dir(SOURCE_MANIFESTS)?;
        } else {
            store.put_durable(SOURCE_MANIFESTS, &identity.machine, &manifest)?;
        }
        Ok(manifest)
    }
}

fn without_last_use(mut row: serde_json::Value) -> serde_json::Value {
    if let Some(fields) = row.as_object_mut() {
        fields.remove("last_used_at");
    }
    row
}

pub(super) async fn copy_move_disk(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    limit: u64,
) -> anyhow::Result<u64> {
    let mut buffer = vec![0; 64 * 1024];
    let mut bytes = 0;
    loop {
        let n = reader.read(&mut buffer).await?;
        if n == 0 {
            anyhow::ensure!(bytes != 0, "empty stopped-move disk stream");
            writer.flush().await?;
            return Ok(bytes);
        }
        anyhow::ensure!(
            n as u64 <= limit - bytes,
            "stopped-move disk stream exceeds its bound"
        );
        writer.write_all(&buffer[..n]).await?;
        bytes += n as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stopped_move_disk_copy_refuses_empty_and_oversized_streams() {
        let mut out = Vec::new();
        assert!(copy_move_disk(&b""[..], &mut out, 3).await.is_err());
        assert!(copy_move_disk(&b"four"[..], &mut out, 3).await.is_err());
        assert!(out.is_empty());
        assert_eq!(copy_move_disk(&b"abc"[..], &mut out, 3).await.unwrap(), 3);
        assert_eq!(out, b"abc");
    }
}
