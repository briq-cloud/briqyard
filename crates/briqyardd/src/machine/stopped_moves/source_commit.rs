use super::address_holds::AddressHold;
use super::source::{SOURCE_INTENTS, SOURCE_MANIFESTS};
use super::*;
use briqyard_api::move_reader::Format;
use briqyard_api::move_writer::{Intent, TargetReady};

const SOURCE_COMMITS: &str = "stopped-move-source-commits";

impl Manager {
    pub async fn abort_stopped_move_source(&self, intent: &Intent) -> Result<HostMove, MError> {
        let id = &intent.identity;
        let _turn = self.stopped_move_turn(&id.machine)?;
        let store = &self.inner.store;
        if !intent.valid()
            || self.recovery_fault().is_some()
            || intent.source.daemon != self.inner.host_id
            || !self.stopped_move_writer_armed()?
            || store
                .get::<TargetReady>(SOURCE_COMMITS, &id.machine)?
                .is_some()
        {
            return Err(MError::MoveUnresolved);
        }
        let claimed = store.get::<Intent>(SOURCE_INTENTS, &id.machine)?;
        if claimed.as_ref().is_some_and(|claimed| claimed != intent) {
            return Err(MError::MoveUnresolved);
        }
        if store.get::<HostMove>(RECORDS, &id.machine)?.is_none() {
            let entry = match self.own_entry(&id.machine) {
                Err(MError::NotFound) => None,
                entry => Some(entry?),
            };
            let _turns = match &entry {
                Some(entry) => Some(entry.lock_with_turn().await),
                None => None,
            };
            let _transition = self
                .inner
                .namespace_lifecycle
                .try_write()
                .map_err(|_| MError::MoveUnresolved)?;
            let mut moves = MoveReaders::load(store, &self.inner.host_id)?;
            let stored = store.get::<Record>("machines", &id.machine)?;
            let unchanged = match &entry {
                Some(entry) => {
                    self.holds(entry) && stored.is_some_and(|stored| stored.id == id.machine)
                }
                None => stored.is_none(),
            };
            if moves.records.contains_key(&id.machine) || !unchanged {
                return Err(MError::MoveUnresolved);
            }
            if entry.is_none() {
                store.sync_dir("machines")?;
            }
            if claimed.is_none() {
                store.put_durable(SOURCE_INTENTS, &id.machine, intent)?;
            } else {
                store.sync_dir(SOURCE_INTENTS)?;
            }
            let receipt = HostMove {
                format: Format::V1,
                identity: id.clone(),
                daemon: self.inner.host_id.clone(),
                phase: HostPhase::SourceAborted,
                cleanup_parent_guid: None,
            };
            moves.records.insert(id.machine.clone(), receipt.clone());
            let moves = MoveReaders::from_records(
                moves.records,
                moves.address_holds.records,
                &self.inner.host_id,
            )?;
            store.put_durable_published(RECORDS, &id.machine, &receipt, || {
                *self.inner.stopped_moves.lock().unwrap() = moves;
            })?;
            return Ok(receipt);
        }
        if claimed.is_none() {
            return Err(MError::MoveUnresolved);
        }
        let mut record = store
            .get::<HostMove>(RECORDS, &id.machine)?
            .filter(|record| {
                record.identity == *id
                    && record.daemon == self.inner.host_id
                    && matches!(
                        record.phase,
                        HostPhase::SourceHeld | HostPhase::SourceAborted
                    )
            })
            .ok_or(MError::MoveUnresolved)?;
        store.sync_dir(SOURCE_INTENTS)?;
        if record.phase == HostPhase::SourceAborted
            && !self
                .inner
                .stopped_moves
                .lock()
                .unwrap()
                .hides_machine(&id.machine)
        {
            store.sync_dir(RECORDS)?;
            return Ok(record);
        }
        let (namespace, machine) = self.prepare_aborted_source(id).await?;
        let _transition = self
            .inner
            .namespace_lifecycle
            .try_write()
            .map_err(|_| MError::MoveUnresolved)?;
        let mut moves = MoveReaders::load(store, &self.inner.host_id)?;
        if moves.records.get(&id.machine) != Some(&record) {
            return Err(MError::MoveUnresolved);
        }
        if record.phase == HostPhase::SourceHeld {
            record.phase = HostPhase::SourceAborted;
            moves.records.insert(id.machine.clone(), record.clone());
            store.put_durable(RECORDS, &id.machine, &record)?;
        } else {
            store.sync_dir(RECORDS)?;
        }
        let moves = MoveReaders::from_records(
            moves.records,
            moves.address_holds.records,
            &self.inner.host_id,
        )?;
        {
            let mut machines = self.inner.machines.lock().unwrap();
            let mut view = self.inner.stopped_moves.lock().unwrap();
            machines.insert(
                id.machine.clone(),
                Entry::new(machine, self.inner.events.clone()),
            );
            *view = moves;
        }
        self.refresh_dns(&namespace);
        for endpoint in &id.endpoints {
            if let Some(row) = self.endpoint(endpoint) {
                let _ = self.inner.endpoint_events.send((row, true));
            }
        }
        Ok(record)
    }

    pub async fn commit_stopped_move_source(&self, ready: TargetReady) -> Result<HostMove, MError> {
        let turn = self.stopped_move_turn(&ready.intent.identity.machine)?;
        let manager = self.clone();
        tokio::spawn(async move {
            let _turn = turn;
            let _io = manager.inner.zfs.io_scope()?;
            manager.commit_move_source(&ready).await
        })
        .await
        .map_err(anyhow::Error::from)?
    }

    async fn commit_move_source(&self, ready: &TargetReady) -> Result<HostMove, MError> {
        let intent = &ready.intent;
        let id = &intent.identity;
        let store = &self.inner.store;
        if !intent.valid()
            || intent.source.daemon != self.inner.host_id
            || self.recovery_fault().is_some()
            || store.get::<Intent>(SOURCE_INTENTS, &id.machine)?.as_ref() != Some(intent)
        {
            return Err(MError::MoveUnresolved);
        }
        let manifest = store
            .get::<SourceManifest>(SOURCE_MANIFESTS, &id.machine)?
            .ok_or(MError::MoveUnresolved)?;
        if manifest.intent != *intent || manifest.digest()? != ready.source_manifest_sha256 {
            return Err(MError::MoveUnresolved);
        }
        store.sync_dir(SOURCE_MANIFESTS)?;
        store.sync_dir(SOURCE_INTENTS)?;

        let zfs = &self.inner.zfs;
        let live = manifest.record.dataset();
        let private = format!("moves/source/{}", id.operation);
        let have_live = zfs.exists(&live).await?;
        let have_private = zfs.exists(&private).await?;
        let parent = match (have_live, have_private) {
            (true, false) => &live,
            (false, true) => &private,
            _ => return Err(MError::MoveUnresolved),
        };
        if zfs.guid(parent).await? != manifest.parent_guid.get() {
            return Err(MError::MoveUnresolved);
        }
        for disk in &manifest.disks {
            let dataset = format!("{parent}/{}", disk.role.name());
            let snapshot = format!("{dataset}@{}", id.operation);
            if zfs.guid(&snapshot).await? != disk.snapshot_guid.get()
                || zfs.volsize(&dataset).await? != disk.logical_bytes.get()
            {
                return Err(MError::MoveUnresolved);
            }
        }
        let fenced = {
            let _transition = self
                .inner
                .namespace_lifecycle
                .try_write()
                .map_err(|_| MError::MoveUnresolved)?;
            let mut moves = MoveReaders::load(store, &self.inner.host_id)?;
            let mut record = moves
                .records
                .get(&id.machine)
                .filter(|record| record.identity == *id)
                .cloned()
                .ok_or(MError::MoveUnresolved)?;
            let previous = store.get::<TargetReady>(SOURCE_COMMITS, &id.machine)?;
            if previous.as_ref().is_some_and(|prev| prev != ready) {
                return Err(MError::MoveUnresolved);
            }
            match record.phase {
                HostPhase::SourceHeld if have_live => {
                    if previous.is_none() {
                        store.put_durable(SOURCE_COMMITS, &id.machine, ready)?;
                    } else {
                        store.sync_dir(SOURCE_COMMITS)?;
                    }
                    record.phase = HostPhase::SourceFenced;
                    moves.records.insert(id.machine.clone(), record.clone());
                    let moves = MoveReaders::from_records(
                        moves.records,
                        moves.address_holds.records,
                        &self.inner.host_id,
                    )?;
                    store.put_durable_published(RECORDS, &id.machine, &record, || {
                        *self.inner.stopped_moves.lock().unwrap() = moves;
                    })?;
                }
                HostPhase::SourceFenced if previous.is_some() => {
                    store.sync_dir(SOURCE_COMMITS)?;
                    store.sync_dir(RECORDS)?;
                }
                _ => return Err(MError::MoveUnresolved),
            }
            self.persist_source_reservations(&manifest)?;
            record
        };

        if have_live {
            zfs.rename_tree(&live, &private).await?;
        }
        if zfs.exists(&live).await? || zfs.guid(&private).await? != manifest.parent_guid.get() {
            return Err(MError::MoveUnresolved);
        }
        store.delete_durable("machines", &id.machine)?;
        Ok(fenced)
    }

    fn persist_source_reservations(&self, manifest: &SourceManifest) -> Result<(), MError> {
        let store = &self.inner.store;
        let id = &manifest.intent.identity;
        let expected = AddressHold::committed_source(self, manifest)?;
        let endpoints = self.inner.endpoints.lock().unwrap();
        let mut moves = MoveReaders::load(store, &self.inner.host_id)?;
        if let Some(existing) = moves.address_holds.records.get(&id.machine) {
            if existing.reservations_sha256()? != expected.reservations_sha256()? {
                return Err(MError::MoveUnresolved);
            }
            store.sync_dir(STOPPED_MOVE_ADDRESS_HOLDS)?;
            *self.inner.stopped_moves.lock().unwrap() = moves;
            return Ok(());
        }
        if manifest
            .endpoints
            .iter()
            .any(|row| endpoints.get(&row.id) != Some(row))
            || self.namespace_of(&id.namespace).is_none_or(|namespace| {
                namespace.rec.subnet_index != manifest.namespace.subnet_index
                    || namespace.rec.created_at != manifest.namespace.created_at
            })
        {
            return Err(MError::MoveUnresolved);
        }
        moves
            .address_holds
            .records
            .insert(id.machine.clone(), expected);
        let moves = MoveReaders::from_records(
            moves.records,
            moves.address_holds.records,
            &self.inner.host_id,
        )?;
        let expected = moves
            .address_holds
            .records
            .get(&id.machine)
            .ok_or(MError::MoveUnresolved)?;
        store.put_durable(STOPPED_MOVE_ADDRESS_HOLDS, &id.machine, expected)?;
        *self.inner.stopped_moves.lock().unwrap() = moves;
        Ok(())
    }

    pub async fn retire_stopped_move_source(
        &self,
        ready: TargetReady,
        published: HostMove,
    ) -> Result<HostMove, MError> {
        let intent = &ready.intent;
        if !intent.valid()
            || self.recovery_fault().is_some()
            || intent.source.daemon != self.inner.host_id
            || published.identity != intent.identity
            || published.daemon != intent.target.daemon
            || published.phase != HostPhase::TargetPublished
            || published.cleanup_parent_guid.is_some()
        {
            return Err(MError::MoveUnresolved);
        }
        let turn = self.stopped_move_turn(&intent.identity.machine)?;
        let manager = self.clone();
        tokio::spawn(async move {
            let _turn = turn;
            let _io = manager.inner.zfs.io_scope()?;
            manager.retire_move_source(&ready).await
        })
        .await
        .map_err(anyhow::Error::from)?
    }

    async fn retire_move_source(&self, ready: &TargetReady) -> Result<HostMove, MError> {
        let id = &ready.intent.identity;
        let state = &self.inner.store;
        if state
            .get::<TargetReady>(SOURCE_COMMITS, &id.machine)?
            .as_ref()
            != Some(ready)
            || state.get::<Record>("machines", &id.machine)?.is_some()
            || self.inner.zfs.exists(&format!("m/{}", id.machine)).await?
        {
            return Err(MError::MoveUnresolved);
        }
        let manifest = state
            .get::<SourceManifest>(SOURCE_MANIFESTS, &id.machine)?
            .filter(|value| value.intent == ready.intent)
            .ok_or(MError::MoveUnresolved)?;
        if manifest.digest()? != ready.source_manifest_sha256 {
            return Err(MError::MoveUnresolved);
        }
        state.sync_dir(SOURCE_COMMITS)?;
        state.sync_dir("machines")?;
        let record = {
            let _transition = self
                .inner
                .namespace_lifecycle
                .try_write()
                .map_err(|_| MError::MoveUnresolved)?;
            let mut moves = MoveReaders::load(state, &self.inner.host_id)?;
            let mut record = moves
                .records
                .get(&id.machine)
                .filter(|record| record.identity == *id)
                .cloned()
                .ok_or(MError::MoveUnresolved)?;
            let expected = AddressHold::committed_source(self, &manifest)?.reservations_sha256()?;
            if moves
                .address_holds
                .records
                .get(&id.machine)
                .ok_or(MError::MoveUnresolved)?
                .reservations_sha256()?
                != expected
            {
                return Err(MError::MoveUnresolved);
            }
            state.sync_dir(STOPPED_MOVE_ADDRESS_HOLDS)?;
            match record.phase {
                HostPhase::SourceFenced => {
                    record.phase = HostPhase::SourceRetired;
                    record.cleanup_parent_guid = Some(manifest.parent_guid);
                    moves.records.insert(id.machine.clone(), record.clone());
                    let moves = MoveReaders::from_records(
                        moves.records,
                        moves.address_holds.records,
                        &self.inner.host_id,
                    )?;
                    state.put_durable_published(RECORDS, &id.machine, &record, || {
                        *self.inner.stopped_moves.lock().unwrap() = moves;
                    })?;
                }
                HostPhase::SourceRetired
                    if record.cleanup_parent_guid == Some(manifest.parent_guid) =>
                {
                    state.sync_dir(RECORDS)?;
                }
                _ => return Err(MError::MoveUnresolved),
            }
            record
        };
        self.prove_private_move_parent_absent(&record).await?;
        Ok(record)
    }
}
