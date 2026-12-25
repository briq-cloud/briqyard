use super::target::{target_disk, target_parent, TargetInput, TARGET_INPUTS, TARGET_READY};
use super::target_reserve::{TargetPlan, TARGET_PLANS};
use super::*;
use crate::ingress::Ingress;
use briqyard_api::move_reader::{FleetMove, FleetPhase};
use briqyard_api::move_writer::TargetReady;
use std::num::NonZeroU64;

const TARGET_PUBLICATIONS: &str = "stopped-move-target-publications";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TargetPublication {
    ready: TargetReady,
    source: HostMove,
    route: FleetMove,
    disk_guids: Vec<NonZeroU64>,
}

impl Manager {
    pub async fn publish_stopped_move_target(
        &self,
        ready: TargetReady,
        source: HostMove,
        route: FleetMove,
        ingress: Option<Ingress>,
    ) -> Result<HostMove, MError> {
        let turn = self.stopped_move_turn(&ready.intent.identity.machine)?;
        let manager = self.clone();
        tokio::spawn(async move {
            let _turn = turn;
            let _io = manager.inner.zfs.io_scope()?;
            manager
                .publish_move_target(ready, source, route, ingress)
                .await
        })
        .await
        .map_err(anyhow::Error::from)?
    }

    async fn publish_move_target(
        &self,
        ready: TargetReady,
        source: HostMove,
        route: FleetMove,
        ingress: Option<Ingress>,
    ) -> Result<HostMove, MError> {
        let intent = &ready.intent;
        let id = &intent.identity;
        let store = &self.inner.store;
        let zfs = &self.inner.zfs;
        if !intent.valid()
            || self.recovery_fault().is_some()
            || intent.target.daemon != self.inner.host_id
            || source.identity != *id
            || source.daemon != intent.source.daemon
            || source.phase != HostPhase::SourceFenced
            || source.cleanup_parent_guid.is_some()
            || route.identity != *id
            || route.phase != FleetPhase::Routed
            || store
                .get::<TargetReady>(TARGET_READY, &id.machine)?
                .as_ref()
                != Some(&ready)
        {
            return Err(MError::MoveUnresolved);
        }
        let mut stage = store
            .get::<HostMove>(RECORDS, &id.machine)?
            .ok_or(MError::MoveUnresolved)?;
        if stage.identity != *id || stage.daemon != intent.target.daemon {
            return Err(MError::MoveUnresolved);
        }
        let before = store.get::<TargetPublication>(TARGET_PUBLICATIONS, &id.machine)?;
        if before
            .as_ref()
            .is_some_and(|old| old.ready != ready || old.source != source || old.route != route)
        {
            return Err(MError::MoveUnresolved);
        }
        let finishing = stage.phase == HostPhase::TargetPublished && before.is_some();
        if finishing
            && !self
                .inner
                .stopped_moves
                .lock()
                .unwrap()
                .hides_machine(&id.machine)
        {
            store.sync_dir(TARGET_PUBLICATIONS)?;
            store.sync_dir(RECORDS)?;
            if let Some(ingress) = ingress.as_ref() {
                let plan = store
                    .get::<TargetPlan>(TARGET_PLANS, &id.machine)?
                    .filter(|plan| plan.intent == *intent)
                    .ok_or(MError::MoveUnresolved)?;
                for endpoint in plan.endpoints {
                    ingress.add(endpoint).await?;
                }
            }
            return Ok(stage);
        }
        if !finishing
            && (!matches!(
                stage.phase,
                HostPhase::TargetStaged | HostPhase::TargetPublishing
            ) || stage.cleanup_parent_guid != Some(ready.stage_parent_guid))
        {
            return Err(MError::MoveUnresolved);
        }
        let plan = store
            .get::<TargetPlan>(TARGET_PLANS, &id.machine)?
            .ok_or(MError::MoveUnresolved)?;
        let input = store
            .get::<TargetInput>(TARGET_INPUTS, &id.machine)?
            .ok_or(MError::MoveUnresolved)?;
        if plan.intent != *intent
            || input.manifest.intent != *intent
            || plan.offer != input.manifest.offer()?
            || input.parent_guid != ready.stage_parent_guid
            || input.manifest.digest()? != ready.source_manifest_sha256
            || !plan.endpoints.is_empty() && ingress.is_none()
        {
            return Err(MError::MoveUnresolved);
        }
        let mut cold = input.manifest.record.clone();
        let private = target_parent(intent);
        let live = cold.dataset();
        let root = match (zfs.exists(&private).await?, zfs.exists(&live).await?) {
            (true, false) => &private,
            (false, true) if stage.phase != HostPhase::TargetStaged => &live,
            _ => return Err(MError::MoveUnresolved),
        };
        if zfs.guid(root).await? != input.parent_guid.get() {
            return Err(MError::MoveUnresolved);
        }
        let authorization = if let Some(before) = before {
            before
        } else if stage.phase == HostPhase::TargetStaged {
            let mut disk_guids = Vec::new();
            for disk in &input.manifest.disks {
                self.verify_target_disk(intent, disk).await?;
                let dataset = target_disk(intent, disk.role);
                if !zfs.inherits_pool_key(&dataset).await? {
                    return Err(MError::MoveUnresolved);
                }
                disk_guids.push(
                    NonZeroU64::new(zfs.guid(&dataset).await?).ok_or(MError::MoveUnresolved)?,
                );
            }
            let authorization = TargetPublication {
                ready: ready.clone(),
                source,
                route,
                disk_guids,
            };
            store.put_durable(TARGET_PUBLICATIONS, &id.machine, &authorization)?;
            authorization
        } else {
            return Err(MError::MoveUnresolved);
        };
        store.sync_dir(TARGET_PUBLICATIONS)?;
        for kind in [TARGET_PLANS, TARGET_INPUTS, TARGET_READY] {
            store.sync_dir(kind)?;
        }
        if stage.phase == HostPhase::TargetStaged {
            self.set_target_publication_phase(&mut stage, HostPhase::TargetPublishing)?;
        } else {
            store.sync_dir(RECORDS)?;
        }
        if authorization.disk_guids.len() != input.manifest.disks.len() {
            return Err(MError::MoveUnresolved);
        }
        if root == &private {
            zfs.rename_tree(&private, &live).await?;
        }
        if zfs.guid(&live).await? != input.parent_guid.get() || zfs.exists(&private).await? {
            return Err(MError::MoveUnresolved);
        }
        for (disk, guid) in input.manifest.disks.iter().zip(&authorization.disk_guids) {
            let dataset = cold.disk_dataset(disk.role.name());
            if zfs.guid(&dataset).await? != guid.get()
                || zfs.volsize(&dataset).await? != disk.logical_bytes.get()
                || !zfs.inherits_pool_key(&dataset).await?
            {
                return Err(MError::MoveUnresolved);
            }
            let snap = &id.operation;
            match zfs.snapshots(&dataset).await?.as_slice() {
                [] => {}
                [found] if found == snap => {
                    if zfs.guid(&format!("{dataset}@{snap}")).await? != disk.snapshot_guid.get() {
                        return Err(MError::MoveUnresolved);
                    }
                    zfs.destroy_snapshot(&dataset, snap).await?;
                }
                _ => return Err(MError::MoveUnresolved),
            }
            zfs.device(&dataset).await?;
        }
        if cold.volume.is_none() && zfs.exists(&cold.data_dataset()).await? {
            return Err(MError::MoveUnresolved);
        }
        zfs.release_move_reservation(&live).await?;

        let namespace = self
            .namespace_of(&id.namespace)
            .ok_or(MError::MoveUnresolved)?;
        let expected = serde_json::to_value(&plan.namespace).map_err(anyhow::Error::from)?;
        if serde_json::to_value(&namespace.rec).map_err(anyhow::Error::from)? != expected
            || store.get::<serde_json::Value>(crate::store::NAMESPACES, &id.namespace)?
                != Some(expected)
        {
            return Err(MError::MoveUnresolved);
        }
        for endpoint in &plan.endpoints {
            if store
                .get::<EndpointRec>("endpoints", &endpoint.id)?
                .as_ref()
                != Some(endpoint)
            {
                return Err(MError::MoveUnresolved);
            }
        }
        self.plumb_namespace(&namespace).await?;
        if let Some(ingress) = ingress.as_ref() {
            ingress
                .prepare_stopped_move_endpoints(&plan.endpoints)
                .await?;
        }

        cold.subnet_index = namespace.rec.subnet_index;
        cold.host_num = 2;
        cold.ip = namespace.subnet.host(cold.host_num)?.to_string();
        cold.suspended = false;
        cold.suspend_synced = false;
        cold.boot_identity = None;
        cold.boot_incarnation = None;
        cold.vmm_version.clear();
        cold.init_version.clear();
        cold.started_at = None;
        cold.console_offset = 0;
        self.prepare_stopped_move_boot(intent, &cold)?;
        if let Some(record) = store.get::<serde_json::Value>("machines", &id.machine)? {
            if serde_json::to_value(&cold).map_err(anyhow::Error::from)? != record {
                return Err(MError::MoveUnresolved);
            }
            store.sync_dir("machines")?;
        } else {
            store.put_durable("machines", &id.machine, &cold)?;
        }
        store.sync_dir(crate::store::NAMESPACES)?;
        store.sync_dir("endpoints")?;
        self.publish_move_target_entry(&mut stage, cold)?;
        self.refresh_dns(&namespace);
        if let Some(ingress) = ingress {
            for endpoint in plan.endpoints {
                ingress.add(endpoint.clone()).await?;
                let _ = self.inner.endpoint_events.send((endpoint, true));
            }
        }
        Ok(stage)
    }

    fn set_target_publication_phase(
        &self,
        stage: &mut HostMove,
        phase: HostPhase,
    ) -> Result<(), MError> {
        let _transition = self
            .inner
            .namespace_lifecycle
            .try_write()
            .map_err(|_| MError::MoveUnresolved)?;
        let store = &self.inner.store;
        let mut moves = MoveReaders::load(store, &self.inner.host_id)?;
        let id = stage.identity.machine.clone();
        if moves.records.get(&id) != Some(stage) {
            return Err(MError::MoveUnresolved);
        }
        stage.phase = phase;
        moves.records.insert(id.clone(), stage.clone());
        let moves = MoveReaders::from_records(
            moves.records,
            moves.address_holds.records,
            &self.inner.host_id,
        )?;
        store.put_durable_published(RECORDS, &id, stage, || {
            *self.inner.stopped_moves.lock().unwrap() = moves;
        })?;
        Ok(())
    }

    fn publish_move_target_entry(
        &self,
        stage: &mut HostMove,
        record: Record,
    ) -> Result<(), MError> {
        let _transition = self
            .inner
            .namespace_lifecycle
            .try_write()
            .map_err(|_| MError::MoveUnresolved)?;
        let store = &self.inner.store;
        let mut moves = MoveReaders::load(store, &self.inner.host_id)?;
        let id = record.id.clone();
        let mut machines = self.inner.machines.lock().unwrap();
        if !matches!(moves.records.get(&id), Some(recovered) if recovered == stage)
            || machines
                .keys()
                .any(|other| fc::fc_id(other) == fc::fc_id(&id))
        {
            return Err(MError::MoveUnresolved);
        }
        if self.inner.vmm.launch_settlement(&id) != fc::LaunchSettlement::Settled {
            self.inner.vmm.register_new(&id)?;
        }
        if stage.phase != HostPhase::TargetPublished {
            stage.phase = HostPhase::TargetPublished;
            stage.cleanup_parent_guid = None;
            moves.records.insert(id.clone(), stage.clone());
            store.put_durable(RECORDS, &id, stage)?;
        } else {
            store.sync_dir(RECORDS)?;
        }
        let moves = MoveReaders::from_records(
            moves.records,
            moves.address_holds.records,
            &self.inner.host_id,
        )?;
        self.inner.events.floor(record.version);
        machines.insert(id.clone(), Entry::new(record, self.inner.events.clone()));
        *self.inner.stopped_moves.lock().unwrap() = moves;
        Ok(())
    }
}
