use super::target::target_parent;
use super::*;
use crate::store::NAMESPACES;
use briqyard_api::move_reader::Format;
use briqyard_api::move_writer::{DiskProof, Intent};
use sha2::{Digest, Sha256};
use std::num::NonZeroU64;

pub(super) const TARGET_PLANS: &str = "stopped-move-target-plans";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TargetPlan {
    pub(super) intent: Intent,
    pub(super) offer: SourceOffer,
    pub(super) namespace: NamespaceRec,
    pub(super) endpoints: Vec<EndpointRec>,
}

impl TargetPlan {
    pub(super) fn claim(&self) -> Result<String> {
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(self)?)))
    }

    pub(super) fn disk_reservation(&self) -> u64 {
        self.offer.root_bytes.get() + self.offer.data_bytes.map_or(0, NonZeroU64::get)
    }
}

impl Manager {
    pub async fn reserve_stopped_move_target(
        &self,
        intent: Intent,
        offer: SourceOffer,
    ) -> Result<HostMove, MError> {
        let id = &intent.identity;
        if !intent.valid()
            || offer.identity != *id
            || intent.target.daemon != self.inner.host_id
            || self.recovery_fault().is_some()
            || self.started().at == api::DaemonStart::default().at
            || !crate::assignment_compatibility::stopped_move_floor_present(
                &self.inner.cfg.state_dir(),
            )?
        {
            return Err(MError::MoveUnresolved);
        }
        let turn = self.stopped_move_turn(&id.machine)?;
        let manager = self.clone();
        tokio::spawn(async move {
            let _turn = turn;
            let _io = manager.inner.zfs.io_scope()?;
            manager.reserve_move_target(intent, offer).await
        })
        .await
        .map_err(anyhow::Error::from)?
    }

    async fn reserve_move_target(
        &self,
        intent: Intent,
        offer: SourceOffer,
    ) -> Result<HostMove, MError> {
        let id = &intent.identity;
        let store = &self.inner.store;
        let zfs = &self.inner.zfs;
        if offer.root_bytes.get() > DiskProof::MAX_LOGICAL_BYTES
            || offer
                .data_bytes
                .is_some_and(|bytes| bytes.get() > DiskProof::MAX_LOGICAL_BYTES)
            || zfs.exists(&format!("m/{}", id.machine)).await?
        {
            return Err(MError::MoveUnresolved);
        }
        self.check_host_size(&offer.size)?;
        self.served_class("default")?;
        let plan_and_stage = {
            let _transition = self
                .inner
                .namespace_lifecycle
                .try_write()
                .map_err(|_| MError::MoveUnresolved)?;
            self.refuse_unresolved_rename(&id.namespace)?;
            self.inner
                .execution_fence
                .lock()
                .unwrap()
                .ensure_never_tracked(&id.namespace)?;
            let machines = self.inner.machines.lock().unwrap();
            if machines.contains_key(&id.machine)
                || store.get::<Record>("machines", &id.machine)?.is_some()
            {
                return Err(MError::MoveUnresolved);
            }
            self.memory_admission(&machines)?;
            let (used, _) = self.committed_with_moves(&machines, Some(&id.machine));
            admit_cpu(
                used.cpu_millis(),
                self.capacity().cpu_millis(),
                offer.size.cpu_millis(),
            )?;
            admit(
                used.memory_mb,
                self.capacity().memory_mb,
                host_memory(offer.size.memory_mb)?,
            )?;

            let mut moves = MoveReaders::load(store, &self.inner.host_id)?;
            let mut namespaces = self.inner.namespaces.lock().unwrap();
            let mut endpoints = self.inner.endpoints.lock().unwrap();
            let plan = if let Some(plan) = store.get::<TargetPlan>(TARGET_PLANS, &id.machine)? {
                if plan.intent != intent || plan.offer != offer {
                    return Err(MError::MoveUnresolved);
                }
                store.sync_dir(TARGET_PLANS)?;
                plan
            } else {
                if moves.records.contains_key(&id.machine)
                    || namespaces.contains_key(&id.namespace)
                    || store
                        .get::<NamespaceRec>(NAMESPACES, &id.namespace)?
                        .is_some()
                {
                    return Err(MError::MoveUnresolved);
                }
                let plan = TargetPlan {
                    intent: intent.clone(),
                    namespace: NamespaceRec {
                        id: id.namespace.clone(),
                        subnet_index: self.free_namespace_subnet(&namespaces)?,
                        created_at: offer.namespace_created_at,
                        quota: api::Quota::default(),
                        quota_version: quotas::fresh_quota_version(),
                    },
                    endpoints: self.plan_move_endpoints(&offer, &endpoints)?,
                    offer,
                };
                store.put_durable(TARGET_PLANS, &id.machine, &plan)?;
                plan
            };
            let stage = HostMove {
                format: Format::V1,
                identity: id.clone(),
                daemon: self.inner.host_id.clone(),
                phase: HostPhase::TargetStaged,
                cleanup_parent_guid: None,
            };
            self.check_target_rows(&plan, &namespaces, &endpoints)?;
            if !namespaces.contains_key(&id.namespace)
                && self.free_namespace_subnet(&namespaces)? != plan.namespace.subnet_index
            {
                return Err(MError::MoveUnresolved);
            }
            let stage = if let Some(existing) = moves.records.get(&id.machine).cloned() {
                if existing.identity != *id || existing.phase != HostPhase::TargetStaged {
                    return Err(MError::MoveUnresolved);
                }
                store.sync_dir(RECORDS)?;
                existing
            } else {
                moves.records.insert(id.machine.clone(), stage.clone());
                let moves = MoveReaders::from_records(
                    moves.records,
                    moves.address_holds.records,
                    &self.inner.host_id,
                )?;
                store.put_durable_published(RECORDS, &id.machine, &stage, || {
                    *self.inner.stopped_moves.lock().unwrap() = moves;
                })?;
                stage
            };
            self.inner
                .stopped_move_compute
                .lock()
                .unwrap()
                .insert(id.machine.clone(), plan.offer.size);
            self.persist_target_rows(&plan, &mut namespaces, &mut endpoints)?;
            (plan, stage)
        };
        let (plan, mut stage) = plan_and_stage;
        let parent = target_parent(&intent);
        if let Some(expected) = stage.cleanup_parent_guid {
            if zfs.guid(&parent).await? != expected.get() {
                return Err(MError::MoveUnresolved);
            }
        }
        let guid = NonZeroU64::new(
            zfs.reserve_move_parent(&parent, &plan.claim()?, plan.disk_reservation())
                .await?,
        )
        .ok_or(MError::MoveUnresolved)?;
        let _transition = self
            .inner
            .namespace_lifecycle
            .try_write()
            .map_err(|_| MError::MoveUnresolved)?;
        match stage.cleanup_parent_guid {
            Some(existing) if existing != guid => return Err(MError::MoveUnresolved),
            Some(_) => store.sync_dir(RECORDS)?,
            None => {
                let mut moves = MoveReaders::load(store, &self.inner.host_id)?;
                if moves.records.get(&id.machine) != Some(&stage) {
                    return Err(MError::MoveUnresolved);
                }
                stage.cleanup_parent_guid = Some(guid);
                moves.records.insert(id.machine.clone(), stage.clone());
                let moves = MoveReaders::from_records(
                    moves.records,
                    moves.address_holds.records,
                    &self.inner.host_id,
                )?;
                store.put_durable_published(RECORDS, &id.machine, &stage, || {
                    *self.inner.stopped_moves.lock().unwrap() = moves;
                })?;
            }
        }
        Ok(stage)
    }

    fn plan_move_endpoints(
        &self,
        offer: &SourceOffer,
        existing: &HashMap<String, EndpointRec>,
    ) -> Result<Vec<EndpointRec>, MError> {
        let id = &offer.identity;
        let ingress = &self.inner.cfg.ingress;
        let mut used_ports: Vec<_> = existing.values().filter_map(|row| row.host_port).collect();
        self.stopped_move_tcp_ports(&mut used_ports);
        self.require_known_source_endpoint_holds(existing)?;
        let mut hosts = std::collections::HashSet::new();
        if offer.endpoints.len() != id.endpoints.len() {
            return Err(MError::MoveUnresolved);
        }
        let mut out = Vec::new();
        for (source, endpoint) in offer.endpoints.iter().zip(&id.endpoints) {
            if source.id != *endpoint
                || source.machine_id != id.machine
                || source.namespace != id.namespace
                || source.port == 0
                || existing.contains_key(endpoint)
                || self.check_move_endpoint(endpoint).is_err()
            {
                return Err(MError::MoveUnresolved);
            }
            let mut row = source.clone();
            match (
                source.protocol.as_str(),
                source.host_port,
                source.host.as_str(),
            ) {
                ("tcp", Some(1..=u16::MAX), "") => {
                    let port = endpoints::free_tcp_port(&ingress.tcp_ports, used_ports.clone())?;
                    let _: std::net::IpAddr = ingress.bind.parse().map_err(anyhow::Error::from)?;
                    row.host_port = Some(port);
                    used_ports.push(port);
                }
                ("http", None, name) if !ingress.http.is_empty() && !name.is_empty() => {
                    let route = crate::ingress::http_route_key(name);
                    if !hosts.insert(route.clone())
                        || self.stopped_move_http_label_held(name)
                        || existing.values().any(|row| {
                            !row.host.is_empty()
                                && crate::ingress::http_route_key(&row.host) == route
                        })
                    {
                        return Err(MError::MoveUnresolved);
                    }
                }
                _ => return Err(MError::MoveUnresolved),
            }
            out.push(row);
        }
        Ok(out)
    }

    fn check_target_rows(
        &self,
        plan: &TargetPlan,
        namespaces: &HashMap<String, Namespace>,
        endpoints: &HashMap<String, EndpointRec>,
    ) -> Result<(), MError> {
        let store = &self.inner.store;
        let row = &plan.namespace;
        let existing = |a: &NamespaceRec, b: &NamespaceRec| {
            a.id == b.id
                && a.subnet_index == b.subnet_index
                && a.created_at == b.created_at
                && a.quota == b.quota
                && a.quota_version == b.quota_version
        };
        if namespaces.values().any(|other| {
            (other.rec.id == row.id || other.rec.subnet_index == row.subnet_index)
                && !existing(&other.rec, row)
        }) || store
            .get::<NamespaceRec>(NAMESPACES, &row.id)?
            .is_some_and(|old| !existing(&old, row))
        {
            return Err(MError::MoveUnresolved);
        }
        for row in &plan.endpoints {
            if endpoints.values().any(|other| {
                other != row
                    && (other.id == row.id
                        || (row.host_port.is_some() && other.host_port == row.host_port)
                        || (!row.host.is_empty()
                            && crate::ingress::http_route_key(&other.host)
                                == crate::ingress::http_route_key(&row.host)))
            }) || store
                .get::<EndpointRec>("endpoints", &row.id)?
                .is_some_and(|old| old != *row)
            {
                return Err(MError::MoveUnresolved);
            }
        }
        Ok(())
    }

    fn persist_target_rows(
        &self,
        plan: &TargetPlan,
        namespaces: &mut HashMap<String, Namespace>,
        endpoints: &mut HashMap<String, EndpointRec>,
    ) -> Result<(), MError> {
        let store = &self.inner.store;
        let row = &plan.namespace;
        let namespace = Namespace::new(row.clone(), self.inner.range.subnet(row.subnet_index)?);
        store.put_durable_published(NAMESPACES, &row.id, row, || {
            namespaces.insert(row.id.clone(), namespace);
        })?;
        for row in &plan.endpoints {
            store.put_durable_published("endpoints", &row.id, row, || {
                endpoints.insert(row.id.clone(), row.clone());
            })?;
        }
        Ok(())
    }

    pub(in crate::machine) fn recover_move_compute(&self, moves: &MoveReaders) -> Result<()> {
        let mut compute = self.inner.stopped_move_compute.lock().unwrap();
        compute.clear();
        for stage in moves.records.values() {
            if !matches!(
                stage.phase,
                HostPhase::TargetStaged | HostPhase::TargetPublishing
            ) && !(stage.phase == HostPhase::TargetPublished
                && self.move_boot_reservation_pending(stage)?)
            {
                continue;
            }
            let id = &stage.identity;
            let Some(plan) = self
                .inner
                .store
                .get::<TargetPlan>(TARGET_PLANS, &id.machine)?
            else {
                continue;
            };
            anyhow::ensure!(
                plan.intent.valid()
                    && plan.intent.identity == *id
                    && plan.intent.target.daemon == stage.daemon
                    && plan.offer.identity == *id,
                "stopped-move target plan does not match custody"
            );
            plan.offer.size.check().map_err(anyhow::Error::msg)?;
            compute.insert(id.machine.clone(), plan.offer.size);
        }
        Ok(())
    }
}
