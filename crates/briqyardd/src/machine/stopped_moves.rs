use super::*;
use briqyard_api::move_reader::{
    HostMove, HostPhase, MoveIdentity, MoveInventory, MoveInventoryEntry,
};

mod address_holds;
#[cfg(test)]
mod http_holds_tests;
mod loss;
mod source;
mod source_commit;
mod start_admission;
mod target;
mod target_boot;
mod target_publish;
mod target_reserve;

pub use source::{SourceManifest, SourceOffer};
pub use start_admission::StoppedMoveStartRefusal;

pub(super) const RECORDS: &str = "stopped-moves";
use crate::store::STOPPED_MOVE_ADDRESS_HOLDS;

fn terminal_private_role(phase: HostPhase) -> Option<&'static str> {
    match phase {
        HostPhase::SourceRetired => Some("source"),
        HostPhase::TargetAborted => Some("target"),
        _ => None,
    }
}

#[derive(Default)]
pub(super) struct MoveReaders {
    records: BTreeMap<String, HostMove>,
    namespaces: std::collections::HashSet<String>,
    endpoints: std::collections::HashSet<String>,
    address_holds: address_holds::AddressHolds,
}

impl MoveReaders {
    pub(super) fn has_custody(&self) -> bool {
        !self.records.is_empty()
    }

    pub(super) fn load(store: &Store, daemon: &str) -> Result<Self> {
        let moves = Self::from_records(
            store.read_journal(RECORDS)?,
            store.read_journal(STOPPED_MOVE_ADDRESS_HOLDS)?,
            daemon,
        )?;
        if moves.address_holds.has_private_release_receipts() {
            store.sync_dir(STOPPED_MOVE_ADDRESS_HOLDS)?;
        }
        Ok(moves)
    }

    fn inspect(store: &Store, daemon: &str) -> Result<Self> {
        let mut budget = crate::store::InspectionBudget::new(
            tokio::time::Instant::now() + Duration::from_secs(5),
        );
        Self::from_records(
            store.inspect(RECORDS, &mut budget)?,
            store.inspect(STOPPED_MOVE_ADDRESS_HOLDS, &mut budget)?,
            daemon,
        )
    }

    fn from_records(
        records: BTreeMap<String, HostMove>,
        address_holds: BTreeMap<String, address_holds::AddressHold>,
        daemon: &str,
    ) -> Result<Self> {
        let mut operations = std::collections::HashSet::new();
        let mut namespaces = std::collections::HashSet::new();
        let mut endpoints = std::collections::HashSet::new();
        let mut held_namespaces = std::collections::HashSet::new();
        let mut held_endpoints = std::collections::HashSet::new();
        for (machine, record) in &records {
            let identity = &record.identity;
            anyhow::ensure!(
                record.daemon == daemon
                    && *machine == identity.machine
                    && identity.valid()
                    && (record.cleanup_parent_guid.is_none()
                        || matches!(
                            record.phase,
                            HostPhase::SourceRetired
                                | HostPhase::TargetStaged
                                | HostPhase::TargetPublishing
                                | HostPhase::TargetAborted
                                | HostPhase::TargetAbandoned
                        ))
                    && operations.insert(&identity.operation)
                    && namespaces.insert(&identity.namespace)
                    && identity.endpoints.iter().all(|id| endpoints.insert(id)),
                "invalid stopped move custody record"
            );
            if record.phase.holds_namespace() {
                held_namespaces.insert(identity.namespace.clone());
            }
            if record.phase.hides_machine() {
                held_endpoints.extend(identity.endpoints.iter().cloned());
            }
        }
        let address_holds = address_holds::AddressHolds::load(address_holds, &records)?;
        Ok(Self {
            records,
            namespaces: held_namespaces,
            endpoints: held_endpoints,
            address_holds,
        })
    }

    pub(super) fn hides_machine(&self, id: &str) -> bool {
        self.records
            .get(id)
            .is_some_and(|r| r.phase.hides_machine())
    }

    pub(super) fn check_at_load(
        &self,
        records: &[Record],
        endpoints: &[EndpointRec],
    ) -> Result<()> {
        for r in records {
            anyhow::ensure!(
                !self.address_holds.has_cleared_backing(&r.id),
                "settled target still has an ordinary machine record"
            );
            if let Some(m) = self.records.get(&r.id).filter(|m| m.phase.hides_machine()) {
                anyhow::ensure!(
                    r.namespace == m.identity.namespace
                        && r.state == state::STOPPED
                        && r.pid == 0
                        && r.role.is_none()
                        && r.launch_identity.is_none()
                        && r.assigned_run.is_none()
                        && (!matches!(m.phase, HostPhase::SourceHeld | HostPhase::SourceFenced)
                            || r.version == m.identity.stopped_version),
                    "stopped move custody does not match machine record"
                );
            } else if self.namespaces.contains(&r.namespace) {
                anyhow::bail!("stopped move custody requires a singleton namespace");
            }
        }
        let raw_source_http: std::collections::HashSet<_> = endpoints
            .iter()
            .filter(|e| {
                e.protocol == "http"
                    && self
                        .records
                        .get(&e.machine_id)
                        .is_some_and(|record| self.source_without_address_manifest(record))
            })
            .map(|e| crate::ingress::http_route_key(&e.host))
            .collect();
        for e in endpoints {
            self.address_holds.check_endpoint(e)?;
            if let Some(m) = self
                .records
                .get(&e.machine_id)
                .filter(|m| m.phase.hides_machine())
            {
                anyhow::ensure!(
                    e.namespace == m.identity.namespace && m.identity.endpoints.contains(&e.id),
                    "stopped move custody does not match endpoint record"
                );
            } else {
                anyhow::ensure!(
                    e.protocol != "http"
                        || raw_source_http.is_empty()
                        || !raw_source_http.contains(&crate::ingress::http_route_key(&e.host)),
                    "endpoint shares a raw stopped-move HTTP reservation"
                );
                anyhow::ensure!(
                    !self.endpoints.contains(&e.id),
                    "stopped move endpoint id belongs to another machine"
                );
            }
        }
        Ok(())
    }

    pub(super) fn check_namespace_reservation(&self, rec: &NamespaceRec) -> Result<()> {
        self.address_holds.check_namespace(rec)
    }

    pub(super) fn check_address_range(&self, range: &Range) -> Result<()> {
        self.address_holds.check_range(range)
    }

    pub(super) fn keep_ids(&self) -> impl Iterator<Item = &String> {
        self.records.keys().filter(|id| self.hides_machine(id))
    }

    fn sources_without_address_manifests(&self) -> impl Iterator<Item = &HostMove> {
        self.records
            .values()
            .filter(|record| self.source_without_address_manifest(record))
    }

    fn source_without_address_manifest(&self, record: &HostMove) -> bool {
        matches!(
            record.phase,
            HostPhase::SourceFenced | HostPhase::SourceRetired
        ) && !self
            .address_holds
            .records
            .contains_key(&record.identity.machine)
    }
}

fn raw_held_endpoint<'a>(
    identity: &MoveIdentity,
    id: &str,
    endpoints: &'a HashMap<String, EndpointRec>,
) -> Option<&'a EndpointRec> {
    endpoints.get(id).filter(|row| {
        row.machine_id == identity.machine
            && row.namespace == identity.namespace
            && match row.protocol.as_str() {
                "tcp" => row.host_port.is_some_and(|port| port != 0),
                "http" => !row.host.is_empty(),
                _ => false,
            }
    })
}

struct MoveTurn {
    manager: Manager,
    machine: String,
}

impl Drop for MoveTurn {
    fn drop(&mut self) {
        self.manager
            .inner
            .stopped_move_turns
            .lock()
            .unwrap()
            .remove(&self.machine);
    }
}

impl Manager {
    pub fn stopped_move_writer_armed(&self) -> Result<bool, MError> {
        Ok(self.started().at != api::DaemonStart::default().at
            && crate::assignment_compatibility::stopped_move_floor_present(
                &self.inner.cfg.state_dir(),
            )?)
    }

    fn stopped_move_turn(&self, machine: &str) -> Result<MoveTurn, MError> {
        if !self
            .inner
            .stopped_move_turns
            .lock()
            .unwrap()
            .insert(machine.to_owned())
        {
            return Err(MError::MoveUnresolved);
        }
        Ok(MoveTurn {
            manager: self.clone(),
            machine: machine.to_owned(),
        })
    }

    fn stopped_move_stream_turn(&self) -> Result<tokio::sync::OwnedMutexGuard<()>, MError> {
        self.inner
            .stopped_move_io
            .clone()
            .try_lock_owned()
            .map_err(|_| MError::MoveUnresolved)
    }

    pub fn stopped_move_listener_holds(&self) -> std::collections::HashSet<String> {
        self.inner.stopped_moves.lock().unwrap().endpoints.clone()
    }

    pub(super) fn stopped_move_tcp_ports(&self, used: &mut Vec<u16>) {
        used.extend(
            self.inner
                .stopped_moves
                .lock()
                .unwrap()
                .address_holds
                .tcp_ports(),
        );
    }

    pub(super) fn stopped_move_http_label_held(&self, host: &str) -> bool {
        self.inner
            .stopped_moves
            .lock()
            .unwrap()
            .address_holds
            .has_http_label(host)
    }

    pub(super) fn stopped_move_subnets(&self, used: &mut Vec<u32>) {
        used.extend(
            self.inner
                .stopped_moves
                .lock()
                .unwrap()
                .address_holds
                .subnet_indices(),
        );
    }

    pub(super) fn require_known_source_endpoint_holds(
        &self,
        endpoints: &HashMap<String, EndpointRec>,
    ) -> Result<(), MError> {
        let moves = self.inner.stopped_moves.lock().unwrap();
        if moves.sources_without_address_manifests().any(|record| {
            record
                .identity
                .endpoints
                .iter()
                .any(|id| raw_held_endpoint(&record.identity, id, endpoints).is_none())
        }) {
            return Err(MError::MoveUnresolved);
        }
        Ok(())
    }

    pub(super) fn require_known_source_subnet_holds(
        &self,
        namespaces: &HashMap<String, Namespace>,
    ) -> Result<(), MError> {
        let moves = self.inner.stopped_moves.lock().unwrap();
        if moves
            .sources_without_address_manifests()
            .any(|record| !namespaces.contains_key(&record.identity.namespace))
        {
            return Err(MError::MoveUnresolved);
        }
        Ok(())
    }

    fn stopped_move_custody(&self) -> bool {
        self.inner
            .stopped_moves
            .lock()
            .unwrap()
            .records
            .values()
            .any(|r| r.phase.holds_retirement_custody())
    }

    pub(crate) fn stopped_move_custody_report(&self) -> Option<bool> {
        if self.stopped_move_custody() {
            Some(true)
        } else if self.recovery_fault().is_none()
            && self.started().at != api::DaemonStart::default().at
        {
            Some(false)
        } else {
            None
        }
    }

    pub(crate) async fn stopped_move_inventory(&self) -> Result<MoveInventory, MError> {
        let _turn = tokio::time::timeout(
            Duration::from_secs(5),
            self.inner.namespace_lifecycle.write(),
        )
        .await
        .map_err(|_| MError::MoveUnresolved)?;
        if self.recovery_fault().is_some() || self.started().at == api::DaemonStart::default().at {
            return Err(MError::MoveUnresolved);
        }
        let store = &self.inner.store;
        let daemon = &self.inner.host_id;
        let mut moves = MoveReaders::inspect(store, daemon).map_err(|_| MError::MoveUnresolved)?;
        for kind in [RECORDS, STOPPED_MOVE_ADDRESS_HOLDS] {
            store.sync_dir(kind).map_err(|_| MError::MoveUnresolved)?;
        }
        let entries = moves
            .records
            .into_iter()
            .map(|(machine, host)| {
                let reservations = moves
                    .address_holds
                    .records
                    .remove(&machine)
                    .map(address_holds::AddressHold::into_inventory)
                    .transpose()?;
                Ok(MoveInventoryEntry { host, reservations })
            })
            .collect::<Result<Vec<_>>>()
            .map_err(|_| MError::MoveUnresolved)?;
        Ok(MoveInventory {
            daemon: daemon.clone(),
            moves: entries,
        })
    }

    pub(super) fn check_move_machine(&self, id: &str) -> Result<(), MError> {
        if self.inner.stopped_moves.lock().unwrap().hides_machine(id) {
            return Err(MError::MoveUnresolved);
        }
        Ok(())
    }

    pub(super) fn check_move_entry(&self, entry: &Entry) -> Result<(), MError> {
        self.check_move_custody(entry)?;
        self.check_first_move_boot(entry)
    }

    pub(super) fn check_move_custody(&self, entry: &Entry) -> Result<(), MError> {
        let id = entry.rec.lock().unwrap().id.clone();
        let tracked = {
            let moves = self.inner.stopped_moves.lock().unwrap();
            if moves.hides_machine(&id) {
                return Err(MError::MoveUnresolved);
            }
            moves.records.contains_key(&id)
        };
        if tracked && !self.holds(entry) {
            return Err(MError::NotFound);
        }
        Ok(())
    }

    pub(super) fn check_move_namespace(&self, id: &str) -> Result<(), MError> {
        if self
            .inner
            .stopped_moves
            .lock()
            .unwrap()
            .namespaces
            .contains(id)
        {
            return Err(MError::MoveUnresolved);
        }
        Ok(())
    }

    pub(crate) fn check_move_endpoint(&self, id: &str) -> Result<(), MError> {
        if self
            .inner
            .stopped_moves
            .lock()
            .unwrap()
            .endpoints
            .contains(id)
        {
            return Err(MError::MoveUnresolved);
        }
        Ok(())
    }

    pub(crate) fn check_move_listing(&self, namespace: Option<&str>) -> Result<(), MError> {
        let moves = self.inner.stopped_moves.lock().unwrap();
        let held = match namespace {
            Some(id) => moves.namespaces.contains(id),
            None => moves.records.values().any(|r| r.phase.protects_backing()),
        };
        if held {
            return Err(MError::MoveUnresolved);
        }
        Ok(())
    }

    pub(super) fn move_endpoint_visible(&self, endpoint: &EndpointRec) -> bool {
        let moves = self.inner.stopped_moves.lock().unwrap();
        !moves.endpoints.contains(&endpoint.id) && !moves.hides_machine(&endpoint.machine_id)
    }

    pub(super) async fn reap_terminal_move_backing(&self) {
        let _transition = self.inner.namespace_lifecycle.write().await;
        let records: Vec<_> = self
            .inner
            .stopped_moves
            .lock()
            .unwrap()
            .records
            .values()
            .filter(|r| terminal_private_role(r.phase).is_some())
            .cloned()
            .collect();
        for record in records {
            if let Err(error) = self.prove_private_move_parent_absent(&record).await {
                tracing::warn!(%error, operation = %record.identity.operation, "stopped move backing cleanup deferred");
            }
        }
    }

    async fn prove_private_move_parent_absent(&self, record: &HostMove) -> Result<()> {
        let role =
            terminal_private_role(record.phase).context("move is not a terminal nonowner")?;
        anyhow::ensure!(
            record.daemon == self.inner.host_id && record.identity.valid(),
            "move backing does not belong to this daemon and operation"
        );
        let parent = format!("moves/{role}/{}", record.identity.operation);
        let zfs = &self.inner.zfs;
        if zfs.exists(&parent).await? {
            let expected = record
                .cleanup_parent_guid
                .context("existing move parent has no recorded GUID")?;
            anyhow::ensure!(
                zfs.guid(&parent).await? == expected.get(),
                "move parent GUID does not match the custody record"
            );
            zfs.destroy(&parent).await?;
            anyhow::ensure!(
                !zfs.exists(&parent).await?,
                "move parent remains after destruction"
            );
        }
        Ok(())
    }

    pub(super) async fn check_stopped_move_candidate(
        &self,
        executable: &Path,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        let armed = crate::assignment_compatibility::stopped_move_floor_present(
            &self.inner.cfg.state_dir(),
        )?;
        let has_custody = MoveReaders::load(&self.inner.store, &self.inner.host_id)?.has_custody();
        if armed || has_custody {
            crate::assignment_compatibility::require_stopped_move_reader(executable, deadline)
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::tests::{harness, harness_config, record};
    use briqyard_api::move_reader::{
        ConfirmUnreservedAbort, FleetMove, FleetPhase, Format, MoveIdentity,
    };

    mod recovery_matrix;

    fn custody(phase: HostPhase, record: &Record) -> HostMove {
        HostMove {
            format: Format::V1,
            identity: MoveIdentity {
                operation: "mv_1".into(),
                machine: record.id.clone(),
                namespace: record.namespace.clone(),
                stopped_version: record.version,
                source: "fleet_source".into(),
                target: "fleet_target".into(),
                endpoints: vec!["ep_held".into()],
            },
            daemon: "h_test".into(),
            phase,
            cleanup_parent_guid: None,
        }
    }

    fn persist(store: &Store, record: &HostMove) {
        store
            .put_durable(RECORDS, &record.identity.machine, record)
            .unwrap();
    }

    #[tokio::test]
    async fn inventory_requires_authentication_and_reports_every_validated_record() {
        use axum::body::{to_bytes, Body};
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        let h = harness("10.64.0.0/22", 4096).await;
        let app = |token: &str| {
            crate::api::router(Arc::new(crate::api::AppState {
                mgr: h.m.clone(),
                token: token.into(),
                metrics_token: String::new(),
                loopback: true,
                openapi: "",
                tls_fingerprint: String::new(),
            }))
        };
        let request = |token: Option<&str>| {
            let mut builder = Request::builder().uri("/internal/stopped-moves/v1/inventory");
            if let Some(token) = token {
                builder = builder.header("authorization", format!("Bearer {token}"));
            }
            builder.body(Body::empty()).unwrap()
        };
        let response = app("").oneshot(request(None)).await.unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let app = app("test-token");
        assert_eq!(
            app.clone().oneshot(request(None)).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        let get = || app.clone().oneshot(request(Some("test-token")));
        assert_eq!(
            get().await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        h.m.load_backing_at_start().await.unwrap();
        h.m.recover_and_sweep_at_start().await.unwrap();
        h.m.inner.started.lock().unwrap().at = Utc::now();
        let empty = get().await.unwrap();
        assert_eq!(empty.status(), StatusCode::OK);
        assert_eq!(empty.headers()["cache-control"], "no-store");
        let empty: serde_json::Value =
            serde_json::from_slice(&to_bytes(empty.into_body(), 16_384).await.unwrap()).unwrap();
        assert_eq!(empty, serde_json::json!({"daemon":"h_test","moves":[]}));

        let store = &h.m.inner.store;
        let mut target = custody(HostPhase::TargetAborted, &record());
        target.identity.namespace = "private_target".into();
        persist(store, &target);
        let mut source = target.clone();
        source.identity.machine = "m_source".into();
        source.identity.operation = "mv_source".into();
        source.identity.namespace = "held_source".into();
        source.identity.endpoints = vec!["ep_source".into()];
        source.phase = HostPhase::SourceAborted;
        persist(store, &source);
        h.m.load_records(true).unwrap();
        assert_eq!(h.m.stopped_move_custody_report(), Some(true));
        let snapshot = || async {
            let response = get().await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let value: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 16_384).await.unwrap())
                    .unwrap();
            value
        };
        let before = snapshot().await;
        assert_eq!(before["moves"].as_array().unwrap().len(), 2);
        for host in [&source, &target] {
            assert!(before["moves"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["host"] == serde_json::to_value(host).unwrap()
                    && entry["reservations"].is_null()));
        }

        let key = &target.identity.machine;
        let hold = serde_json::json!({
            "format": "v1",
            "identity": target.identity,
            "daemon": target.daemon,
            "disposition": "aborted",
            "subnet": null,
            "endpoints": [],
            "never_reserved": target.identity.endpoints,
        });
        store
            .put_durable(STOPPED_MOVE_ADDRESS_HOLDS, key, &hold)
            .unwrap();
        let claim = ConfirmUnreservedAbort {
            daemon: target.daemon.clone(),
            fleet: FleetMove {
                format: Format::V1,
                identity: target.identity.clone(),
                phase: FleetPhase::Aborted,
            },
        };
        let receipt = h.m.confirm_unreserved_abort(claim).await.unwrap();
        store
            .fail_next_sync
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(!get().await.unwrap().status().is_success());
        let after = snapshot().await;
        let entry = after["moves"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["host"]["identity"]["machine"] == key.as_str())
            .unwrap();
        assert_eq!(
            entry["reservations"]["never_reserved"],
            hold["never_reserved"]
        );
        assert_eq!(
            entry["reservations"]["unreserved_abort"],
            serde_json::to_value(receipt).unwrap()
        );
        assert_eq!(
            entry["reservations"]["reservations_sha256"]
                .as_str()
                .unwrap()
                .len(),
            64
        );
        assert_eq!(h.m.stopped_move_custody_report(), Some(true));

        store
            .put_durable(STOPPED_MOVE_ADDRESS_HOLDS, "m_orphan", &hold)
            .unwrap();
        assert!(!get().await.unwrap().status().is_success());
    }

    #[tokio::test]
    async fn parked_source_refuses_lifecycle_without_losing_endpoint_reservations() {
        let h = harness("10.64.0.0/22", 4096).await;
        h.ready().await;
        let s = &h.m.inner.store;
        let mut held = record();
        held.id = "m_held".into();
        held.state = state::STOPPED.into();
        held.pid = 0;
        held.suspended = true;
        let t = h.m.namespace_of(&held.namespace).unwrap();
        s.put(crate::store::NAMESPACES, &t.rec.id, &t.rec).unwrap();
        s.put("machines", &held.id, &held).unwrap();
        let (first, _) = port_range(&h.m.inner.cfg.ingress.tcp_ports).unwrap();
        s.put(
            "endpoints",
            "ep_held",
            &EndpointRec {
                id: "ep_held".into(),
                machine_id: held.id.clone(),
                namespace: held.namespace.clone(),
                port: 1234,
                protocol: "tcp".into(),
                host_port: Some(first),
                host: String::new(),
                created_at: Utc::now(),
            },
        )
        .unwrap();
        persist(s, &custody(HostPhase::SourceHeld, &held));
        h.m.load_backing_at_start().await.unwrap();
        h.m.recover_and_sweep_at_start().await.unwrap();
        assert_eq!(h.m.stopped_move_custody_report(), Some(true));
        assert!(matches!(h.m.get(&held.id), Err(MError::MoveUnresolved)));
        assert!(matches!(
            h.m.start(&held.id, None).await,
            Err(MError::MoveUnresolved)
        ));
        assert!(matches!(
            h.m.wake(&held.id, None).await,
            Err(MError::MoveUnresolved)
        ));
        assert!(matches!(
            h.m.destroy(&held.id, None).await,
            Err(MError::MoveUnresolved)
        ));
        assert!(matches!(
            h.m.namespace(&held.namespace),
            Err(MError::MoveUnresolved)
        ));
        assert!(matches!(
            h.m.delete_namespace(&held.namespace).await,
            Err(MError::MoveUnresolved)
        ));
        assert!(matches!(
            h.m.check_move_listing(None),
            Err(MError::MoveUnresolved)
        ));
        assert!(matches!(
            h.m.backups(&held.id).await,
            Err(MError::MoveUnresolved)
        ));
        assert!(h.m.endpoint("ep_held").is_none());
        assert!(h.m.all_endpoints().is_empty());
        assert!(matches!(
            h.m.delete_endpoint("ep_held"),
            Err(MError::MoveUnresolved)
        ));
        assert!(h.m.check_move_listing(Some("other")).is_ok());
        h.namespace("other");
        let mut request = h.request("unrelated");
        request.namespace = "other".into();
        let unrelated = h.m.create_made(request).await.unwrap();
        let ep =
            h.m.create_endpoint(
                &unrelated.id,
                api::CreateEndpointRequest {
                    port: 1234,
                    protocol: "tcp".into(),
                    host: String::new(),
                },
            )
            .unwrap();
        assert_eq!(ep.host_port, Some(first + 1));
        assert_eq!(h.m.get(&unrelated.id).unwrap().namespace, "other");
    }

    #[tokio::test]
    async fn orphan_cleanup_keeps_recordless_publishing_disks_and_only_reaps_exact_terminal_stage()
    {
        let h = harness("10.64.0.0/22", 4096).await;
        let mut machine = record();
        machine.id = "m_publishing".into();
        let publishing = custody(HostPhase::TargetPublishing, &machine);
        let mut aborted = custody(HostPhase::TargetAborted, &machine);
        aborted.identity.operation = "mv_2".into();
        aborted.identity.machine = "m_aborted".into();
        aborted.identity.namespace = "other".into();
        aborted.identity.endpoints.clear();
        let zfs = &h.pool.zfs;
        for dataset in [
            "m/m_publishing",
            "m/m_orphan",
            "moves/target/mv_1",
            "moves/target/mv_2",
        ] {
            zfs.create(&format!("{dataset}/root"), 1 << 20)
                .await
                .unwrap();
        }
        persist(&h.m.inner.store, &publishing);
        let guid = zfs.guid("moves/target/mv_2").await.unwrap();
        aborted.cleanup_parent_guid = std::num::NonZeroU64::new(guid ^ 1);
        persist(&h.m.inner.store, &aborted);
        h.m.load_backing_at_start().await.unwrap();
        h.m.reap_terminal_move_backing().await;
        assert!(zfs.exists("moves/target/mv_2/root").await.unwrap());
        aborted.cleanup_parent_guid = std::num::NonZeroU64::new(guid);
        persist(&h.m.inner.store, &aborted);
        h.m.load_backing_at_start().await.unwrap();
        assert!(matches!(
            h.m.get("m_publishing"),
            Err(MError::MoveUnresolved)
        ));
        h.m.sweep_orphans().await.unwrap();
        h.m.reap_terminal_move_backing().await;
        assert!(zfs.exists("m/m_publishing/root").await.unwrap());
        assert!(!zfs.exists("m/m_orphan/root").await.unwrap());
        assert!(zfs.exists("moves/target/mv_1/root").await.unwrap());
        assert!(!zfs.exists("moves/target/mv_2/root").await.unwrap());
    }

    #[tokio::test]
    async fn terminal_move_with_unreleased_backing_or_addresses_still_holds_custody() {
        for (phase, role) in [
            (HostPhase::SourceRetired, "source"),
            (HostPhase::TargetAborted, "target"),
        ] {
            let h = harness("10.64.0.0/22", 4096).await;
            let mut held = record();
            held.state = state::STOPPED.into();
            held.pid = 0;
            let mut journal = custody(phase, &held);
            let parent = format!("moves/{role}/{}", journal.identity.operation);
            let root = format!("{parent}/root");
            h.pool.zfs.create(&root, 1 << 20).await.unwrap();
            let guid = h.pool.zfs.guid(&parent).await.unwrap();
            journal.cleanup_parent_guid = std::num::NonZeroU64::new(if guid == 1 { 2 } else { 1 });
            persist(&h.m.inner.store, &journal);
            h.m.load_backing_at_start().await.unwrap();
            h.m.recover_and_sweep_at_start().await.unwrap();
            h.m.inner.started.lock().unwrap().at = Utc::now();
            assert!(h.pool.zfs.exists(&root).await.unwrap());
            assert_eq!(h.m.stopped_move_custody_report(), Some(true), "{phase:?}");
            assert!(matches!(
                h.m.check_move_namespace(&journal.identity.namespace),
                Err(MError::MoveUnresolved)
            ));
        }
    }

    #[tokio::test]
    async fn exact_private_cleanup_is_retryable_but_does_not_release_custody() {
        let h = harness("10.64.0.0/22", 4096).await;
        let mut journal = custody(HostPhase::SourceRetired, &record());
        let parent = "moves/source/mv_1";
        let root = format!("{parent}/root");
        let zfs = &h.pool.zfs;
        let transition = h.m.inner.namespace_lifecycle.write().await;
        let mut unreadable = journal.clone();
        unreadable.identity.operation = "mv_boom".into();
        h.pool.calls();
        assert!(h
            .m
            .prove_private_move_parent_absent(&unreadable)
            .await
            .is_err());
        assert_eq!(
            h.pool.calls(),
            ["list -H -o name byard/moves/source/mv_boom"]
        );
        h.m.prove_private_move_parent_absent(&journal)
            .await
            .unwrap();
        zfs.create(&root, 1 << 20).await.unwrap();
        assert!(h
            .m
            .prove_private_move_parent_absent(&journal)
            .await
            .is_err());
        assert!(zfs.exists(&root).await.unwrap());

        journal.cleanup_parent_guid = std::num::NonZeroU64::new(zfs.guid(parent).await.unwrap());
        persist(&h.m.inner.store, &journal);
        std::fs::write(
            h.pool.dev().join("fail-once-destroy"),
            format!("byard/{parent}"),
        )
        .unwrap();
        assert!(h
            .m
            .prove_private_move_parent_absent(&journal)
            .await
            .is_err());
        assert!(zfs.exists(&root).await.unwrap());
        drop(transition);

        h.m.load_backing_at_start().await.unwrap();
        h.pool.calls();
        h.m.reap_terminal_move_backing().await;
        let calls = h.pool.calls();
        assert_eq!(
            calls.last().map(String::as_str),
            Some("list -H -o name byard/moves/source/mv_1")
        );
        assert!(!zfs.exists(parent).await.unwrap());
        h.pool.calls();
        h.m.reap_terminal_move_backing().await;
        assert_eq!(h.pool.calls(), ["list -H -o name byard/moves/source/mv_1"]);
        assert_eq!(
            MoveReaders::load(&h.m.inner.store, &h.m.inner.host_id)
                .unwrap()
                .records
                .get(&journal.identity.machine),
            Some(&journal)
        );
        assert_eq!(h.m.stopped_move_custody_report(), Some(true));
        assert!(matches!(
            h.m.check_move_endpoint("ep_held"),
            Err(MError::MoveUnresolved)
        ));
    }

    #[tokio::test]
    async fn abandoned_target_is_not_a_terminal_private_cleanup_claim() {
        let h = harness("10.64.0.0/22", 4096).await;
        let mut stage = custody(HostPhase::TargetAbandoned, &record());
        let zfs = &h.pool.zfs;
        let live = format!("m/{}/root", stage.identity.machine);
        let parent = "moves/target/mv_1";
        zfs.create(&format!("{parent}/root"), 1 << 20)
            .await
            .unwrap();
        zfs.create(&live, 1 << 20).await.unwrap();
        stage.cleanup_parent_guid = std::num::NonZeroU64::new(zfs.guid(parent).await.unwrap());
        persist(&h.m.inner.store, &stage);
        h.m.load_backing_at_start().await.unwrap();
        h.m.recover_and_sweep_at_start().await.unwrap();
        assert!(zfs.exists(parent).await.unwrap());
        assert!(zfs.exists(&live).await.unwrap());
        assert_eq!(h.m.stopped_move_custody_report(), Some(true));
    }

    #[tokio::test]
    async fn only_an_exact_unreserved_abort_can_issue_a_durable_replayable_receipt() {
        use std::sync::atomic::Ordering::Relaxed;

        let h = harness("10.64.0.0/22", 4096).await;
        h.m.load_backing_at_start().await.unwrap();
        h.m.recover_and_sweep_at_start().await.unwrap();
        h.m.inner.started.lock().unwrap().at = Utc::now();
        let mut journal = custody(HostPhase::TargetAborted, &record());
        journal.identity.namespace = "unreserved_target".into();
        let s = &h.m.inner.store;
        let key = &journal.identity.machine;
        persist(s, &journal);
        let mut hold = serde_json::json!({
            "format": "v1",
            "identity": journal.identity,
            "daemon": journal.daemon,
            "disposition": "aborted",
            "subnet": null,
            "endpoints": [],
            "never_reserved": journal.identity.endpoints,
        });
        let claim = ConfirmUnreservedAbort {
            daemon: journal.daemon.clone(),
            fleet: FleetMove {
                format: Format::V1,
                identity: journal.identity.clone(),
                phase: FleetPhase::Aborted,
            },
        };
        assert!(h.m.confirm_unreserved_abort(claim.clone()).await.is_err());
        hold["subnet"] = serde_json::json!({
            "index": 0,
            "cidr": h.m.inner.range.subnet(0).unwrap().cidr(),
            "created_at": Utc::now(),
        });
        s.put_durable(STOPPED_MOVE_ADDRESS_HOLDS, key, &hold)
            .unwrap();
        assert!(h.m.confirm_unreserved_abort(claim.clone()).await.is_err());
        hold["subnet"] = serde_json::Value::Null;
        s.put_durable(STOPPED_MOVE_ADDRESS_HOLDS, key, &hold)
            .unwrap();

        let private_root = "moves/target/mv_1/root";
        h.pool.zfs.create(private_root, 1 << 20).await.unwrap();
        assert!(h.m.confirm_unreserved_abort(claim.clone()).await.is_err());
        assert!(h.pool.zfs.exists(private_root).await.unwrap());
        h.pool.zfs.destroy("moves/target/mv_1").await.unwrap();

        let mut stale = claim.clone();
        stale.fleet.identity.stopped_version += 1;
        assert!(h.m.confirm_unreserved_abort(stale.clone()).await.is_err());
        s.fail_sync_after.store(4, Relaxed);
        s.fail_next_sync.store(true, Relaxed);
        assert!(h.m.confirm_unreserved_abort(claim.clone()).await.is_err());
        assert!(MoveReaders::load(s, &h.m.inner.host_id)
            .unwrap()
            .address_holds
            .has_cleared_backing(key));

        h.m.load_records(true).unwrap();
        h.pool.calls();
        let receipt = h.m.confirm_unreserved_abort(claim.clone()).await.unwrap();
        assert!(receipt.valid());
        assert_eq!(receipt.host, journal);
        assert_eq!(receipt.claim, claim);
        assert!(h.m.confirm_unreserved_abort(stale).await.is_err());
        assert!(h.pool.calls().is_empty());
        assert!(matches!(
            h.m.check_move_namespace(&journal.identity.namespace),
            Err(MError::MoveUnresolved)
        ));
        assert_eq!(h.m.stopped_move_custody_report(), Some(true));

        let mut bad: serde_json::Value = s.get(STOPPED_MOVE_ADDRESS_HOLDS, key).unwrap().unwrap();
        bad["unreserved_abort_receipt"]["host"]["phase"] = serde_json::json!("target_abandoned");
        s.put_durable(STOPPED_MOVE_ADDRESS_HOLDS, key, &bad)
            .unwrap();
        assert!(MoveReaders::load(s, &h.m.inner.host_id).is_err());
    }

    #[tokio::test]
    async fn partial_address_cleanup_still_reserves_ports_labels_and_subnets_after_restart() {
        let h = harness_config(|cfg| {
            cfg.ingress.tcp_ports = "20000-20002".into();
            cfg.ingress.http = "127.0.0.1:8080".into();
            cfg.ingress.domain = "example.test".into();
        })
        .await;
        h.ready().await;
        let mut journal = custody(HostPhase::SourceRetired, &record());
        journal.identity.namespace = "old_namespace".into();
        journal.identity.endpoints = vec!["ep_old_tcp".into(), "ep_old_http".into()];
        let s = &h.m.inner.store;
        let (old_namespace, conflict_namespace) = ("old_namespace", "conflict");
        let created_at = Utc::now();
        persist(s, &journal);
        s.put_durable(
            STOPPED_MOVE_ADDRESS_HOLDS,
            &journal.identity.machine,
            &serde_json::json!({
                "format": "v1",
                "identity": journal.identity,
                "daemon": journal.daemon,
                "disposition": "published",
                "subnet": {"index": 0, "cidr": h.m.inner.range.subnet(0).unwrap().cidr(), "created_at": created_at},
                "endpoints": [
                    {"id": "ep_old_tcp", "created_at": created_at, "guest_port": 80,
                     "delivery": {"tcp": "127.0.0.1:20000"}},
                    {"id": "ep_old_http", "created_at": created_at, "guest_port": 80,
                     "delivery": {"http": "old.example.test"}}
                ],
            }),
        )
        .unwrap();
        assert!(MoveReaders::load(s, &h.m.inner.host_id)
            .unwrap()
            .check_address_range(&Range::parse("10.99.0.0/22").unwrap())
            .is_err());
        let mut old = EndpointRec {
            id: "ep_old_tcp".into(),
            machine_id: journal.identity.machine.clone(),
            namespace: old_namespace.into(),
            port: 80,
            protocol: "tcp".into(),
            host_port: Some(20000),
            host: String::new(),
            created_at,
        };
        s.put_durable("endpoints", &old.id, &old).unwrap();
        h.m.load_records(true).unwrap();
        assert!(h.m.endpoint(&old.id).is_none());
        s.delete_durable("endpoints", &old.id).unwrap();

        old.id = "ep_replacement".into();
        old.machine_id = "m_replacement".into();
        old.namespace = conflict_namespace.into();
        s.put_durable("endpoints", &old.id, &old).unwrap();
        assert!(h.m.load_records(true).is_err());
        assert!(s
            .get::<EndpointRec>("endpoints", &old.id)
            .unwrap()
            .is_some());
        s.delete_durable("endpoints", &old.id).unwrap();

        let conflicting_subnet = NamespaceRec {
            id: conflict_namespace.into(),
            subnet_index: 0,
            created_at,
            quota: api::Quota::default(),
            quota_version: 1,
        };
        s.put_durable(
            crate::store::NAMESPACES,
            conflict_namespace,
            &conflicting_subnet,
        )
        .unwrap();
        assert!(h.m.load_records(true).is_err());
        s.delete_durable(crate::store::NAMESPACES, conflict_namespace)
            .unwrap();
        h.m.inner.endpoints.lock().unwrap().clear();
        h.m.load_backing_at_start().await.unwrap();
        h.m.recover_and_sweep_at_start().await.unwrap();

        let observer = h.m.create_made(h.request("observer")).await.unwrap();
        assert_eq!(
            h.m.create_endpoint(
                &observer.id,
                api::CreateEndpointRequest {
                    port: 80,
                    protocol: "tcp".into(),
                    host: String::new()
                },
            )
            .unwrap()
            .host_port,
            Some(20001)
        );
        assert!(h
            .m
            .create_endpoint(
                &observer.id,
                api::CreateEndpointRequest {
                    port: 80,
                    protocol: "http".into(),
                    host: "old".into()
                },
            )
            .is_err());
        assert!(h
            .m
            .create_endpoint(
                &observer.id,
                api::CreateEndpointRequest {
                    port: 80,
                    protocol: "http".into(),
                    host: "unrelated".into()
                },
            )
            .is_ok());
        let namespaces = h.m.inner.namespaces.lock().unwrap();
        assert_eq!(h.m.free_namespace_subnet(&namespaces).unwrap(), 2);
        assert_eq!(h.m.stopped_move_custody_report(), Some(true));
    }

    #[tokio::test]
    async fn missing_source_address_evidence_refuses_only_new_allocations() {
        for phase in [HostPhase::SourceFenced, HostPhase::SourceRetired] {
            let h = harness_config(|cfg| {
                cfg.ingress.tcp_ports = "20000-20002".into();
                cfg.ingress.http = "127.0.0.1:8080".into();
            })
            .await;
            h.ready().await;
            let observer = h.m.create_made(h.request("observer")).await.unwrap();
            let endpoint = |port, protocol: &str| api::CreateEndpointRequest {
                port,
                protocol: protocol.into(),
                host: String::new(),
            };
            let ordinary =
                h.m.create_endpoint(&observer.id, endpoint(80, "tcp"))
                    .unwrap();
            let old_subnet = {
                let namespaces = h.m.inner.namespaces.lock().unwrap();
                h.m.free_namespace_subnet(&namespaces).unwrap()
            };
            let mut journal = custody(phase, &record());
            journal.identity.namespace = "old_namespace".into();
            persist(&h.m.inner.store, &journal);
            h.m.load_records(true).unwrap();

            assert!(h.m.get(&observer.id).is_ok());
            assert_eq!(
                h.m.create_endpoint(&observer.id, endpoint(80, "tcp"))
                    .unwrap()
                    .id,
                ordinary.id
            );
            for protocol in ["tcp", "http"] {
                assert!(matches!(
                    h.m.create_endpoint(&observer.id, endpoint(81, protocol)),
                    Err(MError::MoveUnresolved)
                ));
            }
            let mut request = h.request("new-machine");
            request.namespace = "unrelated".into();
            let blocked = h.m.create_made(request).await;
            assert!(
                matches!(&blocked, Err(MError::MoveUnresolved)),
                "{blocked:?}"
            );
            let namespaces = h.m.inner.namespaces.lock().unwrap();
            assert!(matches!(
                h.m.free_namespace_subnet(&namespaces)
                    .unwrap_err()
                    .downcast_ref::<MError>(),
                Some(MError::MoveUnresolved)
            ));
            drop(namespaces);

            let store = &h.m.inner.store;
            store
                .put_durable(
                    crate::store::NAMESPACES,
                    &journal.identity.namespace,
                    &NamespaceRec {
                        id: journal.identity.namespace.clone(),
                        subnet_index: old_subnet,
                        created_at: Utc::now(),
                        quota: api::Quota::default(),
                        quota_version: 1,
                    },
                )
                .unwrap();
            let old = EndpointRec {
                id: journal.identity.endpoints[0].clone(),
                machine_id: journal.identity.machine.clone(),
                namespace: journal.identity.namespace.clone(),
                port: 80,
                protocol: "tcp".into(),
                host_port: Some(20001),
                host: String::new(),
                created_at: Utc::now(),
            };
            store.put_durable("endpoints", &old.id, &old).unwrap();
            h.m.load_records(true).unwrap();
            assert!(h.m.endpoint(&old.id).is_none());
            assert_eq!(
                h.m.create_endpoint(&observer.id, endpoint(81, "tcp"))
                    .unwrap()
                    .host_port,
                Some(20002)
            );
            let namespaces = h.m.inner.namespaces.lock().unwrap();
            assert!(h.m.free_namespace_subnet(&namespaces).unwrap() > old_subnet);
        }
    }

    #[tokio::test]
    async fn lost_committed_source_keeps_its_complete_address_manifest() {
        let h = harness("10.64.0.0/22", 4096).await;
        let mut record = custody(HostPhase::SourceFenced, &record());
        record.identity.endpoints.push("ep_old_http".into());
        let created_at = Utc::now();
        let store = &h.m.inner.store;
        let key = &record.identity.machine;
        let mut manifest = serde_json::json!({
            "format": "v1",
            "identity": record.identity,
            "daemon": record.daemon,
            "disposition": "lost",
            "subnet": {"index": 0, "cidr": h.m.inner.range.subnet(0).unwrap().cidr(), "created_at": created_at},
            "endpoints": [
                {"id": "ep_held", "created_at": created_at, "guest_port": 80,
                 "delivery": {"tcp": "127.0.0.1:20000"}},
                {"id": "ep_old_http", "created_at": created_at, "guest_port": 80,
                 "delivery": {"http": "old.example.test"}}
            ],
        });
        store
            .put_durable(STOPPED_MOVE_ADDRESS_HOLDS, key, &manifest)
            .unwrap();
        for phase in [HostPhase::SourceFenced, HostPhase::SourceRetired] {
            record.phase = phase;
            persist(store, &record);
            h.m.load_records(true).unwrap();
            let mut ports = Vec::new();
            h.m.stopped_move_tcp_ports(&mut ports);
            assert_eq!(ports, [20000]);
            assert!(h.m.stopped_move_http_label_held("old.example.test"));
            let namespaces = h.m.inner.namespaces.lock().unwrap();
            assert_eq!(h.m.free_namespace_subnet(&namespaces).unwrap(), 1);
        }
        manifest["subnet"] = serde_json::Value::Null;
        store
            .put_durable(STOPPED_MOVE_ADDRESS_HOLDS, key, &manifest)
            .unwrap();
        assert!(h.m.load_records(true).is_err());
    }

    #[tokio::test]
    async fn completed_target_and_aborted_source_load_as_ordinary_machines() {
        for phase in [HostPhase::TargetPublished, HostPhase::SourceAborted] {
            let h = harness("10.64.0.0/22", 4096).await;
            let mut machine = record();
            machine.state = state::STOPPED.into();
            machine.pid = 0;
            let s = &h.m.inner.store;
            persist(s, &custody(phase, &machine));
            s.put("machines", &machine.id, &machine).unwrap();
            h.m.load_backing_at_start().await.unwrap();
            assert!(!h.m.stopped_move_custody());
            assert_eq!(h.m.stopped_move_custody_report(), None);
            h.m.inner.started.lock().unwrap().at = Utc::now();
            assert_eq!(h.m.stopped_move_custody_report(), Some(false));
            assert_eq!(h.m.get(&machine.id).unwrap().state, state::STOPPED);
            assert!(h.m.check_move_listing(None).is_ok());
        }
    }

    #[tokio::test]
    async fn a_wrong_daemon_or_running_held_record_is_never_an_empty_journal() {
        let h = harness("10.64.0.0/22", 4096).await;
        let mut r = record();
        r.state = state::RUNNING.into();
        let mut held = custody(HostPhase::SourceFenced, &r);
        let s = &h.m.inner.store;
        held.daemon = "another_daemon".into();
        persist(s, &held);
        assert!(h.m.load_records(true).is_err());
        assert!(h.m.load_backing_at_start().await.is_err());
        held.daemon = "h_test".into();
        persist(s, &held);
        s.put("machines", &r.id, &r).unwrap();
        assert!(h.m.load_records(true).is_err());
        assert!(h.m.load_backing_at_start().await.is_err());
    }

    #[tokio::test]
    async fn a_finished_marker_still_refuses_an_older_handover_candidate() {
        use std::os::unix::fs::PermissionsExt;
        let h = harness("10.64.0.0/22", 4096).await;
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("candidate");
        std::fs::write(&exe, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
        let deadline = || tokio::time::Instant::now() + Duration::from_secs(5);
        assert!(h
            .m
            .check_stopped_move_candidate(&exe, deadline())
            .await
            .is_ok());
        let floor =
            h.m.inner
                .cfg
                .state_dir()
                .join("meta/required-stopped-move-reader");
        std::fs::create_dir_all(floor.parent().unwrap()).unwrap();
        std::fs::write(
            &floor,
            format!("{}\n", briqyard_api::move_reader::ROLLBACK_CAPABILITY),
        )
        .unwrap();
        assert!(h
            .m
            .check_stopped_move_candidate(&exe, deadline())
            .await
            .is_err());
        std::fs::remove_file(&floor).unwrap();
        persist(
            &h.m.inner.store,
            &custody(HostPhase::SourceRetired, &record()),
        );
        assert!(h
            .m
            .check_stopped_move_candidate(&exe, deadline())
            .await
            .is_err());
        std::fs::write(
            &exe,
            format!(
                "#!/bin/sh\n[ \"$1\" = stopped-move-capabilities ] && printf '%s\\n' '{}'\n",
                briqyard_api::move_reader::CAPABILITY
            ),
        )
        .unwrap();
        assert!(h
            .m
            .check_stopped_move_candidate(&exe, deadline())
            .await
            .is_err());
        std::fs::write(
            &exe,
            format!(
                "#!/bin/sh\n[ \"$1\" = stopped-move-rollback-capability ] && printf '%s\\n' '{}'\n",
                briqyard_api::move_reader::ROLLBACK_CAPABILITY
            ),
        )
        .unwrap();
        assert!(h
            .m
            .check_stopped_move_candidate(&exe, deadline())
            .await
            .is_ok());
    }
}
