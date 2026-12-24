use super::*;
use briqyard_api::move_reader::{HostMove, HostPhase};

mod loss;

pub(super) const RECORDS: &str = "stopped-moves";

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
}

impl MoveReaders {
    pub(super) fn has_custody(&self) -> bool {
        !self.records.is_empty()
    }

    pub(super) fn load(store: &Store, daemon: &str) -> Result<Self> {
        let mut budget = crate::store::InspectionBudget::new(
            tokio::time::Instant::now() + Duration::from_secs(5),
        );
        Self::from_records(store.inspect::<HostMove>(RECORDS, &mut budget)?, daemon)
    }

    fn from_records(records: BTreeMap<String, HostMove>, daemon: &str) -> Result<Self> {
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
        Ok(Self {
            records,
            namespaces: held_namespaces,
            endpoints: held_endpoints,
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
        for e in endpoints {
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
                    !self.endpoints.contains(&e.id),
                    "stopped move endpoint id belongs to another machine"
                );
            }
        }
        Ok(())
    }

    pub(super) fn keep_ids(&self) -> impl Iterator<Item = &String> {
        self.records.keys().filter(|id| self.hides_machine(id))
    }
}

impl Manager {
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

    pub(super) fn check_move_machine(&self, id: &str) -> Result<(), MError> {
        if self.inner.stopped_moves.lock().unwrap().hides_machine(id) {
            return Err(MError::MoveUnresolved);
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
    use crate::machine::tests::{harness, record};
    use briqyard_api::move_reader::{Format, MoveIdentity};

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
