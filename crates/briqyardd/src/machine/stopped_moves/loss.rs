use super::*;
use briqyard_api::move_reader::{Format, MoveIdentity, SettlePeerLoss, Survivor};

fn conflict() -> MError {
    MError::Conflict("stopped-move survivor evidence does not match the loss claim".into())
}

impl Manager {
    pub async fn settle_move_peer_loss(&self, claim: SettlePeerLoss) -> Result<HostMove, MError> {
        let role = claim
            .survivor()
            .ok_or_else(|| invalid("invalid stopped-move loss claim"))?;
        if claim.daemon != self.inner.host_id {
            return Err(conflict());
        }
        if self.recovery_fault().is_some() || self.started().at == api::DaemonStart::default().at {
            return Err(MError::MoveUnresolved);
        }

        let _io_turn = self.stopped_move_turn(&claim.identity.machine)?;
        let _transition = self.inner.namespace_lifecycle.write().await;
        let store = &self.inner.store;
        let mut moves = MoveReaders::load(store, &self.inner.host_id)?;
        let id = &claim.identity.machine;
        let before = moves.records.get(id).cloned();
        if before
            .as_ref()
            .is_some_and(|r| r.identity != claim.identity)
        {
            return Err(conflict());
        }
        let mut after = before.clone().unwrap_or_else(|| HostMove {
            format: Format::V1,
            identity: claim.identity.clone(),
            daemon: claim.daemon.clone(),
            phase: HostPhase::SourceHeld,
            cleanup_parent_guid: None,
        });
        let phase = before.as_ref().map(|r| r.phase);
        if role == Survivor::Source
            && !matches!(
                phase,
                Some(HostPhase::SourceFenced | HostPhase::SourceRetired)
            )
            && !claim.allows_receipt(HostPhase::SourceAborted)
        {
            return Err(conflict());
        }
        let mut source_to_publish = None;
        let ordinary = self.inner.machines.lock().unwrap().get(id).cloned();
        let _ordinary_turn = match (role, phase, &ordinary) {
            (Survivor::Source, None, Some(entry)) => Some(entry.lock_once_stopped(true).await),
            _ => None,
        };
        match (role, phase) {
            (Survivor::Source, Some(HostPhase::SourceFenced | HostPhase::SourceRetired))
            | (
                Survivor::Target,
                Some(
                    HostPhase::TargetPublished
                    | HostPhase::TargetAborted
                    | HostPhase::TargetAbandoned,
                ),
            ) => {}
            (Survivor::Source, Some(HostPhase::SourceHeld | HostPhase::SourceAborted))
                if ordinary.is_none() =>
            {
                source_to_publish = Some(self.prepare_aborted_source(&claim.identity).await?);
                after.phase = HostPhase::SourceAborted;
            }
            (Survivor::Source, Some(HostPhase::SourceAborted)) => {}
            (Survivor::Source, None) => {
                let ordinary = ordinary.as_ref().ok_or_else(conflict)?;
                let record = ordinary.snapshot();
                let current = self
                    .inner
                    .machines
                    .lock()
                    .unwrap()
                    .get(id)
                    .is_some_and(|current| Arc::ptr_eq(current, ordinary));
                if record.namespace != claim.identity.namespace
                    || record.version != claim.identity.stopped_version
                    || record.state != state::STOPPED
                    || record.pid != 0
                    || record.role.is_some()
                    || record.launch_identity.is_some()
                    || record.assigned_run.is_some()
                    || !current
                    || !self.inner.zfs.exists(&record.root_dataset()).await?
                    || (record.volume.is_some()
                        && !self.inner.zfs.exists(&record.data_dataset()).await?)
                {
                    return Err(conflict());
                }
                self.verify_source_endpoints(&claim.identity)?;
                after.phase = HostPhase::SourceAborted;
            }
            (Survivor::Target, Some(HostPhase::TargetStaged | HostPhase::TargetPublishing))
                if ordinary.is_none() =>
            {
                after.phase = HostPhase::TargetAbandoned;
            }
            (Survivor::Target, None) => {
                if ordinary.is_some()
                    || self.namespace_of(&claim.identity.namespace).is_some()
                    || self.inner.zfs.exists(&format!("m/{id}")).await?
                    || self
                        .inner
                        .zfs
                        .exists(&format!("moves/target/{}", claim.identity.operation))
                        .await?
                {
                    return Err(conflict());
                }
                after.phase = HostPhase::TargetAbandoned;
            }
            _ => return Err(conflict()),
        }

        if !claim.allows_receipt(after.phase) {
            return Err(conflict());
        }
        if before.as_ref() != Some(&after) {
            moves.records.insert(id.clone(), after.clone());
            moves = MoveReaders::from_records(
                moves.records,
                moves.address_holds.records,
                &self.inner.host_id,
            )?;
            moves.check_at_load(&store.list("machines")?, &store.list("endpoints")?)?;
            if let Err(error) = store.put_durable(RECORDS, id, &after) {
                if role == Survivor::Target {
                    *self.inner.stopped_moves.lock().unwrap() = moves;
                }
                return Err(error.into());
            }
        } else {
            store.sync_dir(RECORDS)?;
        }
        {
            let mut machines = self.inner.machines.lock().unwrap();
            let mut view = self.inner.stopped_moves.lock().unwrap();
            if after.phase == HostPhase::TargetAbandoned {
                self.inner.stopped_move_compute.lock().unwrap().remove(id);
            }
            if let Some((_, ref record)) = source_to_publish {
                machines.insert(
                    id.clone(),
                    Entry::new(record.clone(), self.inner.events.clone()),
                );
            }
            *view = moves;
        }
        if let Some((namespace, _)) = source_to_publish {
            self.refresh_dns(&namespace);
            for endpoint in &claim.identity.endpoints {
                if let Some(record) = self.endpoint(endpoint) {
                    let _ = self.inner.endpoint_events.send((record, true));
                }
            }
        }
        Ok(after)
    }

    pub(super) async fn prepare_aborted_source(
        &self,
        identity: &MoveIdentity,
    ) -> Result<(Namespace, Record), MError> {
        let store = &self.inner.store;
        let mut record = store
            .get::<Record>("machines", &identity.machine)?
            .ok_or_else(conflict)?;
        if record.id != identity.machine
            || record.namespace != identity.namespace
            || record.version != identity.stopped_version
            || record.state != state::STOPPED
            || record.pid != 0
            || record.role.is_some()
            || record.launch_identity.is_some()
            || record.assigned_run.is_some()
            || !self.inner.zfs.exists(&record.root_dataset()).await?
            || (record.volume.is_some() && !self.inner.zfs.exists(&record.data_dataset()).await?)
        {
            return Err(conflict());
        }
        self.verify_source_endpoints(identity)?;
        let namespace = self
            .namespace_of(&identity.namespace)
            .ok_or_else(conflict)?;
        self.plumb_namespace(&namespace).await?;
        record.migrate();
        Ok((namespace, record))
    }

    fn verify_source_endpoints(&self, identity: &MoveIdentity) -> Result<(), MError> {
        let endpoints = self.inner.endpoints.lock().unwrap();
        if endpoints
            .values()
            .filter(|e| e.machine_id == identity.machine)
            .count()
            != identity.endpoints.len()
            || identity.endpoints.iter().any(|id| {
                !endpoints.get(id).is_some_and(|e| {
                    e.machine_id == identity.machine && e.namespace == identity.namespace
                })
            })
        {
            return Err(conflict());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::tests::{harness, record};

    fn claim(r: &Record, lost_host: &str) -> SettlePeerLoss {
        SettlePeerLoss {
            identity: MoveIdentity {
                operation: "mv_loss".into(),
                machine: r.id.clone(),
                namespace: r.namespace.clone(),
                stopped_version: r.version,
                source: "h_source".into(),
                target: "h_target".into(),
                endpoints: Vec::new(),
            },
            daemon: "h_test".into(),
            lost_host: lost_host.into(),
            fleet_phase: briqyard_api::move_reader::FleetPhase::Preparing,
        }
    }

    fn stopped() -> Record {
        let mut r = record();
        r.state = state::STOPPED.into();
        r.pid = 0;
        r
    }

    fn seed(m: &Manager, claim: &SettlePeerLoss, phase: HostPhase) -> HostMove {
        let record = HostMove {
            format: Format::V1,
            identity: claim.identity.clone(),
            daemon: claim.daemon.clone(),
            phase,
            cleanup_parent_guid: None,
        };
        m.inner
            .store
            .put_durable(RECORDS, &record.identity.machine, &record)
            .unwrap();
        record
    }

    #[tokio::test]
    async fn a_surviving_source_can_abort_its_exact_held_generation() {
        let h = harness("10.64.0.0/22", 4096).await;
        let record = stopped();
        let namespace = h.namespace(&record.namespace);
        h.m.inner.dns.assume_listening(namespace.subnet.gateway());
        h.m.inner
            .store
            .put(crate::store::NAMESPACES, &record.namespace, &namespace.rec)
            .unwrap();
        h.m.inner
            .store
            .put("machines", &record.id, &record)
            .unwrap();
        h.pool
            .zfs
            .create(&record.root_dataset(), 1 << 20)
            .await
            .unwrap();
        let claim = claim(&record, "h_target");
        seed(&h.m, &claim, HostPhase::SourceHeld);
        h.m.load_backing_at_start().await.unwrap();
        h.m.recover_and_sweep_at_start().await.unwrap();
        h.m.inner.started.lock().unwrap().at = Utc::now();
        assert!(matches!(h.m.get(&record.id), Err(MError::MoveUnresolved)));

        let mut stale = claim.clone();
        stale.identity.stopped_version += 1;
        assert!(matches!(
            h.m.settle_move_peer_loss(stale).await,
            Err(MError::Conflict(_))
        ));
        assert!(matches!(
            h.m.settle_move_peer_loss(claim.clone()).await,
            Err(MError::Conflict(_))
        ));
        assert!(matches!(h.m.get(&record.id), Err(MError::MoveUnresolved)));
        h.pool
            .zfs
            .create(&record.data_dataset(), 1 << 20)
            .await
            .unwrap();
        let mut routed = claim.clone();
        routed.fleet_phase = briqyard_api::move_reader::FleetPhase::Routed;
        assert!(matches!(
            h.m.settle_move_peer_loss(routed).await,
            Err(MError::Conflict(_))
        ));
        assert!(matches!(h.m.get(&record.id), Err(MError::MoveUnresolved)));
        assert_eq!(
            h.m.inner
                .store
                .get::<HostMove>(RECORDS, &record.id)
                .unwrap()
                .unwrap()
                .phase,
            HostPhase::SourceHeld
        );
        let receipt = h.m.settle_move_peer_loss(claim.clone()).await.unwrap();
        assert_eq!(receipt.phase, HostPhase::SourceAborted);
        assert_eq!(h.m.get(&record.id).unwrap().state, state::STOPPED);
        assert!(h.pool.zfs.exists(&record.root_dataset()).await.unwrap());
        assert_eq!(h.m.settle_move_peer_loss(claim).await.unwrap(), receipt);
        assert_eq!(
            h.m.inner
                .store
                .get::<HostMove>(RECORDS, &record.id)
                .unwrap(),
            Some(receipt)
        );
    }

    #[tokio::test]
    async fn an_ordinary_surviving_source_must_match_the_exact_stopped_generation() {
        for newer in [false, true] {
            let h = harness("10.64.0.0/22", 4096).await;
            let mut record = stopped();
            let claim = claim(&record, "h_target");
            record.version += u64::from(newer);
            let store = &h.m.inner.store;
            store.put("machines", &record.id, &record).unwrap();
            for dataset in [record.root_dataset(), record.data_dataset()] {
                h.pool.zfs.create(&dataset, 1 << 20).await.unwrap();
            }
            h.m.inner.machines.lock().unwrap().insert(
                record.id.clone(),
                Entry::new(record.clone(), h.m.inner.events.clone()),
            );
            h.m.inner.started.lock().unwrap().at = Utc::now();
            let result = h.m.settle_move_peer_loss(claim).await;
            if newer {
                assert!(matches!(result, Err(MError::Conflict(_))));
                assert!(store
                    .get::<HostMove>(RECORDS, &record.id)
                    .unwrap()
                    .is_none());
            } else {
                assert_eq!(result.unwrap().phase, HostPhase::SourceAborted);
            }
            assert_eq!(
                store
                    .get::<Record>("machines", &record.id)
                    .unwrap()
                    .unwrap()
                    .version,
                record.version
            );
        }
    }

    #[tokio::test]
    async fn no_loss_claim_reverses_a_commit_or_a_publication() {
        let record = stopped();
        for (lost_host, phase) in [
            ("h_target", HostPhase::SourceFenced),
            ("h_source", HostPhase::TargetPublished),
        ] {
            let h = harness("10.64.0.0/22", 4096).await;
            let claim = claim(&record, lost_host);
            let before = seed(&h.m, &claim, phase);
            h.m.load_backing_at_start().await.unwrap();
            h.m.recover_and_sweep_at_start().await.unwrap();
            h.m.inner.started.lock().unwrap().at = Utc::now();
            assert_eq!(h.m.settle_move_peer_loss(claim).await.unwrap(), before);
            assert_eq!(
                h.m.inner
                    .store
                    .get::<HostMove>(RECORDS, &record.id)
                    .unwrap(),
                Some(before)
            );
            assert!(h.m.get(&record.id).is_err());
        }
    }

    #[tokio::test]
    async fn target_abandonment_is_durable_even_without_a_stage() {
        let record = stopped();
        for has_stage in [false, true] {
            let h = harness("10.64.0.0/22", 4096).await;
            let claim = claim(&record, "h_source");
            if has_stage {
                seed(&h.m, &claim, HostPhase::TargetPublishing);
                h.pool
                    .zfs
                    .create(&record.root_dataset(), 1 << 20)
                    .await
                    .unwrap();
            }
            h.m.load_backing_at_start().await.unwrap();
            h.m.recover_and_sweep_at_start().await.unwrap();
            h.m.inner.started.lock().unwrap().at = Utc::now();
            let receipt = h.m.settle_move_peer_loss(claim.clone()).await.unwrap();
            assert_eq!(receipt.phase, HostPhase::TargetAbandoned);
            h.m.load_backing_at_start().await.unwrap();
            h.m.recover_and_sweep_at_start().await.unwrap();
            assert_eq!(h.m.settle_move_peer_loss(claim).await.unwrap(), receipt);
            assert!(matches!(h.m.get(&record.id), Err(MError::MoveUnresolved)));
            assert!(h.m.check_move_listing(None).is_ok());
            assert!(h.m.check_move_listing(Some(&record.namespace)).is_err());
            assert_eq!(h.m.stopped_move_custody_report(), Some(true));
            assert_eq!(
                h.pool.zfs.exists(&record.root_dataset()).await.unwrap(),
                has_stage
            );
        }
    }
}
