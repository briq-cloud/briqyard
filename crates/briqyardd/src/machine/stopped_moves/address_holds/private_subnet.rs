use super::*;
use crate::store::NAMESPACES;

impl AddressHold {
    pub(super) fn held_subnet(&self) -> Option<&SubnetHold> {
        self.subnet
            .as_ref()
            .filter(|_| self.private_subnet_receipt.is_none())
    }

    pub(super) fn check_private_subnet_abort(&self, host: &HostMove) -> Result<()> {
        if let Some(claim) = &self.private_subnet_abort {
            anyhow::ensure!(
                self.disposition == FleetPhase::Aborted
                    && self.subnet.is_some()
                    && (self.endpoints.is_empty()
                        || self
                            .private_tcp_abort
                            .as_ref()
                            .is_some_and(|tcp| { tcp.endpoints.len() == self.endpoints.len() }))
                    && self.tcp_publisher_policy_sha256.is_none()
                    && claim.fleet.phase == FleetPhase::Aborted
                    && claim.fleet.identity == self.identity
                    && claim.daemon == self.daemon
                    && claim.reservations_sha256 == self.reservations_sha256()?,
                "private subnet abort conflicts with stopped-move reservations"
            );
        }
        if let Some(receipt) = &self.private_subnet_receipt {
            anyhow::ensure!(
                self.private_subnet_abort.as_ref() == Some(&receipt.claim)
                    && &receipt.host == host
                    && self.private_subnet_endpoints_settled(),
                "private subnet receipt conflicts with stopped-move custody"
            );
        }
        Ok(())
    }

    fn private_subnet_endpoints_settled(&self) -> bool {
        self.endpoints
            .iter()
            .all(|endpoint| self.released_private_tcp(&endpoint.id))
    }
}

impl Manager {
    pub async fn confirm_private_subnet_abort(
        &self,
        claim: ConfirmPrivateSubnetAbort,
    ) -> Result<PrivateSubnetAbortReceipt, MError> {
        if claim.daemon != self.inner.host_id
            || claim.fleet.phase != FleetPhase::Aborted
            || !claim.fleet.identity.valid()
        {
            return Err(invalid("invalid private stopped-move subnet abort claim"));
        }
        let _transition = self.inner.namespace_lifecycle.write().await;
        if self.recovery_fault().is_some() || self.started().at == api::DaemonStart::default().at {
            return Err(MError::MoveUnresolved);
        }
        let store = &self.inner.store;
        let mut moves = MoveReaders::load(store, &self.inner.host_id)?;
        let id = &claim.fleet.identity;
        let host = moves
            .records
            .get(&id.machine)
            .filter(|r| r.phase == HostPhase::TargetAborted && r.identity == *id)
            .ok_or(MError::MoveUnresolved)?;
        let hold = moves
            .address_holds
            .records
            .get_mut(&id.machine)
            .filter(|h| h.private_subnet_abort.as_ref() == Some(&claim))
            .ok_or(MError::MoveUnresolved)?;
        if let Some(receipt) = &hold.private_subnet_receipt {
            let receipt = receipt.clone();
            *self.inner.stopped_moves.lock().unwrap() = moves;
            return Ok(receipt);
        }
        if !hold.private_subnet_endpoints_settled() {
            return Err(MError::MoveUnresolved);
        }
        let subnet = hold.subnet.as_ref().ok_or(MError::MoveUnresolved)?;
        if self.inner.range.subnet(subnet.index)?.cidr() != subnet.cidr {
            return Err(MError::MoveUnresolved);
        }
        self.check_private_subnet_absent(id, subnet.index).await?;

        let receipt = PrivateSubnetAbortReceipt {
            claim,
            host: host.clone(),
        };
        let id = &receipt.host.identity;
        let fence = self.inner.execution_fence.lock().unwrap();
        fence.ensure_never_tracked(&id.namespace)?;
        for kind in [
            RECORDS,
            STOPPED_MOVE_ADDRESS_HOLDS,
            NAMESPACES,
            "machines",
            "endpoints",
        ] {
            store.sync_dir(kind)?;
        }

        hold.private_subnet_receipt = Some(receipt.clone());
        let next = MoveReaders::from_records(
            moves.records,
            moves.address_holds.records,
            &self.inner.host_id,
        )?;
        store.put_durable(
            STOPPED_MOVE_ADDRESS_HOLDS,
            &id.machine,
            &next.address_holds.records[&id.machine],
        )?;
        *self.inner.stopped_moves.lock().unwrap() = next;
        drop(fence);
        Ok(receipt)
    }

    async fn check_private_subnet_absent(
        &self,
        id: &MoveIdentity,
        index: u32,
    ) -> Result<(), MError> {
        let store = &self.inner.store;
        self.refuse_unresolved_rename(&id.namespace)?;
        let machine_conflicts = |r: &Record| {
            r.id == id.machine || r.namespace == id.namespace || r.subnet_index == index
        };
        let namespace_conflicts =
            |r: &NamespaceRec| r.id == id.namespace || r.subnet_index == index;
        let live_namespace = self
            .inner
            .namespaces
            .lock()
            .unwrap()
            .values()
            .any(|n| namespace_conflicts(&n.rec));
        let live_machine = self
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .any(|m| machine_conflicts(&m.rec.lock().unwrap()));
        let namespace_reserved = self
            .inner
            .namespace_reserved
            .lock()
            .unwrap()
            .iter()
            .any(|(name, subnet)| name == &id.namespace || *subnet == index);
        let launch_reserved = self
            .inner
            .launch_holds
            .lock()
            .unwrap()
            .values()
            .any(|r| r.namespace == id.namespace || r.subnet_index == index);
        if live_namespace
            || live_machine
            || namespace_reserved
            || launch_reserved
            || self.assignment_targets().iter().any(machine_conflicts)
            || store
                .list::<NamespaceRec>(NAMESPACES)?
                .iter()
                .any(namespace_conflicts)
            || store
                .list::<Record>("machines")?
                .iter()
                .any(machine_conflicts)
            || store
                .list::<EndpointRec>("endpoints")?
                .iter()
                .any(|e| e.namespace == id.namespace || id.endpoints.contains(&e.id))
            || self.inner.zfs.exists(&format!("m/{}", id.machine)).await?
            || self
                .inner
                .zfs
                .exists(&format!("moves/target/{}", id.operation))
                .await?
            || !self.inner.net.bridge_absent(index).await?
        {
            return Err(MError::MoveUnresolved);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::tests::{harness, Harness};
    use briqyard_api::move_reader::FleetMove;
    use std::sync::atomic::Ordering::Relaxed;

    async fn fixture() -> (Harness, HostMove, AddressHold, ConfirmPrivateSubnetAbort) {
        let h = harness("10.64.0.0/22", 4096).await;
        let host = HostMove {
            format: Format::V1,
            identity: MoveIdentity {
                operation: "mv_1".into(),
                machine: "m_1".into(),
                namespace: "private_target".into(),
                stopped_version: 9,
                source: "h_1".into(),
                target: "h_2".into(),
                endpoints: vec!["ep_1".into()],
            },
            daemon: h.m.inner.host_id.clone(),
            phase: HostPhase::TargetAborted,
            cleanup_parent_guid: None,
        };
        let hold: AddressHold = serde_json::from_value(serde_json::json!({
            "format": "v1",
            "identity": host.identity,
            "daemon": host.daemon,
            "disposition": "aborted",
            "subnet": {"index": 0, "cidr": h.m.inner.range.subnet(0).unwrap().cidr(), "created_at": Utc::now()},
            "endpoints": [],
            "never_reserved": host.identity.endpoints,
        }))
        .unwrap();
        let claim = ConfirmPrivateSubnetAbort {
            fleet: FleetMove {
                format: Format::V1,
                identity: host.identity.clone(),
                phase: FleetPhase::Aborted,
            },
            daemon: host.daemon.clone(),
            reservations_sha256: hold.reservations_sha256().unwrap(),
        };
        h.m.inner
            .store
            .put_durable(RECORDS, &host.identity.machine, &host)
            .unwrap();
        h.m.inner.started.lock().unwrap().at = Utc::now();
        (h, host, hold, claim)
    }

    fn install(h: &Harness, hold: &AddressHold) {
        h.m.inner
            .store
            .put_durable(STOPPED_MOVE_ADDRESS_HOLDS, &hold.identity.machine, hold)
            .unwrap();
        h.m.load_records(true).unwrap();
        assert_eq!(next_subnet(h), 1);
    }

    fn next_subnet(h: &Harness) -> u32 {
        h.m.free_namespace_subnet(&h.m.inner.namespaces.lock().unwrap())
            .unwrap()
    }

    #[tokio::test]
    async fn private_provenance_and_exact_abort_are_required() {
        let (h, host, mut hold, claim) = fixture().await;
        install(&h, &hold);
        assert!(h
            .m
            .confirm_private_subnet_abort(claim.clone())
            .await
            .is_err());

        hold.private_subnet_abort = Some(claim.clone());
        install(&h, &hold);
        let mut wrong = claim.clone();
        wrong.fleet.identity.stopped_version += 1;
        assert!(h.m.confirm_private_subnet_abort(wrong).await.is_err());
        let mut wrong = claim.clone();
        wrong.reservations_sha256 = "a".repeat(64);
        assert!(h.m.confirm_private_subnet_abort(wrong).await.is_err());
        let mut wrong = claim.clone();
        wrong.fleet.phase = FleetPhase::Routed;
        assert!(h.m.confirm_private_subnet_abort(wrong).await.is_err());

        let mut held_endpoint = hold;
        held_endpoint.never_reserved.clear();
        held_endpoint.endpoints.push(EndpointHold {
            id: "ep_1".into(),
            created_at: Utc::now(),
            guest_port: std::num::NonZeroU16::new(80).unwrap(),
            delivery: Delivery::Tcp("127.0.0.1:20000".parse().unwrap()),
        });
        held_endpoint
            .private_subnet_abort
            .as_mut()
            .unwrap()
            .reservations_sha256 = held_endpoint.reservations_sha256().unwrap();
        assert!(AddressHolds::load(
            BTreeMap::from([(host.identity.machine.clone(), held_endpoint)]),
            &BTreeMap::from([(host.identity.machine.clone(), host.clone())]),
        )
        .is_err());

        assert_eq!(next_subnet(&h), 1);
        assert_eq!(
            h.m.confirm_private_subnet_abort(claim).await.unwrap().host,
            host
        );
        assert_eq!(next_subnet(&h), 0);
    }

    #[tokio::test]
    async fn occupied_or_unverified_private_subnet_stays_reserved() {
        let (h, host, mut hold, claim) = fixture().await;
        hold.private_subnet_abort = Some(claim.clone());
        install(&h, &hold);
        h.set_bridge_present(0, true);
        assert!(h
            .m
            .confirm_private_subnet_abort(claim.clone())
            .await
            .is_err());
        assert!(!h.m.inner.net.bridge_absent(0).await.unwrap());
        h.set_bridge_present(0, false);
        h.fail_bridge_inventory(true);
        assert!(h
            .m
            .confirm_private_subnet_abort(claim.clone())
            .await
            .is_err());
        h.fail_bridge_inventory(false);

        let root = "moves/target/mv_1/root";
        h.pool.zfs.create(root, 1 << 20).await.unwrap();
        assert!(h
            .m
            .confirm_private_subnet_abort(claim.clone())
            .await
            .is_err());
        assert!(h.pool.zfs.exists(root).await.unwrap());
        h.pool.zfs.destroy("moves/target/mv_1").await.unwrap();

        let pending = &h.m.inner.namespace_reserved;
        pending.lock().unwrap().insert("other".into(), 0);
        assert!(h
            .m
            .confirm_private_subnet_abort(claim.clone())
            .await
            .is_err());
        pending.lock().unwrap().remove("other");

        let store = &h.m.inner.store;
        let names = [host.identity.namespace];
        let now = Utc::now().timestamp_millis() as u64;
        let ticket =
            h.m.inner
                .execution_fence
                .lock()
                .unwrap()
                .begin_mutation(store, &names, execution_fence::MutationMode::Broaden, now)
                .unwrap();
        assert!(h
            .m
            .confirm_private_subnet_abort(claim.clone())
            .await
            .is_err());
        {
            let mut fence = h.m.inner.execution_fence.lock().unwrap();
            fence.finish_mutation(store, &ticket).unwrap();
            fence.snapshot(store, &names, now).unwrap();
        }
        assert!(h.m.confirm_private_subnet_abort(claim).await.is_err());
        assert!(h
            .host_calls()
            .iter()
            .all(|call| !call.starts_with("delete_bridge")));
        assert_eq!(next_subnet(&h), 1);
    }

    #[tokio::test]
    async fn subnet_receipt_needs_sync_and_replay_never_touches_the_next_holder() {
        let (h, host, mut hold, claim) = fixture().await;
        hold.private_subnet_abort = Some(claim.clone());
        install(&h, &hold);
        let s = &h.m.inner.store;
        s.fail_sync_after.store(5, Relaxed);
        s.fail_next_sync.store(true, Relaxed);
        assert!(h
            .m
            .confirm_private_subnet_abort(claim.clone())
            .await
            .is_err());
        assert!(s
            .get::<AddressHold>(STOPPED_MOVE_ADDRESS_HOLDS, &host.identity.machine)
            .unwrap()
            .unwrap()
            .private_subnet_receipt
            .is_some());
        assert_eq!(next_subnet(&h), 1);
        s.fail_next_sync.store(true, Relaxed);
        assert!(h.m.load_records(true).is_err());
        assert_eq!(next_subnet(&h), 1);

        h.m.load_records(true).unwrap();
        assert_eq!(next_subnet(&h), 0);
        let sentinel = NamespaceRec {
            id: "next_holder".into(),
            subnet_index: 0,
            created_at: Utc::now(),
            quota: api::Quota::default(),
            quota_version: 1,
        };
        s.put_durable(NAMESPACES, &sentinel.id, &sentinel).unwrap();
        h.set_bridge_present(0, true);
        h.m.load_records(true).unwrap();
        h.pool.calls();
        h.host_calls();
        for _ in 0..2 {
            let receipt =
                h.m.confirm_private_subnet_abort(claim.clone())
                    .await
                    .unwrap();
            assert_eq!(receipt.host, host);
            assert_eq!(receipt.claim, claim);
        }
        assert!(h.pool.calls().is_empty());
        assert!(h.host_calls().is_empty());
        assert!(!h.m.inner.net.bridge_absent(0).await.unwrap());
        assert_eq!(h.m.namespace_of("next_holder").unwrap().rec.subnet_index, 0);
        assert!(matches!(
            h.m.check_move_namespace(&host.identity.namespace),
            Err(MError::MoveUnresolved)
        ));
        assert_eq!(h.m.stopped_move_custody_report(), Some(true));
    }
}
