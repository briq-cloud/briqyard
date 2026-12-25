use super::*;

#[tokio::test]
async fn rollback_reader_keeps_exact_backing_and_addresses_at_each_participant_cut() {
    for (phase, live_record, live_pair, stage_disks, visible) in [
        (HostPhase::SourceHeld, true, true, 0, false),
        (HostPhase::SourceFenced, true, true, 0, false),
        (HostPhase::SourceFenced, false, true, 0, false),
        (HostPhase::SourceFenced, false, false, 2, false),
        (HostPhase::TargetStaged, false, false, 0, false),
        (HostPhase::TargetStaged, false, false, 1, false),
        (HostPhase::TargetStaged, false, false, 2, false),
        (HostPhase::TargetPublishing, false, false, 2, false),
        (HostPhase::TargetPublishing, false, true, 0, false),
        (HostPhase::TargetPublishing, true, true, 0, false),
        (HostPhase::TargetPublished, true, true, 0, true),
        (HostPhase::SourceAborted, true, true, 0, true),
        (HostPhase::TargetAborted, false, false, 2, false),
    ] {
        let h = harness("10.64.0.0/22", 4096).await;
        let mut record = record();
        record.state = state::STOPPED.into();
        record.stopped_reason = stop::USER.into();
        let store = &h.m.inner.store;
        let ns = h.namespace(&record.namespace);
        record.subnet_index = ns.rec.subnet_index;
        let (port, _) = port_range(&h.m.inner.cfg.ingress.tcp_ports).unwrap();
        store
            .put(crate::store::NAMESPACES, &ns.rec.id, &ns.rec)
            .unwrap();
        store
            .put(
                "endpoints",
                "ep_held",
                &EndpointRec {
                    id: "ep_held".into(),
                    machine_id: record.id.clone(),
                    namespace: record.namespace.clone(),
                    port: 1234,
                    protocol: "tcp".into(),
                    host_port: Some(port),
                    host: String::new(),
                    created_at: Utc::now(),
                },
            )
            .unwrap();
        if live_record {
            store.put("machines", &record.id, &record).unwrap();
        }
        let zfs = &h.pool.zfs;
        let mut datasets = Vec::new();
        let role = if phase == HostPhase::SourceFenced {
            "source"
        } else {
            "target"
        };
        for disk in ["root", "data"].into_iter().take(stage_disks) {
            datasets.push(format!("moves/{role}/mv_1/{disk}"));
        }
        if live_pair {
            datasets.extend([record.root_dataset(), record.data_dataset()]);
        }
        for name in &datasets {
            zfs.create(name, 1 << 20).await.unwrap();
        }
        persist(store, &custody(phase, &record));
        h.m.load_backing_at_start().await.unwrap();
        h.m.recover_and_sweep_at_start().await.unwrap();
        assert_eq!(h.m.recovery_fault(), None, "{phase:?}");
        for name in &datasets {
            assert!(zfs.exists(name).await.unwrap(), "{phase:?}: {name}");
        }
        assert_eq!(h.m.get(&record.id).is_ok(), visible, "{phase:?}");
        assert_eq!(h.m.endpoint("ep_held").is_some(), visible, "{phase:?}");
        if !visible {
            assert!(
                matches!(
                    h.m.start(&record.id, None).await,
                    Err(MError::MoveUnresolved)
                ),
                "{phase:?}"
            );
        }
        assert!(h
            .m
            .inner
            .namespaces
            .lock()
            .unwrap()
            .values()
            .any(|n| n.rec.subnet_index == ns.rec.subnet_index));
        assert!(h
            .m
            .inner
            .endpoints
            .lock()
            .unwrap()
            .values()
            .any(|ep| ep.host_port == Some(port)));
    }
}
