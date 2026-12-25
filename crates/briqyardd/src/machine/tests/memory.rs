//! Host memory is a physical reservation; namespace size remains guest memory.
use super::*;

#[tokio::test]
async fn stopped_start_and_disk_fork_refuse_before_reserving_a_run() {
    let h = harness("10.64.0.0/22", 512).await;
    h.ready().await;
    let source = h.m.create_made(h.request("source")).await.unwrap();
    let mut stopped_req = h.request("stopped");
    stopped_req.start = Some(false);
    let stopped = h.m.create_made(stopped_req).await.unwrap();
    let refused = |e: MError| {
        assert!(matches!(e, MError::HostMemoryRefused(_)), "{e:?}");
    };
    refused(h.m.start(&stopped.id, None).await.unwrap_err());
    assert_eq!(h.m.get(&stopped.id).unwrap().state, state::CREATED);
    assert!(h.m.inner.execution_fence.lock().unwrap().handover_ready());
    assert!(matches!(
        h.m.wake(&stopped.id, None).await,
        Err(MError::Capacity(_))
    ));
    assert_eq!(h.m.get(&stopped.id).unwrap().state, state::CREATED);
    assert!(h.m.inner.execution_fence.lock().unwrap().handover_ready());
    let mut fork = h.request("fork");
    fork.fork = Some(api::ForkSpec {
        machine_id: source.id.clone(),
        snapshot: None,
        policy_proof: None,
        consistency: None,
        copy: String::new(),
    });
    refused(h.m.create(fork.clone()).await.unwrap_err());
    assert_eq!(h.m.list(Some("t1"), &[]).len(), 2);
    assert_eq!(h.m.usage().0.memory_mb, 512);
    assert!(matches!(
        h.m.create(h.request("ordinary")).await,
        Err(MError::Capacity(_))
    ));
    h.m.stop(&source.id, Duration::from_secs(1), false, None)
        .await
        .unwrap();
    assert!(h.m.create_made(fork).await.is_ok());
}

#[tokio::test]
async fn host_and_namespace_memory_are_different_domains() {
    let h = harness("10.64.0.0/22", 512).await;
    h.ready().await;
    h.m.set_quota(
        "t1",
        api::Quota {
            memory_mb: Some(256),
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap();
    let machine = h.m.create_made(h.request("one")).await.unwrap();
    assert_eq!(machine.size.memory_mb, 256);
    assert_eq!(h.m.usage().0.memory_mb, 512);
    assert_eq!(h.m.quota("t1").await.unwrap().used.memory_mb, 256);
    assert!(matches!(
        h.m.create_made(h.request("two")).await,
        Err(MError::Quota(_))
    ));
    h.m.stop(&machine.id, Duration::from_secs(1), false, None)
        .await
        .unwrap();
    assert_eq!(h.m.usage().0.memory_mb, 0);
}

#[tokio::test]
async fn every_committing_record_reserves_overhead_once() {
    let h = harness("10.64.0.0/22", 4096).await;
    for (i, state) in [
        state::CREATING,
        state::STARTING,
        state::RUNNING,
        state::STOPPING,
    ]
    .into_iter()
    .enumerate()
    {
        let entry = h.add(&format!("m_{i}"), state, 256);
        entry.rec.lock().unwrap().start = true;
        assert_eq!(h.m.usage().0.memory_mb, (i as u32 + 1) * 512);
    }
    let stopped = h.add("m_stopped", state::STOPPED, 256);
    stopped.rec.lock().unwrap().suspended = true;
    let created = h.add("m_created", state::CREATING, 256);
    created.rec.lock().unwrap().start = false;
    assert_eq!(h.m.usage().0.memory_mb, 2048);
    assert_eq!(api::vmm_memory_mb(u32::MAX), None);
}

#[tokio::test]
async fn the_last_physical_slot_is_reserved_under_the_existing_lock() {
    let h = harness("10.64.0.0/22", 1024).await;
    let entries: Vec<_> = (0..8)
        .map(|i| h.add(&format!("m_{i}"), state::STOPPED, 256))
        .collect();
    let admitted = std::thread::scope(|scope| {
        let tasks: Vec<_> = entries
            .iter()
            .map(|e| scope.spawn(|| h.m.reserve(e, None).is_ok()))
            .collect();
        tasks
            .into_iter()
            .map(|task| usize::from(task.join().unwrap()))
            .sum::<usize>()
    });
    assert_eq!(admitted, 2);
    assert_eq!(h.m.usage().0.memory_mb, 1024);
}

#[tokio::test]
async fn positive_adoption_survives_policy_failure_and_keeps_its_charge() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.namespace("t1");
    let ours = h.add("m_ours", state::RUNNING, 256);
    let pid = h
        .host
        .left_running("m_ours", &h.m.inner.cfg.run_dir().join("m_ours"));
    ours.rec.lock().unwrap().pid = pid;
    *h.host.memory_policy.lock().unwrap() = Some(fc::MemoryProtection {
        charge_mb: 1024,
        degraded: Some("policy_write_denied"),
        contained: false,
    });
    h.m.recover().await.unwrap();
    h.m.resume_recovery_workers().await;
    assert_eq!(ours.snapshot().state, state::RUNNING);
    assert_eq!(ours.snapshot().pid, pid);
    assert!(ours.live.lock().unwrap().is_some());
    assert_eq!(h.m.usage().0.memory_mb, 1024);
    assert!(h
        .m
        .conditions()
        .iter()
        .any(|c| c.kind == "memory_protection" && c.status));
    // The charge is known (1024 MB, counted above), so admission goes on against it; the
    // condition above tells the operator. An unknown charge refuses all of it.
    assert!(h
        .m
        .memory_admission(&h.m.inner.machines.lock().unwrap())
        .is_ok());
    *ours.memory_protection.lock().unwrap() = Some(fc::MemoryProtection {
        charge_mb: u32::MAX,
        degraded: Some("process_identity_unverified"),
        contained: false,
    });
    assert!(matches!(
        h.m.create_made(h.request("refused")).await,
        Err(MError::Capacity(_))
    ));
    *ours.memory_protection.lock().unwrap() = Some(fc::MemoryProtection {
        charge_mb: 1024,
        degraded: Some("policy_write_denied"),
        contained: false,
    });
    assert!(!h
        .host
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|c| c.starts_with("kill ")));
    let condition = || {
        h.m.conditions()
            .into_iter()
            .find(|c| c.kind == "memory_protection")
            .unwrap()
    };
    let first = condition();
    assert_eq!(condition().since, first.since);
    // The live guest is managed normally; stopping it releases its physical reservation.
    h.m.stop("m_ours", Duration::from_secs(1), false, None)
        .await
        .unwrap();
    assert_eq!(h.m.usage().0.memory_mb, 0);
    assert!(!h
        .m
        .conditions()
        .iter()
        .any(|c| c.kind == "memory_protection" && c.status));
}

#[test]
fn only_the_runtime_record_role_selects_gateway_preference() {
    use briqyard_api::host_process::OomClass;
    let mut r = record();
    r.name = "gateway".into();
    r.metadata.insert("oom_score_adj".into(), "-1000".into());
    r.metadata.insert("role".into(), "gateway".into());
    assert_eq!(r.oom_class(), OomClass::Machine);
    r.role = Some(Role::Gateway);
    assert_eq!(r.oom_class(), OomClass::Gateway);
}
