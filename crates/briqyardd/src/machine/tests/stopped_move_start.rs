use super::*;
use crate::machine::egress::Attachment;
use crate::store::NAMESPACES;
use briqyard_api::move_reader::{Format, HostLossPredecessor, HostMove, HostPhase, MoveIdentity};
use briqyard_api::move_writer::{
    DestinationBootOutcome, DiskRole, Intent, Participant, TargetReady,
};
use std::num::NonZeroU64;

async fn source(memory_mb: u32, vcpus: u32) -> (Harness, Arc<Entry>, Arc<Entry>) {
    let h = harness_config(|cfg| {
        cfg.capacity.memory_mb = memory_mb;
        cfg.capacity.vcpus = vcpus;
    })
    .await;
    h.namespace("t1");
    let other = h.namespace("t2");
    let busy = h.add("m_busy", state::STOPPED, 512);
    {
        let mut record = busy.rec.lock().unwrap();
        record.namespace = other.rec.id;
        record.subnet_index = other.rec.subnet_index;
    }
    let e = h.add("m_source", state::STOPPED, 512);
    e.rec.lock().unwrap().version = 42;
    (h, e, busy)
}

#[tokio::test]
async fn stopped_move_refusal_uses_real_cpu_and_memory_admission_without_writes() {
    for (memory_mb, vcpus, expected) in [
        (768, 1000, "768 MB used of 768"),
        (4096, 1, "1000 CPU millis used of 1000, 1000 more asked"),
    ] {
        let (h, e, busy) = source(memory_mb, vcpus).await;
        {
            let mut record = e.rec.lock().unwrap();
            record.suspended = true;
            record.suspend_synced = true;
        }
        let before = serde_json::to_value(e.snapshot()).unwrap();
        let store = &h.m.inner.store;
        store.put_durable("machines", "m_source", &before).unwrap();
        assert!(h
            .m
            .stopped_move_start_refusal("m_source", 42)
            .unwrap()
            .is_none());
        h.m.reserve(&busy, None).unwrap();
        let refusal =
            h.m.stopped_move_start_refusal("m_source", 42)
                .unwrap()
                .unwrap();
        assert_eq!(refusal.version, 42);
        assert!(matches!(refusal.cause, MError::Capacity(message) if message == expected));
        assert_eq!(h.m.boot_queue(), 0);
        assert!(e.live.lock().unwrap().is_none());
        assert_eq!(serde_json::to_value(e.snapshot()).unwrap(), before);
        assert_eq!(store.get("machines", "m_source").unwrap(), Some(before));
        h.m.inner
            .execution_fence
            .lock()
            .unwrap()
            .ensure_never_tracked("t1")
            .unwrap();
    }
}

#[tokio::test]
async fn ordinary_capacity_refusal_leaves_no_unsettled_execution_mutation() {
    let (h, e, busy) = source(4096, 1).await;
    h.disks(&e).await;
    h.m.reserve(&busy, None).unwrap();

    assert!(matches!(
        h.m.start("m_source", Some(42)).await,
        Err(MError::Capacity(message)) if message == "1000 CPU millis used of 1000, 1000 more asked"
    ));
    h.m.inner
        .execution_fence
        .lock()
        .unwrap()
        .ensure_never_tracked("t1")
        .unwrap();
    assert!(h
        .m
        .stopped_move_start_refusal("m_source", 42)
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn stopped_move_refusal_excludes_other_errors_and_unsettled_sources() {
    let (h, e, busy) = source(768, 1000).await;
    h.m.reserve(&busy, None).unwrap();
    let attempt = || h.m.stopped_move_start_refusal("m_source", 42);
    assert!(matches!(
        h.m.stopped_move_start_refusal("m_source", 41),
        Err(MError::Moved(_))
    ));
    *h.m.inner.memory_host.lock().unwrap() = Some(memory_host::CAPACITY_EXCEEDS_PHYSICAL);
    assert!(
        matches!(attempt(), Err(MError::Capacity(message)) if message.starts_with("host memory prerequisite:"))
    );
    *h.m.inner.memory_host.lock().unwrap() = None;
    let turn = e.backup_turn.lock().await;
    assert!(attempt().unwrap().is_none());
    drop(turn);
    let turn = e.lock.lock().await;
    assert!(attempt().unwrap().is_none());
    drop(turn);
    e.stopped_update_unsynced.store(true, Relaxed);
    assert!(attempt().unwrap().is_none());
    assert!(e.stopped_update_unsynced.load(Relaxed));
    e.stopped_update_unsynced.store(false, Relaxed);
    *e.egress_attachment.lock().unwrap() = Attachment::Owned(42);
    assert!(attempt().unwrap().is_none());
    *e.egress_attachment.lock().unwrap() = Attachment::None;
    e.rec.lock().unwrap().pending = Some(api::SpecChange::default());
    assert!(attempt().unwrap().is_none());
    e.rec.lock().unwrap().pending = None;
    h.m.inner
        .namespaces
        .lock()
        .unwrap()
        .get_mut("t1")
        .unwrap()
        .rec
        .quota
        .machines = Some(1);
    assert!(attempt().unwrap().is_none());
    h.m.inner
        .namespaces
        .lock()
        .unwrap()
        .get_mut("t1")
        .unwrap()
        .rec
        .quota
        .machines = None;
    h.add("m_sibling", state::STOPPED, 512);
    assert!(attempt().unwrap().is_none());
}

#[tokio::test]
async fn stopped_move_refusal_excludes_namespaces_with_execution_history() {
    let (h, _e, busy) = source(768, 1000).await;
    h.m.reserve(&busy, None).unwrap();
    {
        let mut fence = h.m.inner.execution_fence.lock().unwrap();
        let now = fence.last_observed_ms().max(1);
        fence
            .snapshot(&h.m.inner.store, &["t1".into()], now)
            .unwrap();
    }
    assert!(h
        .m
        .stopped_move_start_refusal("m_source", 42)
        .unwrap()
        .is_none());
}

async fn source_hold_fixture() -> (Harness, Intent) {
    let (h, e, busy) = source(768, 1000).await;
    h.m.reserve(&busy, None).unwrap();
    h.disks(&e).await;
    let store = &h.m.inner.store;
    store
        .put_durable("machines", "m_source", &e.snapshot())
        .unwrap();
    let ns = h.m.namespace_of("t1").unwrap().rec;
    store.put_durable(NAMESPACES, "t1", &ns).unwrap();
    std::fs::write(
        store.dir("meta").join("required-stopped-move-reader"),
        format!("{}\n", briqyard_api::move_reader::ROLLBACK_CAPABILITY),
    )
    .unwrap();
    h.m.inner.started.lock().unwrap().at = Utc::now();
    let participant = |daemon: String, url: &str| Participant {
        daemon,
        url: url.into(),
        registration: HostLossPredecessor {
            tls_fingerprint: "a".repeat(64),
            enrollment_id: None,
        },
    };
    let intent = Intent {
        epoch: "epoch_moves".into(),
        caller_digest: "b".repeat(64),
        identity: MoveIdentity {
            operation: "mv_exact".into(),
            machine: "m_source".into(),
            namespace: "t1".into(),
            stopped_version: 42,
            source: "h_source".into(),
            target: "h_target".into(),
            endpoints: Vec::new(),
        },
        source: participant(h.m.host_id().into(), "https://source.invalid"),
        target: participant("daemon_target".into(), "https://target.invalid"),
    };
    (h, intent)
}

#[tokio::test]
async fn stopped_move_source_hold_is_fenced_and_replays_only_its_exact_intent() {
    let (h, mut intent) = source_hold_fixture().await;
    let held = h.m.hold_stopped_move_source(&intent).await.unwrap();
    assert_eq!(held.phase, HostPhase::SourceHeld);
    assert_eq!(h.m.hold_stopped_move_source(&intent).await.unwrap(), held);
    assert!(matches!(
        h.m.start("m_source", Some(42)).await,
        Err(MError::MoveUnresolved)
    ));
    intent.caller_digest = "c".repeat(64);
    assert!(matches!(
        h.m.hold_stopped_move_source(&intent).await,
        Err(MError::MoveUnresolved)
    ));
}

#[tokio::test]
async fn a_use_not_yet_written_does_not_keep_the_source_from_being_held() {
    let (h, intent) = source_hold_fixture().await;
    h.m.touch("m_source").unwrap();
    let held = h.m.hold_stopped_move_source(&intent).await.unwrap();
    assert_eq!(held.phase, HostPhase::SourceHeld);
    let sealed = h.m.snapshot_stopped_move_source(&intent).await.unwrap();
    h.m.tick().await;
    let replayed = h.m.snapshot_stopped_move_source(&intent).await.unwrap();
    assert_eq!(
        serde_json::to_value(replayed).unwrap(),
        serde_json::to_value(sealed).unwrap()
    );
}

#[tokio::test]
async fn stopped_move_source_commit_refuses_mismatch_and_replays_after_withdrawal() {
    let (h, intent) = source_hold_fixture().await;
    h.m.hold_stopped_move_source(&intent).await.unwrap();
    let manifest = h.m.snapshot_stopped_move_source(&intent).await.unwrap();
    let mut ready = TargetReady {
        intent: intent.clone(),
        stage_parent_guid: NonZeroU64::new(7).unwrap(),
        source_manifest_sha256: "0".repeat(64),
    };
    assert!(matches!(
        h.m.commit_stopped_move_source(ready.clone()).await,
        Err(MError::MoveUnresolved)
    ));
    assert!(h
        .m
        .inner
        .zfs
        .exists(&format!("m/{}", intent.identity.machine))
        .await
        .unwrap());
    ready.source_manifest_sha256 = manifest.digest().unwrap();
    let fenced = h.m.commit_stopped_move_source(ready.clone()).await.unwrap();
    assert_eq!(fenced.phase, HostPhase::SourceFenced);
    assert_eq!(
        h.m.commit_stopped_move_source(ready.clone()).await.unwrap(),
        fenced
    );
    assert!(matches!(
        h.m.abort_stopped_move_source(&intent).await,
        Err(MError::MoveUnresolved)
    ));
    assert!(h
        .m
        .inner
        .store
        .get::<Record>("machines", &intent.identity.machine)
        .unwrap()
        .is_none());
    assert_eq!(
        h.m.inner
            .zfs
            .guid(&format!("moves/source/{}", intent.identity.operation))
            .await
            .unwrap(),
        manifest.parent_guid.get()
    );
    let published = HostMove {
        format: Format::V1,
        identity: intent.identity.clone(),
        daemon: intent.target.daemon.clone(),
        phase: HostPhase::TargetPublished,
        cleanup_parent_guid: None,
    };
    let retired =
        h.m.retire_stopped_move_source(ready.clone(), published.clone())
            .await
            .unwrap();
    assert_eq!(retired.phase, HostPhase::SourceRetired);
    assert_eq!(
        h.m.retire_stopped_move_source(ready, published)
            .await
            .unwrap(),
        retired
    );
    assert!(!h
        .m
        .inner
        .zfs
        .exists(&format!("moves/source/{}", intent.identity.operation))
        .await
        .unwrap());
    assert!(matches!(
        h.m.check_move_namespace(&intent.identity.namespace),
        Err(MError::MoveUnresolved)
    ));
}

#[tokio::test]
async fn stopped_move_source_abort_rejects_old_entries_retained_by_queued_writers() {
    let (h, intent) = source_hold_fixture().await;
    let machine = &intent.identity.machine;
    let namespace = h.m.namespace_of(&intent.identity.namespace).unwrap();
    h.m.inner.dns.assume_listening(namespace.subnet.gateway());
    let stale = h.m.own_entry(machine).unwrap();
    h.m.hold_stopped_move_source(&intent).await.unwrap();
    let aborted = h.m.abort_stopped_move_source(&intent).await.unwrap();
    assert_eq!(aborted.phase, HostPhase::SourceAborted);
    assert_eq!(
        h.m.abort_stopped_move_source(&intent).await.unwrap(),
        aborted
    );
    assert_eq!(h.m.own_entry(machine).unwrap().snapshot().version, 42);
    assert!(matches!(
        h.m.check_version(&stale, Some(42)),
        Err(MError::NotFound)
    ));
    assert!(matches!(
        h.m.start_entry(&stale, true).await,
        Err(MError::NotFound)
    ));
}

#[tokio::test]
async fn stopped_move_source_hold_keeps_an_uncertain_directory_sync_fenced() {
    let (h, intent) = source_hold_fixture().await;
    let store = &h.m.inner.store;
    store.fail_sync_after.store(4, Relaxed);
    store.fail_next_sync.store(true, Relaxed);
    assert!(h.m.hold_stopped_move_source(&intent).await.is_err());
    assert!(matches!(
        h.m.check_move_machine("m_source"),
        Err(MError::MoveUnresolved)
    ));
    assert_eq!(
        h.m.hold_stopped_move_source(&intent).await.unwrap().phase,
        HostPhase::SourceHeld
    );
}

#[tokio::test]
async fn stopped_move_source_snapshot_replays_both_exact_disks_and_refuses_lost_evidence() {
    let (h, intent) = source_hold_fixture().await;
    let machine = &intent.identity.machine;
    let entry = h.m.own_entry(machine).unwrap();
    entry.rec.lock().unwrap().volume = Some(api::VolumeSpec {
        size_gb: 1,
        mount: "/data".into(),
        from: None,
    });
    h.disks(&entry).await;
    h.m.inner
        .store
        .put_durable("machines", machine, &entry.snapshot())
        .unwrap();
    h.m.hold_stopped_move_source(&intent).await.unwrap();
    assert!(matches!(
        h.m.check_version(&entry, None),
        Err(MError::MoveUnresolved)
    ));
    assert!(!h.m.inner.machines.lock().unwrap().contains_key(machine));
    let manifest = h.m.snapshot_stopped_move_source(&intent).await.unwrap();
    assert_eq!(
        manifest
            .disks
            .iter()
            .map(|disk| disk.role)
            .collect::<Vec<_>>(),
        [DiskRole::Root, DiskRole::Data]
    );
    let replay = h.m.snapshot_stopped_move_source(&intent).await.unwrap();
    assert_eq!(replay.disks, manifest.disks);
    assert_eq!(replay.parent_guid, manifest.parent_guid);
    h.m.inner
        .zfs
        .destroy_snapshot(&entry.snapshot().data_dataset(), &intent.identity.operation)
        .await
        .unwrap();
    assert!(matches!(
        h.m.snapshot_stopped_move_source(&intent).await,
        Err(MError::MoveUnresolved)
    ));
}

#[tokio::test]
async fn a_source_that_moved_on_before_the_hold_refuses_for_good_and_aborts() {
    for change in ["version", "renamed", "sibling", "endpoint", "destroyed"] {
        let (h, mut intent) = source_hold_fixture().await;
        match change {
            "version" => {
                h.m.own_entry("m_source")
                    .unwrap()
                    .rec
                    .lock()
                    .unwrap()
                    .version = 43
            }
            "renamed" => {
                let entry = h.m.own_entry("m_source").unwrap();
                entry.rec.lock().unwrap().namespace = "t2".into();
                let record = entry.snapshot();
                h.m.inner
                    .store
                    .put_durable("machines", "m_source", &record)
                    .unwrap();
            }
            "sibling" => {
                h.add("m_sibling", state::STOPPED, 512);
            }
            "endpoint" => intent.identity.endpoints = vec!["ep_gone".into()],
            _ => h.m.destroy("m_source", None).await.unwrap(),
        }
        let held = h.m.hold_stopped_move_source(&intent).await;
        assert!(
            matches!(held, Err(MError::Conflict(_))),
            "{change}: {held:?}"
        );
        let aborted = h.m.abort_stopped_move_source(&intent).await.unwrap();
        assert_eq!(aborted.phase, HostPhase::SourceAborted, "{change}");
        assert_eq!(
            h.m.abort_stopped_move_source(&intent).await.unwrap(),
            aborted,
            "{change}"
        );
    }
}

async fn destination_fixture() -> (Harness, Intent) {
    let (h, e, _busy) = source(4096, 8).await;
    h.m.inner.events.floor(42);
    h.disks(&e).await;
    let store = &h.m.inner.store;
    store
        .put_durable("machines", "m_source", &e.snapshot())
        .unwrap();
    std::fs::write(
        store.dir("meta").join("required-stopped-move-reader"),
        format!("{}\n", briqyard_api::move_reader::ROLLBACK_CAPABILITY),
    )
    .unwrap();
    h.m.inner.started.lock().unwrap().at = Utc::now();
    let participant = |daemon: String, url: &str| Participant {
        daemon,
        url: url.into(),
        registration: HostLossPredecessor {
            tls_fingerprint: "a".repeat(64),
            enrollment_id: None,
        },
    };
    let intent = Intent {
        epoch: "epoch_moves".into(),
        caller_digest: "b".repeat(64),
        identity: MoveIdentity {
            operation: "mv_exact".into(),
            machine: "m_source".into(),
            namespace: "t1".into(),
            stopped_version: 42,
            source: "h_source".into(),
            target: "h_target".into(),
            endpoints: Vec::new(),
        },
        source: participant("daemon_source".into(), "https://source.invalid"),
        target: participant(h.m.host_id().into(), "https://target.invalid"),
    };
    (h, intent)
}

fn publish_destination(h: &Harness, intent: &Intent, attempted: bool) {
    let store = &h.m.inner.store;
    let published = HostMove {
        format: Format::V1,
        identity: intent.identity.clone(),
        daemon: h.m.host_id().into(),
        phase: HostPhase::TargetPublished,
        cleanup_parent_guid: None,
    };
    store
        .put_durable(
            crate::machine::stopped_moves::RECORDS,
            "m_source",
            &published,
        )
        .unwrap();
    store
        .put_durable(
            "stopped-move-target-boots",
            "m_source",
            &serde_json::json!({
                "intent": intent, "before": 42, "attempted": attempted, "reply": null
            }),
        )
        .unwrap();
    *h.m.inner.stopped_moves.lock().unwrap() =
        crate::machine::stopped_moves::MoveReaders::load(store, h.m.host_id()).unwrap();
}

#[tokio::test]
async fn a_published_destination_refuses_changes_until_its_first_boot_settles() {
    let (h, intent) = destination_fixture().await;
    publish_destination(&h, &intent, false);
    let patch = || -> api::UpdateMachineRequest {
        serde_json::from_value(serde_json::json!({ "sleep": "10m" })).unwrap()
    };
    assert!(matches!(
        h.m.update("m_source", patch(), None).await,
        Err(MError::MoveUnresolved)
    ));
    assert!(matches!(
        h.m.stop("m_source", Duration::ZERO, false, None).await,
        Err(MError::MoveUnresolved)
    ));
    assert!(matches!(
        h.m.destroy("m_source", None).await,
        Err(MError::MoveUnresolved)
    ));
    assert!(matches!(
        h.m.start("m_source", None).await,
        Err(MError::MoveUnresolved)
    ));
    assert_eq!(h.m.own_entry("m_source").unwrap().snapshot().version, 42);
    let booted = h.m.boot_stopped_move_destination(intent).await.unwrap();
    assert_eq!(booted.outcome, DestinationBootOutcome::RelocatedColdBoot);
    h.m.update("m_source", patch(), None).await.unwrap();
}

#[tokio::test]
async fn a_running_destination_whose_boot_receipt_was_not_written_settles_on_replay() {
    let (h, intent) = destination_fixture().await;
    h.m.start("m_source", Some(42)).await.unwrap();
    publish_destination(&h, &intent, true);
    let booted =
        h.m.boot_stopped_move_destination(intent.clone())
            .await
            .unwrap();
    assert_eq!(booted.outcome, DestinationBootOutcome::RelocatedColdBoot);
    assert_eq!(booted.machine.state, state::RUNNING);
    let replayed = h.m.boot_stopped_move_destination(intent).await.unwrap();
    assert_eq!(
        serde_json::to_value(replayed).unwrap(),
        serde_json::to_value(booted).unwrap()
    );
}

#[tokio::test]
async fn a_destination_stopped_before_its_boot_receipt_was_written_settles_as_failed() {
    for suspend in [false, true] {
        let (h, intent) = destination_fixture().await;
        h.m.start("m_source", Some(42)).await.unwrap();
        h.m.stop("m_source", Duration::ZERO, suspend, None)
            .await
            .unwrap();
        publish_destination(&h, &intent, true);
        let settled =
            h.m.boot_stopped_move_destination(intent.clone())
                .await
                .unwrap();
        assert_eq!(settled.outcome, DestinationBootOutcome::RelocatedBootFailed);
        assert_eq!(settled.machine.state, state::STOPPED);
        assert!(settled.machine.started_at.is_none() && !settled.machine.suspended);
        let replayed = h.m.boot_stopped_move_destination(intent).await.unwrap();
        assert_eq!(
            serde_json::to_value(replayed).unwrap(),
            serde_json::to_value(settled).unwrap()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_move_boot_settled_as_failed_cancels_the_scheduled_restart() {
    let (h, intent) = destination_fixture().await;
    let entry = h.m.own_entry("m_source").unwrap();
    entry.rec.lock().unwrap().restart = api::RestartPolicy {
        policy: "always".into(),
        max_retries: 0,
    };
    h.m.start("m_source", Some(42)).await.unwrap();
    publish_destination(&h, &intent, true);
    let pid = entry.snapshot().pid;
    h.host.exit(pid, 1, false);
    while entry.snapshot().state != state::STOPPED {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(entry.snapshot().restarting_at.is_some());
    let settled = h.m.boot_stopped_move_destination(intent).await.unwrap();
    assert_eq!(settled.outcome, DestinationBootOutcome::RelocatedBootFailed);
    assert!(settled.machine.restarting_at.is_none());
    tokio::time::sleep(Duration::from_secs(600)).await;
    let record = entry.snapshot();
    assert_eq!((record.state.as_str(), record.pid), (state::STOPPED, 0));
}
