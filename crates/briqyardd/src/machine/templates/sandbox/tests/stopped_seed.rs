//! A sealed seed stops on request (ADR 0192): its clones read its files, not its process.
use super::*;
use std::time::Duration;

/// A running clone of the seed named `name`, made with stand-in disks.
async fn clone(h: &Harness, seed: &api::SandboxSeed, name: &str) -> api::Machine {
    let mut req = destination(api::SandboxSeed {
        request_id: format!("create-{name}"),
        ..seed.clone()
    });
    req.name = name.into();
    let (e, _) = h.m.record(req, None).await.unwrap();
    h.disks(&e).await;
    h.m.start_entry(&e, true).await.unwrap();
    h.m.get(&e.snapshot().id).unwrap()
}

#[tokio::test]
async fn a_stopped_seed_gives_back_its_memory_and_still_serves_its_clones() {
    let (h, source, seed) = source().await;
    let id = source.snapshot().id;
    let reading = clone(&h, &seed, "one").await;
    let before = h.m.usage().0.memory_mb;

    let stopped =
        h.m.stop(&id, Duration::from_secs(1), false, None)
            .await
            .unwrap();
    assert_eq!(
        (stopped.state.as_str(), stopped.stopped_reason.as_str()),
        (state::STOPPED, stop::USER)
    );
    assert_eq!(
        h.m.usage().0.memory_mb,
        before - api::vmm_memory_mb(image_size().memory_mb).unwrap()
    );
    assert_eq!(h.m.get(&reading.id).unwrap().state, state::RUNNING);

    let next = clone(&h, &seed, "two").await;
    assert_eq!(next.state, state::RUNNING);
    assert_eq!(next.memory_origin.unwrap().source_machine, id);

    // Nothing runs it again, and its files stay while a clone reads them.
    assert!(matches!(
        h.m.start(&id, None).await,
        Err(MError::Conflict(_))
    ));
    assert!(matches!(
        h.m.restart(&id, None).await,
        Err(MError::Conflict(_))
    ));
    assert!(matches!(
        h.m.destroy(&id, None).await,
        Err(MError::Conflict(_))
    ));
    assert_eq!(h.m.get(&id).unwrap().state, state::STOPPED);
}

#[tokio::test]
async fn a_daemons_stop_and_start_leave_a_stopped_seed_stopped() {
    let (h, source, seed) = source().await;
    let id = source.snapshot().id;
    let reading = clone(&h, &seed, "one").await;
    h.m.stop(&id, Duration::from_secs(1), false, None)
        .await
        .unwrap();
    h.m.close().await;
    h.m.start_stopped_by_host();
    // The clone the host's stop took down boots again, so the pass has run.
    tokio::time::timeout(Duration::from_secs(5), async {
        while h.m.get(&reading.id).unwrap().state != state::RUNNING {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("the clone runs again");
    let r = h.stored(&id).unwrap();
    assert_eq!(
        (r.state.as_str(), r.stopped_reason.as_str()),
        (state::STOPPED, stop::USER)
    );
}

#[tokio::test]
async fn only_a_plain_stop_is_added_to_what_a_sealed_seed_permits() {
    let (h, source, _) = source().await;
    let id = source.snapshot().id;
    assert!(matches!(
        h.m.stop(&id, Duration::from_secs(1), true, None).await,
        Err(MError::Conflict(_))
    ));
    assert_eq!(h.m.get(&id).unwrap().state, state::RUNNING);
    // Without its sealed artifact a builder is refused as before.
    source.rec.lock().unwrap().snapshots.clear();
    assert!(matches!(
        h.m.stop(&id, Duration::from_secs(1), false, None).await,
        Err(MError::Conflict(_))
    ));
    assert_eq!(h.m.get(&id).unwrap().state, state::RUNNING);
}

/// A daemon's start over a seed recorded as stopped by the host, its seal kept or deleted.
async fn host_stopped_seed_stays_down(sealed: bool) {
    let (h, source, seed) = source().await;
    let id = source.snapshot().id;
    let reading = clone(&h, &seed, "one").await;
    if !sealed {
        source.rec.lock().unwrap().snapshots.clear();
    }
    // What a daemon's start records for a seed whose process is gone: one running at a reboot,
    // or one whose stop on request the daemon before did not live to record.
    source.set_state(state::STOPPED, |r| {
        r.stopped_reason = stop::HOST.into();
        r.pid = 0;
        None
    });
    *source.live.lock().unwrap() = None;
    h.m.close().await;
    h.m.start_stopped_by_host();
    // The clone the host's stop took down boots again, so the pass has run.
    tokio::time::timeout(Duration::from_secs(5), async {
        while h.m.get(&reading.id).unwrap().state != state::RUNNING {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("the clone runs again");
    assert_eq!(h.m.get(&id).unwrap().state, state::STOPPED);
    assert_eq!(
        h.m.usage().0.memory_mb,
        api::vmm_memory_mb(image_size().memory_mb).unwrap()
    );
}

#[tokio::test]
async fn a_seed_the_host_stopped_is_not_booted_again() {
    host_stopped_seed_stays_down(true).await;
}

#[tokio::test]
async fn a_seed_whose_seal_was_deleted_while_it_stopped_is_not_booted_again() {
    host_stopped_seed_stays_down(false).await;
}

#[tokio::test]
async fn an_unverified_artifact_does_not_authorize_a_stop() {
    let (h, source, _) = source().await;
    let id = source.snapshot().id;
    // As a seal that failed to record its artifact leaves it: in memory, never verified.
    h.m.inner.verified_templates.lock().unwrap().clear();
    assert!(matches!(
        h.m.stop(&id, Duration::from_secs(1), false, None).await,
        Err(MError::Conflict(_))
    ));
    assert_eq!(h.m.get(&id).unwrap().state, state::RUNNING);
}

#[tokio::test]
async fn a_seed_no_new_clone_is_admitted_from_still_stops() {
    let (h, source, seed) = source().await;
    let id = source.snapshot().id;
    // As a release that changed the guest's init leaves a seed sealed before it.
    source.rec.lock().unwrap().snapshots[0]
        .clone_artifact
        .as_mut()
        .unwrap()
        .init_sha256 = "0".repeat(64);
    assert!(h.m.record(destination(seed), None).await.is_err());
    h.m.stop(&id, Duration::from_secs(1), false, None)
        .await
        .unwrap();
    assert_eq!(h.m.get(&id).unwrap().state, state::STOPPED);
}

#[tokio::test]
async fn a_seal_that_fails_to_record_its_artifact_leaves_none() {
    let (h, source, _) = source().await;
    let id = source.snapshot().id;
    // The record as it is before its manifest is published.
    source.rec.lock().unwrap().snapshots[0].clone_artifact = None;
    let r = source.snapshot();
    let mut snapshot = r.snapshots[0].clone();
    for file in h.m.memory_files(&r, &snapshot.id) {
        std::fs::write(file, b"memory").unwrap();
    }
    // A directory in the record's place: the save fails.
    let record = h.m.inner.store.dir("machines").join(format!("{id}.json"));
    std::fs::remove_file(&record).unwrap();
    std::fs::create_dir(&record).unwrap();
    assert!(h
        .m
        .seal_named_artifact(&source, &mut snapshot, "m".repeat(32))
        .is_err());
    assert!(source.snapshot().snapshots[0].clone_artifact.is_none());
}
