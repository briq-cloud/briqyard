//! Tests of a namespace's quota.

use super::namespace_create::serve_all;
use super::*;

#[test]
fn quota_addition_overflow_refuses_even_at_the_largest_limit() {
    let quota = api::Quota {
        memory_mb: Some(u32::MAX),
        ..Default::default()
    };
    let used = api::QuotaUse {
        memory_mb: u32::MAX,
        ..Default::default()
    };
    let need = api::QuotaUse {
        memory_mb: 1,
        ..Default::default()
    };
    assert!(over_quota("t1", &quota, &used, &need).is_some());
    assert!(admit(u32::MAX, u32::MAX, 1).is_err());
    assert!(admit_cpu(u32::MAX, u32::MAX, 1).is_err());
}

#[test]
fn a_quota_refuses_the_first_limit_a_request_passes() {
    let q = api::Quota {
        machines: Some(2),
        memory_mb: Some(512),
        disk_gb: Some(10),
        vcpus: None,
        cpu_millis: None,
    };
    let used = api::QuotaUse {
        machines: 1,
        memory_mb: 256,
        vcpus: 1,
        disk_gb: 10,
        cpu_millis: None,
    };
    let need = |machines, memory_mb, disk_gb| api::QuotaUse {
        machines,
        memory_mb,
        vcpus: 64,
        disk_gb,
        cpu_millis: None,
    };
    assert_eq!(
        over_quota("t1", &q, &used, &need(1, 256, 0)),
        None,
        "up to the limit"
    );
    let x = over_quota("t1", &q, &used, &need(1, 512, 0)).unwrap();
    assert_eq!(
        x.to_string(),
        "namespace t1's quota: memory_mb 256 of 512 used, 512 more asked"
    );
    // Disk is used up: a machine with no volume still fits, one with a volume does not.
    assert_eq!(over_quota("t1", &q, &used, &need(1, 0, 0)), None);
    let x = over_quota("t1", &q, &used, &need(1, 0, 1)).unwrap();
    assert_eq!(
        (x.resource, x.limit, x.used, x.need),
        ("disk_gb", 10, 10, 1)
    );
    // Machines are checked first; no limit is none.
    let x = over_quota("t1", &q, &used, &need(2, 9999, 9)).unwrap();
    assert_eq!(x.resource, "machines");
    assert_eq!(
        over_quota("t1", &api::Quota::default(), &used, &need(99, 99_999, 999)),
        None
    );
    let none = api::Quota {
        machines: Some(0),
        ..Default::default()
    };
    assert!(over_quota("t1", &none, &api::QuotaUse::default(), &need(1, 0, 0)).is_some());
}

#[tokio::test]
async fn quotas_hold_a_namespace_at_create_fork_and_start() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    assert!(matches!(h.m.quota("t9").await, Err(MError::NotFound)));
    let set = |machines, memory_mb| api::Quota {
        machines: Some(machines),
        memory_mb: Some(memory_mb),
        disk_gb: Some(5),
        vcpus: None,
        cpu_millis: None,
    };
    // Put before any machine (the namespace is made, as `ensure_namespace` makes one; the
    // network needs the host, so known here).
    h.namespace("t2");
    let q = h.m.set_quota("t2", set(1, 384), None).await.unwrap();
    assert_eq!(
        (q.quota, q.used),
        (
            set(1, 384),
            api::QuotaUse {
                cpu_millis: Some(0),
                ..Default::default()
            }
        )
    );
    assert_eq!(h.m.namespace("t2").unwrap().machines, 0);
    let stored: NamespaceRec =
        h.m.inner
            .store
            .get(crate::store::NAMESPACES, "t2")
            .unwrap()
            .unwrap();
    assert_eq!(stored.quota, set(1, 384), "kept across a restart");
    h.m.set_quota("t1", set(2, 384), None).await.unwrap();
    let a = h.m.create_made(h.request("a")).await.unwrap();
    let mut b = h.request("b");
    b.start = Some(false);
    let b = h.m.create_made(b).await.unwrap();
    // The use, as the quota counts it: two machines, one of them running.
    let used = async |t| h.m.quota(t).await.unwrap().used;
    assert_eq!(
        used("t1").await,
        api::QuotaUse {
            machines: 2,
            memory_mb: 256,
            vcpus: 1,
            disk_gb: 0,
            cpu_millis: Some(1000),
        }
    );
    // A start past memory: refused, the machine as it was, an event about it.
    let err = h.m.start(&b.id, None).await.unwrap_err();
    assert!(matches!(err, MError::Quota(_)), "{err}");
    assert_eq!(
        err.to_string(),
        "namespace t1's quota: memory_mb 256 of 384 used, 256 more asked"
    );
    assert_eq!(h.m.get(&b.id).unwrap().state, state::CREATED);
    assert!(h.m.inner.execution_fence.lock().unwrap().handover_ready());
    let ev = h.events_of(&b.id).pop().unwrap();
    assert_eq!(
        (ev.reason.as_str(), ev.kind.as_str()),
        ("quota_exceeded", "warning")
    );
    assert_eq!(ev.message, format!("start refused: {err}"));
    assert_eq!(
        ev.data.unwrap(),
        json!({"resource": "memory_mb", "limit": 384, "used": 256, "need": 256})
    );
    assert_eq!(h.m.get(&b.id).unwrap().version, ev.seq, "an event about it");
    // A fork past the machines: refused before anything is made, an event of the namespace.
    let mut fork = h.request("f");
    fork.image.clear();
    fork.fork = Some(api::ForkSpec {
        policy_proof: None,
        consistency: None,
        snapshot: None,
        machine_id: a.id.clone(),
        copy: String::new(),
    });
    let err = h.m.create_made(fork).await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "namespace t1's quota: machines 2 of 2 used, 1 more asked"
    );
    assert_eq!(h.m.list(Some("t1"), &[]).len(), 2);
    let f = events::Filter {
        namespace: Some("t1".into()),
        ..Default::default()
    };
    let last =
        h.m.inner
            .events
            .read(0, &f, 5000)
            .unwrap()
            .events
            .pop()
            .unwrap();
    assert_eq!(
        (
            last.reason.as_str(),
            last.machine_id.as_str(),
            last.namespace.as_str()
        ),
        ("quota_exceeded", "", "t1")
    );
    assert_eq!(last.message, format!("create of f refused: {err}"));
    // The gateway counts as a machine.
    let err = h.m.set_gateway("t1", gateway_spec(3128)).await.unwrap_err();
    assert!(err.to_string().contains("machines 2 of 2"), "{err}");
    // With room for machines: a create that starts is held to memory before it is made,
    // and one with a volume to disk.
    h.m.set_quota("t1", set(5, 384), None).await.unwrap();
    let err = h.m.create_made(h.request("c")).await.unwrap_err();
    assert!(err.to_string().contains("memory_mb 256 of 384"), "{err}");
    let mut v = h.request("v");
    v.volume = Some(api::VolumeSpec {
        size_gb: 6,
        mount: "/data".into(),
        from: None,
    });
    let err = h.m.create_made(v).await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "namespace t1's quota: disk_gb 0 of 5 used, 6 more asked"
    );
    assert_eq!(h.m.list(Some("t1"), &[]).len(), 2, "nothing made");
    // Once a stops, b starts: memory is what runs.
    h.m.stop(&a.id, Duration::from_secs(1), false, None)
        .await
        .unwrap();
    assert_eq!(used("t1").await.memory_mb, 0);
    assert_eq!(h.m.start(&b.id, None).await.unwrap().state, state::RUNNING);
    // A quota lowered under the use stops nothing.
    h.m.set_quota("t1", set(1, 0), None).await.unwrap();
    assert_eq!(h.m.get(&b.id).unwrap().state, state::RUNNING);
    assert_eq!(used("t1").await.machines, 2);
}

#[tokio::test]
async fn fractional_cpu_reservations_enforce_host_capacity_and_release_on_stop() {
    let h = harness_config(|cfg| {
        cfg.capacity.memory_mb = 4096;
        cfg.capacity.vcpus = 1;
        cfg.jailer = "test-jailer".into();
    })
    .await;
    h.ready().await;
    let mut ids = Vec::new();
    for i in 0..4 {
        let mut req = h.request(&format!("fraction{i}"));
        req.size.cpu_millis = Some(250);
        ids.push(h.m.create_made(req).await.unwrap().id);
    }
    let used = h.m.usage().0;
    assert_eq!((used.vcpus, used.cpu_millis()), (4, 1000));
    let mut extra = h.request("extra");
    extra.size.cpu_millis = Some(250);
    assert!(matches!(
        h.m.create_made(extra.clone()).await,
        Err(MError::Capacity(_))
    ));
    assert_eq!(h.m.list(Some("t1"), &[]).len(), 4);
    h.m.stop(&ids[0], Duration::from_secs(1), false, None)
        .await
        .unwrap();
    h.m.create_made(extra).await.unwrap();
    assert_eq!(h.m.usage().0.cpu_millis(), 1000);
}

#[tokio::test]
async fn namespace_cpu_quota_counts_millis_instead_of_guest_vcpus() {
    let h = harness_config(|cfg| {
        cfg.capacity.memory_mb = 4096;
        cfg.jailer = "test-jailer".into();
    })
    .await;
    h.ready().await;
    h.m.set_quota(
        "t1",
        api::Quota {
            vcpus: Some(1),
            cpu_millis: Some(500),
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap();
    for name in ["one", "two"] {
        let mut req = h.request(name);
        req.size.cpu_millis = Some(250);
        h.m.create_made(req).await.unwrap();
    }
    let used = h.m.quota("t1").await.unwrap().used;
    assert_eq!((used.vcpus, used.cpu_millis()), (2, 500));
    let mut extra = h.request("extra");
    extra.size.cpu_millis = Some(250);
    let error = h.m.create_made(extra).await.unwrap_err();
    assert!(matches!(error, MError::Quota(_)));
    assert!(error.to_string().contains("cpu_millis 500 of 500"));
}

#[tokio::test]
async fn fractional_cpu_requires_a_host_that_enforces_it() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let mut req = h.request("fraction");
    req.size.cpu_millis = Some(250);
    let err = h.m.create_made(req).await.unwrap_err();
    assert!(err.to_string().contains("requires the jailer"));
    assert!(h.m.list(Some("t1"), &[]).is_empty());
    let machine = h.m.create_made(h.request("whole")).await.unwrap();
    let req = api::UpdateMachineRequest {
        spec: api::SpecChange {
            size: Some(api::Size {
                vcpus: 1,
                memory_mb: 256,
                cpu_millis: Some(250),
            }),
            ..Default::default()
        },
        ..Default::default()
    };
    let err = h.m.update(&machine.id, req, None).await.unwrap_err();
    assert!(err.to_string().contains("requires the jailer"));
}

fn limits(machines: u32) -> api::Quota {
    api::Quota {
        machines: Some(machines),
        ..Default::default()
    }
}

fn stored_rec(h: &Harness, namespace: &str) -> Option<NamespaceRec> {
    h.m.inner
        .store
        .get(crate::store::NAMESPACES, namespace)
        .unwrap()
}

#[tokio::test]
async fn every_write_moves_the_version_and_a_stale_conditional_one_is_refused() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.namespace("t1");
    let v0 = h.m.quota("t1").await.unwrap().version;
    let a = h.m.set_quota("t1", limits(1), None).await.unwrap();
    assert_eq!(a.version, v0 + 1, "an unconditional write moves it too");
    let b =
        h.m.set_quota("t1", limits(2), Some(a.version))
            .await
            .unwrap();
    assert_eq!((b.version, b.quota), (a.version + 1, limits(2)));
    let stale = h.m.set_quota("t1", limits(3), Some(a.version)).await;
    let Err(MError::QuotaMoved(now)) = stale else {
        panic!("a moved version is refused: {stale:?}");
    };
    assert_eq!(*now, h.m.quota("t1").await.unwrap(), "the quota as it is");
    assert_eq!((now.version, now.quota), (b.version, limits(2)));
    let kept = stored_rec(&h, "t1").unwrap();
    assert_eq!((kept.quota, kept.quota_version), (limits(2), b.version));
    let c =
        h.m.set_quota("t1", limits(3), Some(b.version))
            .await
            .unwrap();
    assert_eq!(c.version, b.version + 1);
}

#[tokio::test]
async fn version_zero_is_never_a_quota_version_and_is_refused_before_anything_is_looked_at() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.namespace("t1");
    let before = h.m.quota("t1").await.unwrap();
    let e = h.m.set_quota("t1", limits(9), Some(0)).await;
    assert!(matches!(e, Err(MError::Invalid(_))), "{e:?}");
    assert_eq!(h.m.quota("t1").await.unwrap(), before, "nothing written");
    // Not a missing namespace's 404 either: the request is wrong, whatever it names.
    let e = h.m.set_quota("ghost", limits(9), Some(0)).await;
    assert!(matches!(e, Err(MError::Invalid(_))), "{e:?}");
    assert!(h.m.quota("ghost").await.is_err());
}

#[tokio::test]
async fn a_conditional_write_to_a_missing_namespace_is_not_found_and_makes_nothing() {
    let h = harness("10.64.0.0/22", 4096).await;
    serve_all(&h);
    let err = h.m.set_quota("ghost", limits(1), Some(7)).await;
    assert!(matches!(err, Err(MError::NotFound)), "{err:?}");
    assert!(h.m.inner.namespaces.lock().unwrap().is_empty());
    assert!(h.m.inner.namespace_reserved.lock().unwrap().is_empty());
    assert!(stored_rec(&h, "ghost").is_none());
    assert!(!h
        .host_calls()
        .iter()
        .any(|c| c.starts_with("ensure_bridge")));
    // Without the header the same write makes it, as before.
    let made = h.m.set_quota("ghost", limits(1), None).await.unwrap();
    assert_eq!(made.quota, limits(1));
    assert_eq!(stored_rec(&h, "ghost").unwrap().quota_version, made.version);
}

#[tokio::test]
async fn a_namespace_deleted_and_made_again_never_matches_an_old_version() {
    let h = harness("10.64.0.0/22", 4096).await;
    serve_all(&h);
    let old = h.m.set_quota("a", limits(1), None).await.unwrap();
    h.m.delete_namespace("a").await.unwrap();
    serve_all(&h);
    let gone = h.m.set_quota("a", limits(9), Some(old.version)).await;
    assert!(matches!(gone, Err(MError::NotFound)), "{gone:?}");
    assert!(
        h.m.quota("a").await.is_err(),
        "not made by the conditional write"
    );
    let again = h.m.set_quota("a", limits(2), None).await.unwrap();
    assert_ne!(again.version, old.version);
    assert_ne!(again.version, old.version + 1);
    let stale = h.m.set_quota("a", limits(9), Some(old.version)).await;
    let Err(MError::QuotaMoved(now)) = stale else {
        panic!("{stale:?}");
    };
    assert_eq!((now.version, now.quota), (again.version, limits(2)));
    assert_eq!(
        h.m.quota("a").await.unwrap().quota,
        limits(2),
        "no stale restore"
    );
}

#[tokio::test]
async fn an_operator_write_between_a_read_and_a_conditional_write_refuses_the_late_one() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.namespace("t1");
    let read = h.m.set_quota("t1", limits(1), None).await.unwrap();
    h.m.set_quota("t1", limits(5), None).await.unwrap();
    let late = h.m.set_quota("t1", limits(2), Some(read.version)).await;
    assert!(matches!(late, Err(MError::QuotaMoved(_))), "{late:?}");
    assert_eq!(h.m.quota("t1").await.unwrap().quota, limits(5));
}

#[tokio::test]
async fn a_revision_not_yet_durable_is_certified_by_no_answer_until_a_sync_succeeds() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.namespace("t1");
    let v0 = h.m.quota("t1").await.unwrap().version;
    h.m.inner.store.fail_next_sync.store(true, Relaxed);
    let failed = h.m.set_quota("t1", limits(1), None).await;
    assert!(
        matches!(failed, Err(MError::QuotaUnsynced(_))),
        "{failed:?}"
    );
    // The revision is renamed and held in memory, but nothing says it is v0 + 1 while its
    // directory is not synced: not a read, not the 409 of a stale write, not a write on it.
    h.m.inner.store.fail_next_sync.store(true, Relaxed);
    let read = h.m.quota("t1").await;
    assert!(matches!(read, Err(MError::QuotaUnsynced(_))), "{read:?}");
    h.m.inner.store.fail_next_sync.store(true, Relaxed);
    let stale = h.m.set_quota("t1", limits(2), Some(v0)).await;
    assert!(matches!(stale, Err(MError::QuotaUnsynced(_))), "{stale:?}");
    h.m.inner.store.fail_next_sync.store(true, Relaxed);
    let on_it = h.m.set_quota("t1", limits(3), Some(v0 + 1)).await;
    assert!(matches!(on_it, Err(MError::QuotaUnsynced(_))), "{on_it:?}");
    assert_eq!(h.m.inner.quota_unsynced.lock().unwrap().len(), 1);
    // The next sync that works certifies it, and it is what a restart reads.
    let kept = h.m.quota("t1").await.unwrap();
    assert_eq!((kept.version, kept.quota), (v0 + 1, limits(1)));
    let on_disk = stored_rec(&h, "t1").unwrap();
    assert_eq!((on_disk.quota_version, on_disk.quota), (v0 + 1, limits(1)));
    assert!(h.m.inner.quota_unsynced.lock().unwrap().is_empty());
    let next = h.m.set_quota("t1", limits(2), Some(v0 + 1)).await.unwrap();
    assert_eq!(next.version, v0 + 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_during_a_write_is_answered_only_after_the_outcome_of_its_sync_is_known() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.namespace("t1");
    let v0 = h.m.quota("t1").await.unwrap().version;
    let (entered, reached) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    *h.m.inner.store.park_next_sync.lock().unwrap() = Some((entered, released));
    let m = h.m.clone();
    let writer = tokio::spawn(async move { m.set_quota("t1", limits(1), None).await });
    // The record is renamed, published and marked: the write is parked in its directory sync.
    tokio::task::spawn_blocking(move || reached.recv())
        .await
        .unwrap()
        .unwrap();
    let m = h.m.clone();
    let reader = tokio::spawn(async move { m.quota("t1").await });
    let m = h.m.clone();
    let stale = tokio::spawn(async move { m.set_quota("t1", limits(9), Some(v0)).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !reader.is_finished() && !stale.is_finished(),
        "an answer about a revision whose sync is not known"
    );
    release.send(true).unwrap();
    let written = writer.await.unwrap();
    assert!(
        matches!(written, Err(MError::QuotaUnsynced(_))),
        "{written:?}"
    );
    // After the outcome: the reader's own sync certifies the revision, as a read does.
    let read = reader.await.unwrap().unwrap();
    assert_eq!((read.version, read.quota), (v0 + 1, limits(1)));
    let stale = stale.await.unwrap();
    let Err(MError::QuotaMoved(now)) = stale else {
        panic!("{stale:?}");
    };
    assert_eq!(now.version, v0 + 1);
}

#[tokio::test]
async fn a_daemon_reopened_over_a_record_it_cannot_sync_answers_503_until_a_sync_works() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.namespace("t1");
    let v0 = h.m.quota("t1").await.unwrap().version;
    h.m.inner.store.fail_next_sync.store(true, Relaxed);
    assert!(h.m.set_quota("t1", limits(1), None).await.is_err());
    // A new process: nothing remembers the record was not synced, and its sync fails too.
    h.m.inner.namespaces.lock().unwrap().clear();
    h.m.inner.quota_unsynced.lock().unwrap().clear();
    h.m.inner.store.fail_next_sync.store(true, Relaxed);
    h.m.load().unwrap();
    h.m.inner.store.fail_next_sync.store(true, Relaxed);
    assert!(
        matches!(h.m.quota("t1").await, Err(MError::QuotaUnsynced(_))),
        "a revision read at startup, not certified"
    );
    h.m.inner.store.fail_next_sync.store(true, Relaxed);
    let write = h.m.set_quota("t1", limits(2), Some(v0 + 1)).await;
    assert!(matches!(write, Err(MError::QuotaUnsynced(_))), "{write:?}");
    let read = h.m.quota("t1").await.unwrap();
    assert_eq!((read.version, read.quota), (v0 + 1, limits(1)));
    assert!(h.m.inner.quota_unsynced.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_namespace_deleted_leaves_no_unsynced_mark_for_the_one_made_after_it() {
    let h = harness("10.64.0.0/22", 4096).await;
    serve_all(&h);
    h.m.set_quota("a", limits(1), None).await.unwrap();
    h.m.inner.store.fail_next_sync.store(true, Relaxed);
    assert!(h.m.set_quota("a", limits(2), None).await.is_err());
    assert_eq!(h.m.inner.quota_unsynced.lock().unwrap().len(), 1);
    h.m.delete_namespace("a").await.unwrap();
    assert!(h.m.inner.quota_unsynced.lock().unwrap().is_empty());
    serve_all(&h);
    h.m.set_quota("a", limits(3), None).await.unwrap();
    // The one made again is not held to the old one's sync: its read does not retry a sync.
    h.m.inner.store.fail_next_sync.store(true, Relaxed);
    assert_eq!(h.m.quota("a").await.unwrap().quota, limits(3));
}

#[tokio::test]
async fn the_route_of_a_version_takes_the_version_in_its_path_and_nothing_else() {
    use tower::ServiceExt;
    let h = harness("10.64.0.0/22", 4096).await;
    h.namespace("t1");
    let v0 = h.m.quota("t1").await.unwrap().version;
    let put = |version: String, if_match: Option<String>, machines: u32| {
        let router = crate::api::router(Arc::new(crate::api::AppState {
            mgr: h.m.clone(),
            token: String::new(),
            metrics_token: "metrics-only".into(),
            loopback: true,
            openapi: "",
            tls_fingerprint: String::new(),
        }));
        async move {
            let mut request = axum::http::Request::builder()
                .method("PUT")
                .uri(format!("/v1/namespaces/t1/quota/at/{version}"))
                .header("content-type", "application/json");
            if let Some(at) = if_match {
                request = request.header("if-match", at);
            }
            let body = serde_json::json!({ "machines": machines }).to_string();
            let response = router
                .oneshot(request.body(axum::body::Body::from(body)).unwrap())
                .await
                .unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 8192)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            )
        }
    };
    for bad in ["abc", "-1", "0"] {
        let (status, body) = put(bad.into(), None, 5).await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{bad}: {body}");
        assert_eq!(body["code"], "invalid");
    }
    assert_eq!(
        h.m.quota("t1").await.unwrap().version,
        v0,
        "nothing written"
    );
    // The path's version is the one written on: an If-Match that says another is not read.
    let (status, body) = put(v0.to_string(), Some("999999".into()), 2).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    assert_eq!(body["version"], v0 + 1);
    let (status, body) = put(v0.to_string(), Some((v0 + 1).to_string()), 3).await;
    assert_eq!(status, axum::http::StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "conflict");
    assert_eq!(body["quota"]["version"], v0 + 1);
    assert_eq!(h.m.quota("t1").await.unwrap().quota.machines, Some(2));
    // The plain route reads no condition: a header on it is refused, nothing written.
    let router = crate::api::router(Arc::new(crate::api::AppState {
        mgr: h.m.clone(),
        token: String::new(),
        metrics_token: "metrics-only".into(),
        loopback: true,
        openapi: "",
        tls_fingerprint: String::new(),
    }));
    let request = axum::http::Request::builder()
        .method("PUT")
        .uri("/v1/namespaces/t1/quota")
        .header("content-type", "application/json")
        .header("if-match", (v0 + 1).to_string())
        .body(axum::body::Body::from(r#"{"machines":9}"#))
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), 8192)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["code"], "invalid");
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("quota/at/{version}"));
    assert_eq!(h.m.quota("t1").await.unwrap().quota.machines, Some(2));
}

fn hold() -> api::Quota {
    api::Quota {
        memory_mb: Some(0),
        ..Default::default()
    }
}

#[tokio::test]
async fn a_reservation_waiting_for_the_machines_lock_reads_the_quota_after_it_not_before() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let mut req = h.request("b");
    req.start = Some(false);
    let b = h.m.create_made(req).await.unwrap();
    let running = h.m.create_made(h.request("keeps-running")).await.unwrap();
    let e = h.m.entry(&b.id).unwrap();
    let held = h.m.inner.machines.lock().unwrap();
    let (m, entry) = (h.m.clone(), e.clone());
    let reserving = std::thread::spawn(move || m.reserve(&entry, None));
    std::thread::sleep(Duration::from_millis(300));
    // A hold published while the reservation waits for the lock (a write waits for it too, so
    // this is what its publication does once it has it).
    h.m.inner
        .namespaces
        .lock()
        .unwrap()
        .get_mut("t1")
        .unwrap()
        .rec
        .quota = hold();
    drop(held);
    let err = reserving.join().unwrap().unwrap_err();
    assert!(matches!(err, MError::Quota(_)), "{err}");
    assert_eq!(h.m.get(&b.id).unwrap().state, b.state, "refused, as it was");
    assert_eq!(h.m.get(&running.id).unwrap().state, state::RUNNING);
}

#[tokio::test]
async fn a_create_that_starts_is_held_to_the_quota_as_it_is_when_it_is_recorded() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let running = h.m.create_made(h.request("keeps-running")).await.unwrap();
    // The namespace as a create read it, before the hold was acknowledged.
    let read = h.m.namespace_of("t1").unwrap();
    h.m.set_quota("t1", hold(), None).await.unwrap();
    let mut rec = h.m.entry(&running.id).unwrap().snapshot();
    rec.id = "m_newmachine00".into();
    rec.name = "new".into();
    let refused = h.m.add_machine(rec, &read).err().expect("refused");
    assert!(matches!(refused, MError::Quota(_)), "{refused}");
    assert_eq!(h.m.list(Some("t1"), &[]).len(), 1, "nothing recorded");
    assert_eq!(h.m.get(&running.id).unwrap().state, state::RUNNING);
}

#[tokio::test]
async fn a_start_of_a_creating_machine_reads_the_quota_after_the_machines_lock_not_before() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let mut req = h.request("b");
    req.start = Some(false);
    let b = h.m.create_made(req).await.unwrap();
    let running = h.m.create_made(h.request("keeps-running")).await.unwrap();
    let e = h.m.entry(&b.id).unwrap();
    let held = h.m.inner.machines.lock().unwrap();
    let (m, entry) = (h.m.clone(), e.clone());
    let accepting = std::thread::spawn(move || m.creating(&entry));
    std::thread::sleep(Duration::from_millis(300));
    h.m.inner
        .namespaces
        .lock()
        .unwrap()
        .get_mut("t1")
        .unwrap()
        .rec
        .quota = hold();
    drop(held);
    let err = accepting.join().unwrap().unwrap_err();
    assert!(matches!(err, MError::Quota(_)), "{err}");
    assert!(!e.snapshot().start, "not accepted");
    assert_eq!(h.m.get(&running.id).unwrap().state, state::RUNNING);
}

#[tokio::test]
async fn a_running_machine_moved_into_a_namespace_that_takes_a_hold_mid_move_is_not_started_again()
{
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    h.namespace("t2");
    let moving = h.m.create_made(h.request("moving")).await.unwrap();
    let running = h.m.create_made(h.request("keeps-running")).await.unwrap();
    // The move is held at its destination's network step, after it was admitted.
    *h.host.pause_network.lock().unwrap() = Some(("clear", "10.64.2.2".into()));
    let (m, id) = (h.m.clone(), moving.id.clone());
    let move_ = tokio::spawn(async move { m.move_machine(&id, "t2", None).await });
    tokio::time::timeout(Duration::from_secs(3), h.host.network_started.notified())
        .await
        .unwrap();
    h.m.set_quota("t2", hold(), None).await.unwrap();
    *h.host.pause_network.lock().unwrap() = None;
    h.host.network_release.notify_one();
    // Its restart is a start like any other: refused by the quota as it is.
    let err = move_.await.unwrap().unwrap_err();
    assert!(matches!(err, MError::Quota(_)), "{err}");
    let after = h.m.get(&moving.id).unwrap();
    assert_eq!(
        (after.namespace.as_str(), after.state.as_str()),
        ("t2", state::STOPPED)
    );
    assert_eq!(h.m.get(&running.id).unwrap().state, state::RUNNING);
}

#[tokio::test]
async fn a_move_is_judged_at_its_commit_by_the_quota_of_its_destination_as_it_is_then() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    h.namespace("t2");
    let moving = h.m.create_made(h.request("moving")).await.unwrap();
    let from = h.m.get(&moving.id).unwrap().namespace;
    // The destination was read when the move began; its network is being readied.
    *h.host.pause_network.lock().unwrap() = Some(("clear", "10.64.2.2".into()));
    let (m, id) = (h.m.clone(), moving.id.clone());
    let move_ = tokio::spawn(async move { m.move_machine(&id, "t2", None).await });
    tokio::time::timeout(Duration::from_secs(3), h.host.network_started.notified())
        .await
        .unwrap();
    let none = api::Quota {
        machines: Some(0),
        ..Default::default()
    };
    h.m.set_quota("t2", none, None).await.unwrap();
    *h.host.pause_network.lock().unwrap() = None;
    h.host.network_release.notify_one();
    let err = move_.await.unwrap().unwrap_err();
    assert!(matches!(err, MError::Quota(_)), "{err}");
    let after = h.m.get(&moving.id).unwrap();
    assert_eq!(after.namespace, from, "the machine stayed where it was");
    assert_eq!(h.m.quota("t2").await.unwrap().used.machines, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writers_of_one_version_have_exactly_one_winner() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.namespace("t1");
    let at = h.m.quota("t1").await.unwrap().version;
    let mut tasks = tokio::task::JoinSet::new();
    for n in 1..=8 {
        let m = h.m.clone();
        tasks.spawn(async move { (n, m.set_quota("t1", limits(n), Some(at)).await) });
    }
    let mut won = Vec::new();
    while let Some(done) = tasks.join_next().await {
        match done.unwrap() {
            (n, Ok(q)) => won.push((n, q)),
            (_, Err(e)) => assert!(matches!(e, MError::QuotaMoved(_)), "{e:?}"),
        }
    }
    assert_eq!(won.len(), 1, "{won:?}");
    let (n, q) = &won[0];
    assert_eq!(q.version, at + 1);
    let now = h.m.quota("t1").await.unwrap();
    assert_eq!((now.version, now.quota), (at + 1, limits(*n)));
    assert_eq!(stored_rec(&h, "t1").unwrap().quota, limits(*n));
}

#[tokio::test]
async fn a_write_that_lost_its_client_is_judged_when_it_runs() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.namespace("t1");
    let read = h.m.set_quota("t1", limits(1), None).await.unwrap();
    // The turn is held: the reader's write waits for it, and its client gives up.
    let turn = h.m.inner.quota_writes.lock().await;
    let m = h.m.clone();
    let lost = tokio::spawn(async move { m.set_quota("t1", limits(2), Some(read.version)).await });
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(!lost.is_finished());
    // A later write, the operator's, queues behind it.
    let m = h.m.clone();
    let later = tokio::spawn(async move { m.set_quota("t1", limits(5), None).await });
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    drop(turn);
    let first = lost.await.unwrap().unwrap();
    let second = later.await.unwrap().unwrap();
    assert_eq!((first.quota, second.quota), (limits(2), limits(5)));
    assert_eq!(second.version, first.version + 1);
    // The reader that lost its answer asks again with the version it had: the write it
    // made is the quota as it is now, not applied twice and never over the later one.
    let retry = h.m.set_quota("t1", limits(2), Some(read.version)).await;
    let Err(MError::QuotaMoved(now)) = retry else {
        panic!("{retry:?}");
    };
    assert_eq!((now.version, now.quota), (second.version, limits(5)));
}

#[tokio::test]
async fn a_late_conditional_write_does_not_land_over_a_later_one() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.namespace("t1");
    let read = h.m.set_quota("t1", limits(1), None).await.unwrap();
    let turn = h.m.inner.quota_writes.lock().await;
    let m = h.m.clone();
    let later = tokio::spawn(async move { m.set_quota("t1", limits(5), None).await });
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    let m = h.m.clone();
    let late = tokio::spawn(async move { m.set_quota("t1", limits(2), Some(read.version)).await });
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    drop(turn);
    later.await.unwrap().unwrap();
    let late = late.await.unwrap();
    assert!(matches!(late, Err(MError::QuotaMoved(_))), "{late:?}");
    assert_eq!(h.m.quota("t1").await.unwrap().quota, limits(5));
}

#[tokio::test]
async fn a_write_waits_for_a_namespace_delete_and_is_judged_after_it() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.namespace("t1");
    let read = h.m.set_quota("t1", limits(1), None).await.unwrap();
    let deleting = h.m.inner.namespace_lifecycle.write().await;
    let m = h.m.clone();
    let pending =
        tokio::spawn(async move { m.set_quota("t1", limits(2), Some(read.version)).await });
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(!pending.is_finished(), "held by the delete's guard");
    h.m.inner.namespaces.lock().unwrap().remove("t1");
    h.m.inner
        .store
        .delete_durable(crate::store::NAMESPACES, "t1")
        .unwrap();
    drop(deleting);
    let landed = pending.await.unwrap();
    assert!(matches!(landed, Err(MError::NotFound)), "{landed:?}");
    assert!(stored_rec(&h, "t1").is_none(), "nothing made");
}

#[tokio::test]
async fn a_record_from_before_versions_is_given_one_at_load_and_never_goes_back_to_none() {
    let h = harness("10.64.0.0/22", 4096).await;
    // As an older daemon wrote it: no version.
    h.m.inner
        .store
        .put(
            crate::store::NAMESPACES,
            "t1",
            &json!({"id": "t1", "subnet_index": 1, "created_at": Utc::now(), "quota": {"machines": 4}}),
        )
        .unwrap();
    h.m.load().unwrap();
    let now = h.m.quota("t1").await.unwrap();
    assert_ne!(now.version, 0, "a reader can hold it");
    assert_eq!(now.version % 2, 1);
    assert_eq!(
        stored_rec(&h, "t1").unwrap().quota_version,
        now.version,
        "durably"
    );
    let put =
        h.m.set_quota("t1", limits(5), Some(now.version))
            .await
            .unwrap();
    assert_eq!(put.version, now.version + 1);
    // Loaded again, it keeps the one it has.
    h.m.load().unwrap();
    assert_eq!(h.m.quota("t1").await.unwrap().version, put.version);
    // The last number wraps to 1, not to 0.
    let mut t = h.m.namespace_of("t1").unwrap();
    t.rec.quota_version = u64::MAX;
    h.m.inner.namespaces.lock().unwrap().insert("t1".into(), t);
    let wrapped =
        h.m.set_quota("t1", limits(6), Some(u64::MAX))
            .await
            .unwrap();
    assert_eq!(wrapped.version, 1);
}

fn rename(h: &Harness, id: &str) -> tokio::task::JoinHandle<Result<api::MoveResult, MError>> {
    let (m, id) = (h.m.clone(), id.to_owned());
    tokio::spawn(async move { m.move_machine(&id, "t2", None).await })
}

async fn settle() {
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn a_rename_waits_for_the_quota_turn_and_a_write_after_it_is_judged_after_it() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let first = h.m.set_quota("t1", limits(3), None).await.unwrap();
    let a = h.m.create_made(h.request("a")).await.unwrap();
    let turn = h.m.inner.quota_writes.lock().await;
    let moving = rename(&h, &a.id);
    settle().await;
    assert!(
        !moving.is_finished(),
        "the rename holds back for a quota write in flight"
    );
    assert!(h.m.namespace("t1").is_ok(), "nothing moved yet");
    let m = h.m.clone();
    let late = tokio::spawn(async move { m.set_quota("t1", limits(7), Some(first.version)).await });
    settle().await;
    drop(turn);
    moving.await.unwrap().unwrap();
    let late = late.await.unwrap();
    assert!(matches!(late, Err(MError::NotFound)), "{late:?}");
    let t2 = h.m.quota("t2").await.unwrap();
    assert_eq!(
        (t2.quota, t2.version),
        (limits(3), first.version),
        "the rename changed nothing"
    );
}

#[tokio::test]
async fn a_rename_that_could_not_be_written_is_fenced_until_a_restart_resolves_which_name_holds_the_quota(
) {
    let mut failed_at = Vec::new();
    // The syncs the rename lets pass before one fails: its fence, then the destination's record,
    // the machine's, its endpoints' and the source's removal.
    for pass in 1..=5 {
        let h = harness("10.64.0.0/22", 4096).await;
        h.ready().await;
        let first = h.m.set_quota("t1", limits(3), None).await.unwrap();
        let a = h.m.create_made(h.request("a")).await.unwrap();
        h.m.inner.store.fail_sync_after.store(pass, Relaxed);
        h.m.inner.store.fail_next_sync.store(true, Relaxed);
        let moved = rename(&h, &a.id).await.unwrap();
        h.m.inner.store.fail_next_sync.store(false, Relaxed);
        // A failure after the records (the execution fence's) leaves them whole and nothing to resolve.
        if moved.is_ok() || h.m.inner.rename_unresolved.lock().unwrap().is_empty() {
            continue;
        }
        failed_at.push(pass);
        // Neither name answers, whatever the syncs after it do: no hold on the destination is
        // acknowledged, and the source's quota is not certified either.
        for _ in 0..2 {
            for name in ["t1", "t2"] {
                let read = h.m.quota(name).await;
                assert!(
                    matches!(read, Err(MError::QuotaUnsynced(_))),
                    "{pass} {name}: {read:?}"
                );
                let held = h.m.set_quota(name, hold(), Some(first.version)).await;
                assert!(
                    matches!(held, Err(MError::QuotaUnsynced(_))),
                    "{pass} {name}: {held:?}"
                );
                let plain = h.m.set_quota(name, hold(), None).await;
                assert!(
                    matches!(plain, Err(MError::QuotaUnsynced(_))),
                    "{pass} {name}: {plain:?}"
                );
            }
        }
        // The name the machine left is not made again over the record that may hold a quota,
        // and neither name is removed, until a restart.
        let remade = h.m.create_made(h.request("b")).await;
        assert!(
            matches!(remade, Err(MError::QuotaUnsynced(_))),
            "{pass}: {:?}",
            remade.map(|m| m.id)
        );
        let mut into = h.request("d");
        into.namespace = "t2".into();
        let created = h.m.create_made(into).await;
        assert!(
            matches!(created, Err(MError::QuotaUnsynced(_))),
            "{pass}: {:?}",
            created.map(|m| m.id)
        );
        serve_all(&h);
        let mut other = h.request("c");
        other.namespace = "t9".into();
        let c = h.m.create_made(other).await.unwrap();
        for name in ["t1", "t2"] {
            let moved_in = h.m.move_machine(&c.id, name, None).await;
            assert!(
                matches!(moved_in, Err(MError::QuotaUnsynced(_))),
                "{pass} {name}: {:?}",
                moved_in.map(|m| m.machine.id)
            );
        }
        for name in ["t1", "t2"] {
            let removed = h.m.delete_namespace(name).await;
            assert!(
                matches!(removed, Err(MError::QuotaUnsynced(_))),
                "{pass} {name}: {removed:?}"
            );
        }
        // A new process, over what reached the disk and nothing the old one did afterwards.
        h.m.inner.machines.lock().unwrap().clear();
        h.m.inner.namespaces.lock().unwrap().clear();
        h.m.inner.launch_holds.lock().unwrap().clear();
        *h.m.inner.assignments.lock().unwrap() = Default::default();
        h.m.inner.quota_unsynced.lock().unwrap().clear();
        h.m.inner.rename_unresolved.lock().unwrap().clear();
        h.m.load().unwrap();
        let mut kept = Vec::new();
        for name in ["t1", "t2"] {
            if let Ok(q) = h.m.quota(name).await {
                assert_eq!(
                    (q.version, q.quota),
                    (first.version, limits(3)),
                    "{pass} {name}"
                );
                kept.push(name);
            }
        }
        assert_eq!(kept.len(), 1, "{pass}: one name holds the quota: {kept:?}");
        assert_eq!(
            h.m.get(&a.id).unwrap().namespace,
            kept[0],
            "{pass}: the machine's"
        );
    }
    assert!(
        failed_at.contains(&1) && failed_at.len() >= 2,
        "a failure at the destination's record and at a later one: {failed_at:?}"
    );
}

// Ordered by the turn: it is held while the write and then the rename queue for it, each
// settled before the next is spawned, and a tokio mutex hands it on in that order. The test
// needs the current-thread runtime for the settling to be deterministic.
#[tokio::test(flavor = "current_thread")]
async fn a_write_ahead_of_a_rename_goes_with_the_namespace() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let first = h.m.set_quota("t1", limits(3), None).await.unwrap();
    let a = h.m.create_made(h.request("a")).await.unwrap();
    let turn = h.m.inner.quota_writes.lock().await;
    let m = h.m.clone();
    let write =
        tokio::spawn(async move { m.set_quota("t1", limits(7), Some(first.version)).await });
    settle().await;
    let moving = rename(&h, &a.id);
    settle().await;
    drop(turn);
    let wrote = write.await.unwrap().unwrap();
    moving.await.unwrap().unwrap();
    let t2 = h.m.quota("t2").await.unwrap();
    assert_eq!(
        (t2.quota, t2.version),
        (limits(7), wrote.version),
        "carried over whole"
    );
    assert_eq!(stored_rec(&h, "t2").unwrap().quota_version, wrote.version);
    assert!(
        stored_rec(&h, "t1").is_none(),
        "no record left under the old name"
    );
}
