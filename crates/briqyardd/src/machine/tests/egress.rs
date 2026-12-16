use super::*;

pub(super) async fn assert_diagnostic_egress(h: &Harness, id: &str) {
    use axum::{body, http::Request, http::StatusCode};
    use tower::ServiceExt;

    assert!(h.m.recovery_fault().is_some());
    let router = crate::api::router(Arc::new(crate::api::AppState {
        mgr: h.m.clone(),
        token: String::new(),
        metrics_token: String::new(),
        loopback: true,
        openapi: "",
        tls_fingerprint: String::new(),
    }));
    for path in ["/v1/egress-signals", "/v1/events"] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .body(body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = body::to_bytes(response.into_body(), 8192).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<api::ApiError>(&body).unwrap().code,
            "capacity"
        );
    }
    let metrics = h.m.metrics();
    assert!(metrics
        .lines()
        .any(|l| l == "briqyard_egress_detector_up 0"));
    for reading in ["exact", "lower_bound", "none"] {
        assert!(metrics
            .lines()
            .any(|l| l
                == format!("briqyard_egress_detector_windows_total{{reading=\"{reading}\"}} 0")));
    }
    assert!(metrics.contains(&format!("briqyard_machine_state{{machine=\"{id}\"")));
    for series in [
        "internet_new_flows_total",
        "internet_out_packets_total",
        "internet_destinations",
        "egress_signal",
    ] {
        assert!(
            !metrics.contains(&format!("briqyard_machine_{series}{{machine=\"{id}\"")),
            "published {series} without coverage"
        );
    }
}

#[tokio::test]
async fn diagnostic_egress_does_not_measure_read_only_or_failed_backing_recovery() {
    for read_only in [true, false] {
        let h = harness("10.64.0.0/22", 4096).await;
        let id = "m_unverified";
        let entry = h.add(id, state::RUNNING, 256);
        entry.rec.lock().unwrap().egress_tag = Some(97);
        h.m.save(&entry).unwrap();
        h.m.inner.machines.lock().unwrap().clear();
        h.host.refuse_recovery.store(true, Relaxed);
        if read_only {
            h.m.load_records(true).unwrap();
            let error = h.m.inner.vmm.initialize_recovery(&[]).await.unwrap_err();
            h.m.recovery_failed("native recovery barrier", error);
        } else {
            h.m.load_backing_at_start().await.unwrap();
        }
        assert!(h.m.rules().unwrap().egress_tags.is_empty());
        assert_eq!(h.stored(id).unwrap().egress_tag, Some(97));
        assert_eq!(h.m.inner.egress_tags.lock().unwrap().high_water, 0);
        assert!(h.egress_counter_tags().is_empty());
        assert_diagnostic_egress(&h, id).await;
    }
}

async fn fail_start_after_attach(h: &Harness) -> (api::Machine, u32) {
    let mut request = h.request("bad-config");
    request.start = Some(false);
    let machine = h.m.create_made(request).await.unwrap();
    let drive = h.m.inner.cfg.run_dir().join(&machine.id).join("config.tar");
    std::fs::create_dir_all(&drive).unwrap();
    *h.host.pause_network.lock().unwrap() = Some(("attached", machine.ip.clone()));
    h.host.refuse_detach.store(true, Relaxed);

    let observe_attachment = async {
        tokio::time::timeout(Duration::from_secs(3), h.host.network_started.notified())
            .await
            .expect("network attachment did not complete");
        let tag = h.stored(&machine.id).unwrap().egress_tag.unwrap();
        assert!(h.egress_counter_tags().contains(&tag));
        assert!(raise_packets(h, &machine, tag).is_some());
        *h.host.pause_network.lock().unwrap() = None;
        h.host.network_release.notify_one();
        tag
    };
    let (result, tag) = tokio::join!(h.m.start(&machine.id, None), observe_attachment);
    let err = result.unwrap_err();
    assert!(format!("{err:#}").contains("config.tar"), "{err:#}");
    assert!(!h
        .host
        .procs
        .lock()
        .unwrap()
        .iter()
        .any(|p| p.id == machine.id));
    let record = h.stored(&machine.id).unwrap();
    assert_eq!(record.state, state::ERROR);
    assert_eq!(record.egress_tag, None);
    assert!(h.m.events().egress_signals().unwrap().raised.is_empty());
    assert!(raise_packets(h, &machine, tag).is_none());
    std::fs::remove_dir(&drive).unwrap();
    (machine, tag)
}

fn raise_packets(h: &Harness, machine: &api::Machine, tag: u32) -> Option<u64> {
    h.m.events().raise_egress(
        &machine.id,
        &machine.namespace,
        tag,
        "packets",
        json!({"signal": "packets", "value": 20, "threshold": 10}),
    )
}

#[tokio::test]
async fn failed_start_revokes_its_counters_before_retry() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let other = h.m.create_made(h.request("other")).await.unwrap();
    let other_tag = h.stored(&other.id).unwrap().egress_tag.unwrap();
    let (machine, old_tag) = fail_start_after_attach(&h).await;

    let retry = h.m.start(&machine.id, None).await;
    assert!(retry.is_err(), "a new run must wait for revocation");
    assert_eq!(h.stored(&machine.id).unwrap().state, state::ERROR);
    assert!(raise_packets(&h, &machine, old_tag).is_none());
    assert_eq!(h.egress_counter_tags(), [other_tag, old_tag].into());

    h.host.refuse_detach.store(false, Relaxed);
    let restarted = h.m.start(&machine.id, None).await.unwrap();
    assert_eq!(restarted.state, state::RUNNING);
    let new_tag = h.stored(&machine.id).unwrap().egress_tag.unwrap();
    assert!(new_tag > old_tag);
    assert_eq!(h.egress_counter_tags(), [other_tag, new_tag].into());
    assert!(raise_packets(&h, &machine, old_tag).is_none());
    assert!(raise_packets(&h, &machine, new_tag).is_some());
}

#[tokio::test]
async fn failed_start_revokes_its_counters_before_destroy_releases_the_address() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let other = h.m.create_made(h.request("other")).await.unwrap();
    let other_tag = h.stored(&other.id).unwrap().egress_tag.unwrap();
    let (machine, old_tag) = fail_start_after_attach(&h).await;

    assert!(h.m.destroy(&machine.id, None).await.is_err());
    assert_eq!(h.stored(&machine.id).unwrap().state, state::DESTROYING);
    assert_eq!(h.egress_counter_tags(), [other_tag, old_tag].into());

    h.host.refuse_detach.store(false, Relaxed);
    h.m.destroy(&machine.id, None).await.unwrap();
    assert!(h.stored(&machine.id).is_none());
    assert_eq!(h.egress_counter_tags(), [other_tag].into());
    assert!(raise_packets(&h, &machine, old_tag).is_none());
}

#[tokio::test]
async fn tags_follow_start_restore_and_retirement() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let first = h.m.create_made(h.request("first")).await.unwrap();
    let second = h.m.create_made(h.request("second")).await.unwrap();
    assert_eq!(h.stored(&first.id).unwrap().egress_tag, Some(1));
    assert_eq!(h.stored(&second.id).unwrap().egress_tag, Some(2));
    let raised = h.m.events().raise_egress(
        &first.id,
        &first.namespace,
        1,
        "new_flows",
        serde_json::json!({"value": 20, "threshold": 10, "sample": []}),
    );
    assert!(raised.is_some());
    let before_clear = h.stored(&first.id).unwrap().version;
    assert!(h.m.events().clear_egress(
        &first.id,
        "new_flows",
        raised.expect("the live binding accepts the raise"),
    ));
    assert_eq!(
        h.stored(&first.id).unwrap().version,
        before_clear,
        "the clear does not add a machine-version transition"
    );
    assert!(h
        .m
        .events()
        .raise_egress(
            &first.id,
            &first.namespace,
            1,
            "new_flows",
            serde_json::json!({"value": 20, "threshold": 10, "sample": []}),
        )
        .is_some());
    h.m.stop(&first.id, Duration::from_secs(3), false, None)
        .await
        .unwrap();
    assert_eq!(h.stored(&first.id).unwrap().egress_tag, None);
    let third = h.m.create_made(h.request("third")).await.unwrap();
    h.m.stop(&third.id, Duration::from_secs(3), false, None)
        .await
        .unwrap();
    assert!(h.m.events().egress_signals().unwrap().raised.is_empty());
    assert!(h
        .m
        .events()
        .raise_egress(
            &first.id,
            &first.namespace,
            1,
            "new_flows",
            serde_json::json!({"value": 20, "threshold": 10, "sample": []}),
        )
        .is_none());

    let adopted = h.add("m_adopted", state::RUNNING, 256);
    adopted.rec.lock().unwrap().ip = "10.64.1.99".into();
    h.m.restore_egress_tags().unwrap();
    assert_eq!(adopted.snapshot().egress_tag, Some(4));
    assert_eq!(h.stored("m_adopted").unwrap().egress_tag, Some(4));
    assert_eq!(h.stored(&second.id).unwrap().egress_tag, Some(2));

    *h.m.inner.egress_tags.lock().unwrap() = crate::machine::egress::Tags {
        high_water: crate::machine::egress::MAX_TAG,
    };
    let unmeasured = h.m.create_made(h.request("unmeasured")).await.unwrap();
    assert_eq!(unmeasured.state, state::RUNNING);
    assert_eq!(h.stored(&unmeasured.id).unwrap().egress_tag, None);
}

#[test]
fn only_unambiguous_running_bindings_are_restored() {
    let mut records = Vec::new();
    for (id, ip, tag) in [
        ("m_a", "10.64.1.2", 1),
        ("m_b", "10.64.1.3", 2),
        ("m_c", "10.64.1.2", 3),
        ("m_d", "10.64.1.4", 2),
        ("m_e", "not-an-address", 5),
        ("m_f", "10.64.1.6", 0x8000_0000),
        ("m_g", "10.64.1.7", 7),
    ] {
        let mut record = record();
        record.id = id.into();
        record.state = state::RUNNING.into();
        record.ip = ip.into();
        record.egress_tag = Some(tag);
        records.push(record);
    }
    assert_eq!(
        crate::machine::network::startup_egress_bindings(&records)
            .into_iter()
            .map(|binding| (binding.ip, binding.tag))
            .collect::<Vec<_>>(),
        [("10.64.1.7".into(), 7)]
    );
    let live = crate::machine::egress::unique_bindings(
        records
            .iter()
            .filter(|record| matches!(record.state.as_str(), state::STARTING | state::RUNNING)),
    );
    assert_eq!(
        live.into_iter()
            .map(|binding| binding.id)
            .collect::<Vec<_>>(),
        ["m_g"]
    );
    records[6].state = state::STOPPED.into();
    assert!(crate::machine::network::startup_egress_bindings(&records).is_empty());
}

#[tokio::test]
async fn restored_egress_binding_survives_failed_revoke_until_destroy() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let other = h.m.create_made(h.request("other")).await.unwrap();
    let other_tag = h.stored(&other.id).unwrap().egress_tag.unwrap();
    let restored = h.add("m_restored", state::RUNNING, 256);
    {
        let mut r = restored.rec.lock().unwrap();
        r.ip = "10.64.1.99".into();
        r.egress_tag = Some(311);
    }
    h.m.restore_egress_tags().unwrap();
    let restored_tags = h.m.rules().unwrap().egress_tags;
    assert!(restored_tags.contains(&("10.64.1.99".to_owned(), 311)));
    assert_eq!(h.m.inner.egress_tags.lock().unwrap().high_water, 311);
    *h.host.egress_counters.lock().unwrap() = restored_tags
        .into_iter()
        .map(|(_, tag)| (tag, (0, 0)))
        .collect();
    h.host.refuse_detach.store(true, Relaxed);
    assert!(h.m.unplug("m_restored", "10.64.1.99").await.is_err());
    restored.set_state(state::ERROR, |_| None);
    assert_eq!(restored.snapshot().egress_tag, None);
    assert!(h.egress_counter_tags().contains(&311));
    h.host.refuse_detach.store(false, Relaxed);
    h.m.destroy("m_restored", None).await.unwrap();
    assert_eq!(h.egress_counter_tags(), [other_tag].into());
}

#[tokio::test]
async fn unadmitted_egress_tag_is_not_authority_to_revoke_another_run() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let other = h.m.create_made(h.request("other")).await.unwrap();
    let other_tag = h.stored(&other.id).unwrap().egress_tag.unwrap();
    let counts = (13, 517);
    *h.host
        .egress_counters
        .lock()
        .unwrap()
        .get_mut(&other_tag)
        .unwrap() = counts;
    for (start, exhausted) in [(false, false), (true, false), (true, true)] {
        let mut request = h.request("unadmitted");
        request.start = Some(false);
        let machine = h.m.create_made(request).await.unwrap();
        let entry = h.m.entry(&machine.id).unwrap();
        h.m.save_edit(&entry, |r| {
            r.state = state::ERROR.into();
            r.egress_tag = Some(other_tag);
            true
        })
        .unwrap();
        assert!(!h
            .m
            .rules()
            .unwrap()
            .egress_tags
            .iter()
            .any(|(ip, _)| ip == &machine.ip));
        if start {
            if exhausted {
                h.m.inner.egress_tags.lock().unwrap().high_water = crate::machine::egress::MAX_TAG;
            }
            assert_eq!(
                h.m.start(&machine.id, None).await.unwrap().state,
                state::RUNNING
            );
            let rows = h.host.egress_counters.lock().unwrap().clone();
            assert_eq!(rows.get(&other_tag), Some(&counts));
            let tag = h.stored(&machine.id).unwrap().egress_tag;
            if exhausted {
                assert_eq!(tag, None);
                assert_eq!(rows.len(), 1);
            } else {
                let tag = tag.unwrap();
                assert!(tag > other_tag);
                assert_eq!(rows.get(&tag), Some(&(0, 0)));
                assert_eq!(rows.len(), 2);
            }
        }
        h.m.destroy(&machine.id, None).await.unwrap();
        assert_eq!(
            *h.host.egress_counters.lock().unwrap(),
            [(other_tag, counts)].into()
        );
    }
}

#[tokio::test]
async fn an_uncommitted_start_only_withholds_the_egress_snapshot() {
    use axum::{body, http::Request, http::StatusCode};
    use tower::ServiceExt;

    let h = harness("10.64.0.0/22", 4096).await;
    let events = h.m.events();
    events.emit(Ev::normal(reason::CREATED, "test event"));
    events.refuse_lines();
    assert!(events
        .emit(Ev::normal(reason::HOST_STARTED, "restarted"))
        .is_none());
    let router = crate::api::router(Arc::new(crate::api::AppState {
        mgr: h.m.clone(),
        token: String::new(),
        metrics_token: "metrics-only".into(),
        loopback: true,
        openapi: "",
        tls_fingerprint: String::new(),
    }));
    let get = |path| {
        router.clone().oneshot(
            Request::builder()
                .uri(path)
                .body(body::Body::empty())
                .unwrap(),
        )
    };
    let response = get("/v1/egress-signals").await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = body::to_bytes(response.into_body(), 8192).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<api::ApiError>(&body).unwrap().code,
        "egress_snapshot_unavailable"
    );
    let response = get("/v1/events").await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[api::LOG_HEADER], events.log_id());
    events.allow_lines();
    events.retry_egress_events();
    let response = get("/v1/egress-signals").await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body::to_bytes(response.into_body(), 8192).await.unwrap();
    let snapshot: api::EgressSignals = serde_json::from_slice(&body).unwrap();
    assert!(snapshot.raised.is_empty());
    assert!(h
        .m
        .metrics()
        .lines()
        .any(|line| line == "briqyard_egress_detector_up 0"));
    assert_eq!(snapshot.log_id, events.log_id());
    assert_eq!(
        snapshot.seq,
        events.read(0, &Default::default(), 10).unwrap().next
    );
}

#[tokio::test]
async fn direct_destroy_retires_an_inflight_observation_and_retries_a_failed_clear() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let machine = h.m.create_made(h.request("test")).await.unwrap();
    let tag = h.stored(&machine.id).unwrap().egress_tag.unwrap();
    let events = h.m.events();
    let data = serde_json::json!({"signal": "packets", "value": 20, "threshold": 10});
    let raise = events
        .raise_egress(
            &machine.id,
            &machine.namespace,
            tag,
            "packets",
            data.clone(),
        )
        .unwrap();
    events.refuse_lines();
    h.m.destroy(&machine.id, None).await.unwrap();
    assert!(h.stored(&machine.id).is_none());
    assert_eq!(events.egress_signals().unwrap().raised[0].raised_seq, raise);
    events.allow_lines();
    assert!(events
        .raise_egress(
            &machine.id,
            &machine.namespace,
            tag,
            "new_flows",
            data.clone()
        )
        .is_none());
    events.retry_egress_events();
    assert!(events.egress_signals().unwrap().raised.is_empty());
    let page = events.read(raise, &Default::default(), 100).unwrap();
    let clears: Vec<_> = page
        .events
        .iter()
        .filter(|ev| ev.reason == reason::EGRESS_SIGNAL_CLEARED)
        .collect();
    assert_eq!(clears.len(), 1);
    assert_eq!(clears[0].data.as_ref().unwrap()["raised_seq"], raise);
}
