//! `dispatched: false` on a create's `capacity` refusal (ADR 0190): on the fleet's own, made
//! before any host was asked, and never on a host's answer.

use super::*;

async fn create(f: &Fleet, namespace: &str, name: &str, memory_mb: u32) -> serde_json::Value {
    let (status, _, body) = call(
        &f.st,
        "POST",
        "/v1/machines",
        &f.st.cfg.token,
        Some(create_body(namespace, name, memory_mb)),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let body = json(&body);
    assert_eq!(body["code"], "capacity", "{body}");
    body
}

#[tokio::test]
async fn a_create_no_host_has_room_for_is_marked_and_reaches_none() {
    let (f, ds) = fleet_with_daemons(2).await;
    let body = create(&f, "ns", "a", daemon::DAEMON_MEMORY_MB * 2).await;
    assert_eq!(body["dispatched"], false, "{body}");
    assert!(ds.iter().all(|d| d.stub.creates.lock().unwrap().is_empty()));
    assert_eq!(pinned(&f.st, "ns"), None);
}

#[tokio::test]
async fn a_create_refused_for_its_pinned_hosts_pressure_is_marked() {
    let (f, ds) = fleet_with_daemons(1).await;
    let (status, _, body) = call(
        &f.st,
        "POST",
        "/v1/machines",
        &f.st.cfg.token,
        Some(create_body("ns", "a", 512)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let host = pinned(&f.st, "ns").unwrap();
    f.st.reg
        .lock()
        .unwrap()
        .hosts
        .get_mut(&host)
        .unwrap()
        .conditions = vec![pressure(api::condition::MEMORY_PRESSURE, true)];
    let body = create(&f, "ns", "b", 512).await;
    assert_eq!(body["dispatched"], false, "{body}");
    assert_eq!(ds[0].stub.creates.lock().unwrap().len(), 1);
}

/// The host was asked: whatever it answers, and whatever it claims, the refusal is unmarked.
#[tokio::test]
async fn a_capacity_refusal_after_a_dispatch_never_carries_the_mark() {
    let (f, ds) = fleet_with_daemons(1).await;
    for claim in [None, Some(false)] {
        let mut answer = serde_json::json!({"code": "capacity", "error": "the host has no room"});
        if let Some(claim) = claim {
            answer["dispatched"] = claim.into();
        }
        *ds[0].stub.create_answer.lock().unwrap() = Some((StatusCode::SERVICE_UNAVAILABLE, answer));
        let body = create(&f, "ns", "a", 512).await;
        assert_eq!(body.get("dispatched"), None, "{body}");
        assert_eq!(body["error"], "the host has no room", "{body}");
    }
    assert_eq!(ds[0].stub.creates.lock().unwrap().len(), 2);
}

/// Nested past what serde reads, and not past what another JSON reader does.
#[tokio::test]
async fn a_hosts_claim_in_a_body_the_fleet_cannot_read_is_not_relayed_as_a_field() {
    let (f, ds) = fleet_with_daemons(1).await;
    let deep = (0..200).fold(serde_json::json!(1), |v, _| serde_json::json!([v]));
    *ds[0].stub.create_answer.lock().unwrap() = Some((
        StatusCode::SERVICE_UNAVAILABLE,
        serde_json::json!({"code": "capacity", "dispatched": false, "deep": deep}),
    ));
    let (status, _, body) = call(
        &f.st,
        "POST",
        "/v1/machines",
        &f.st.cfg.token,
        Some(create_body("ns", "a", 512)),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let body = json(&body);
    assert_eq!(body.get("dispatched"), None, "{body}");
    assert_eq!(body.get("code"), None, "{body}");
}

/// Refusals counted, over every region and resource.
pub(super) fn refused(f: &Fleet) -> u64 {
    let reg = f.st.reg.lock().unwrap();
    signals::regions(&reg, &f.st.policy, &f.st.refusals)
        .iter()
        .map(|r| {
            let u = &r.unschedulable;
            u.memory + u.cpu + u.disk + u.pressure
        })
        .sum()
}

async fn send(
    f: &Fleet,
    will_retry: bool,
    method: &str,
    path: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let extra: &[(&str, &str)] = match will_retry {
        true => &[("x-briqyard-will-retry", "true")],
        false => &[],
    };
    let peer = std::net::IpAddr::from([127, 0, 0, 1]);
    let token = &f.st.cfg.token;
    let (status, _, text) = call_with(&f.st, peer, extra, method, path, token, Some(body)).await;
    (status, json(&text))
}

#[tokio::test]
async fn a_create_the_caller_will_retry_is_not_counted() {
    let (f, _ds) = fleet_with_daemons(1).await;
    let request = create_body("ns", "a", daemon::DAEMON_MEMORY_MB * 2);
    for (will_retry, counted) in [(true, 0), (true, 0), (false, 1)] {
        let (status, body) = send(&f, will_retry, "POST", "/v1/machines", request.clone()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["dispatched"], false, "{body}");
        assert_eq!(refused(&f), counted);
    }
}

#[tokio::test]
async fn an_admission_the_caller_will_retry_is_not_counted() {
    use placement_admission::{both, cfg, fill, path, put_host};
    let f = fleet(cfg());
    for (id, region) in [("h1", "bhs"), ("h2", "gra")] {
        put_host(&f, id, region, 10_000, 1_000);
        fill(&f, id);
    }
    for (will_retry, counted) in [(true, 0), (false, 2)] {
        let request = both(&["bhs", "gra"]);
        let (status, body) = send(&f, will_retry, "PUT", &path("ns", "req_one"), request).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(refused(&f), counted);
    }
}

/// The host was asked, so the caller is promised nothing and may not ask again.
#[tokio::test]
async fn a_hosts_refusal_is_counted_whatever_the_caller_says() {
    let (f, ds) = fleet_with_daemons(1).await;
    ds[0].stub.add("t0", "big", 50_000);
    poll_static_hosts_once(&f.st).await;
    let request = create_body("t0", "more", 20_000);
    let (status, body) = send(&f, true, "POST", "/v1/machines", request).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body.get("dispatched"), None, "{body}");
    assert_eq!(refused(&f), 1);
}

#[tokio::test]
async fn a_full_hosts_refusal_of_a_plain_create_is_not_counted_only_with_the_host_retry_promise() {
    let (f, ds) = fleet_with_daemons(1).await;
    let source = ds[0].stub.add("t0", "big", 50_000);
    poll_static_hosts_once(&f.st).await;
    let plain = create_body("t0", "more", 20_000);
    let mut fork = plain.clone();
    fork["fork"] = serde_json::json!({"machine_id": source.id});
    let memory = "the host is full: 50000 MB used of 60000";
    let cpu = "the host is full: 15500 CPU millis used of 16000, 1000 more asked";
    let other = "the host is full: startup: recovery_unresolved";
    let host_retry: &[(&str, &str)] = &[
        ("x-briqyard-will-retry", "true"),
        ("x-briqyard-will-retry-host-memory", "true"),
    ];
    let older: &[(&str, &str)] = &[("x-briqyard-will-retry", "true")];
    let full = StatusCode::SERVICE_UNAVAILABLE;
    let cases = [
        (&plain, full, memory, host_retry, 0),
        (&plain, full, cpu, host_retry, 0),
        (&plain, full, memory, older, 1),
        (&plain, full, memory, &[][..], 2),
        (&plain, full, other, host_retry, 3),
        (&fork, full, memory, host_retry, 4),
        (&plain, StatusCode::CONFLICT, memory, host_retry, 5),
    ];
    for (request, answered, error, headers, counted) in cases {
        *ds[0].stub.create_answer.lock().unwrap() = Some((
            answered,
            serde_json::json!({"code": "capacity", "error": error}),
        ));
        let (status, _, body) = call_with(
            &f.st,
            std::net::IpAddr::from([127, 0, 0, 1]),
            headers,
            "POST",
            "/v1/machines",
            &f.st.cfg.token,
            Some(request.clone()),
        )
        .await;
        assert_eq!(status, answered, "{body}");
        assert_eq!(json(&body)["error"], error, "{body}");
        assert_eq!(refused(&f), counted, "{error} {headers:?}");
    }
}

#[tokio::test]
async fn only_a_proven_fork_memory_refusal_with_an_explicit_retry_promise_is_not_counted() {
    let (f, ds) = fleet_with_daemons(1).await;
    let source = ds[0].stub.add("t0", "big", 50_000);
    poll_static_hosts_once(&f.st).await;
    let mut request = create_body("t0", "fork", 20_000);
    request["fork"] = serde_json::json!({"machine_id": source.id});
    for (proof, promise, counted) in [(true, true, 0), (true, false, 1), (false, true, 2)] {
        *ds[0].stub.create_answer.lock().unwrap() = Some((
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({"code": "capacity", "error": "full", "host_memory_refused": proof}),
        ));
        let mut headers = vec![("x-briqyard-will-retry", "true")];
        if promise {
            headers.push(("x-briqyard-will-retry-host-memory", "true"));
        }
        let (status, answer_headers, body) = call_with(
            &f.st,
            std::net::IpAddr::from([127, 0, 0, 1]),
            &headers,
            "POST",
            "/v1/machines",
            &f.st.cfg.token,
            Some(request.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        let body = json(&body);
        assert_eq!(body["host_memory_refused"], proof);
        assert_eq!(body.get("dispatched"), None);
        assert_eq!(
            answer_headers.get("x-briqyard-fork-memory-refusal"),
            proof.then_some(&HeaderValue::from_static("true"))
        );
        assert_eq!(refused(&f), counted);
    }
}
