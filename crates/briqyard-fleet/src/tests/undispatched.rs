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
