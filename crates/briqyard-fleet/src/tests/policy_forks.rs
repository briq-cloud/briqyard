//! A policy fork's gateway and the fork itself land on the source's host only (ADR 0176).
use super::*;

fn policy() -> serde_json::Value {
    serde_json::json!({
        "policy_format": 1,
        "policy_digest": format!("sha256:{}", "ab".repeat(32)),
        "enforcement_version": 1
    })
}

fn gateway() -> serde_json::Value {
    serde_json::json!({"image": "proxy:1", "port": 3128, "policy": policy()})
}

fn fork(namespace: &str) -> serde_json::Value {
    let mut body = create_body(namespace, "child", 128);
    body["image"] = "".into();
    body["egress"] =
        serde_json::json!({"mode": "via", "via": "gateway", "gateway_policy": policy()});
    body["fork"] = serde_json::json!({
        "machine_id": "m_source",
        "policy_proof": {
            "proof_format": 1, "policy_format": 1, "hosts": ["api.example.com"],
            "source": {"namespace": "parent", "team_id": "team_1", "briq_id": "bq_parent"},
            "target": {"namespace": namespace, "team_id": "team_1", "briq_id": "bq_child"}
        }
    });
    body
}

async fn forks_fleet(on: bool) -> (Fleet, Vec<Running>) {
    let (f, ds) =
        fleet_in_regions_with(&["fsn", "fsn"], |cfg| cfg.placement.policy_forks = on).await;
    // The source on d1, the fuller host: an ordinary placement would pick d2.
    let mut reg = f.st.reg.lock().unwrap();
    reg.machines.insert("m_source".into(), "d1".into());
    let d1 = reg.hosts.get_mut("d1").unwrap();
    d1.used.memory_mb = d1.capacity.memory_mb / 2;
    drop(reg);
    for d in &ds {
        d.stub.calls.lock().unwrap().clear();
    }
    (f, ds)
}

const PUT: &str = "/v1/namespaces/child/gateway?source_machine=m_source";

#[tokio::test]
async fn the_gateway_and_the_fork_go_to_the_sources_host() {
    let (f, ds) = forks_fleet(true).await;
    let (status, _, body) = call(&f.st, "PUT", PUT, "api", Some(gateway())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(json(&body)["host"], "d1", "{body}");
    assert_eq!(f.st.reg.lock().unwrap().namespaces["child"], "d1");
    let (status, headers, body) =
        call(&f.st, "POST", "/v1/machines", "api", Some(fork("child"))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(headers["x-briqyard-host"], "d1");
    assert!(ds[1].stub.creates.lock().unwrap().is_empty());
    let (_, _, body) = call(&f.st, "GET", "/v1/status", "api", None).await;
    assert_eq!(json(&body)["policy_fork_v1"], true);
}

#[tokio::test]
async fn refusals_never_spill_to_another_host() {
    let (f, ds) = forks_fleet(true).await;
    // Unknown source.
    let path = "/v1/namespaces/child/gateway?source_machine=m_unknown";
    let (status, _, body) = call(&f.st, "PUT", path, "api", Some(gateway())).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    // No policy, or with a placement admission.
    let (status, _, _) = call(&f.st, "PUT", PUT, "api", Some(gateway_body())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let with_admission = format!("{PUT}&placement_request_id=p1");
    let (status, _, _) = call(&f.st, "PUT", &with_admission, "api", Some(gateway())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // A fork before its gateway placed the namespace.
    let (status, _, body) = call(&f.st, "POST", "/v1/machines", "api", Some(fork("child"))).await;
    assert_eq!(json(&body)["code"], "other_host", "{status} {body}");
    // A namespace pinned elsewhere.
    f.st.reg
        .lock()
        .unwrap()
        .namespaces
        .insert("child".into(), "d2".into());
    let (_, _, body) = call(&f.st, "PUT", PUT, "api", Some(gateway())).await;
    assert_eq!(json(&body)["code"], "other_host", "{body}");
    f.st.reg.lock().unwrap().namespaces.remove("child");
    // No room on the source's host: refused, never placed on d2.
    {
        let mut reg = f.st.reg.lock().unwrap();
        let d1 = reg.hosts.get_mut("d1").unwrap();
        d1.used.memory_mb = d1.capacity.memory_mb;
    }
    let (status, _, body) = call(&f.st, "PUT", PUT, "api", Some(gateway())).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["code"], "capacity", "{body}");
    assert!(!f.st.reg.lock().unwrap().namespaces.contains_key("child"));
    // A host that does not say it keeps policy forks.
    {
        let mut reg = f.st.reg.lock().unwrap();
        let d1 = reg.hosts.get_mut("d1").unwrap();
        d1.used.memory_mb = 0;
    }
    ds[0].stub.policy_fork.store(false, Ordering::SeqCst);
    let (_, _, body) = call(&f.st, "PUT", PUT, "api", Some(gateway())).await;
    assert_eq!(json(&body)["code"], "capability_unsupported", "{body}");
    assert!(!f.st.reg.lock().unwrap().namespaces.contains_key("child"));
    assert!(ds.iter().all(|d| d.stub.creates.lock().unwrap().is_empty()));
}

#[tokio::test]
async fn a_fleet_with_policy_forks_off_refuses_both() {
    let (f, ds) = forks_fleet(false).await;
    let (_, _, body) = call(&f.st, "PUT", PUT, "api", Some(gateway())).await;
    assert_eq!(json(&body)["code"], "capability_unsupported", "{body}");
    let (_, _, body) = call(&f.st, "POST", "/v1/machines", "api", Some(fork("child"))).await;
    assert_eq!(json(&body)["code"], "capability_unsupported", "{body}");
    let (_, _, body) = call(&f.st, "GET", "/v1/status", "api", None).await;
    assert_eq!(json(&body)["policy_fork_v1"], false);
    assert!(ds.iter().all(|d| d.stub.calls().is_empty()));
}

/// `source_machine` places a policy fork's gateway only: on a quota PUT it is refused before
/// any placement or hold, whatever the flag says.
#[tokio::test]
async fn a_quota_put_refuses_source_machine_before_placing() {
    for on in [true, false] {
        let (f, ds) = forks_fleet(on).await;
        let quota = serde_json::json!({"memory_mb": 1024});
        for path in [
            "/v1/namespaces/child/quota?source_machine=m_source",
            "/v1/namespaces/child/quota/at/1?source_machine=m_source",
        ] {
            let (status, _, body) = call(&f.st, "PUT", path, "api", Some(quota.clone())).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{on} {path}: {body}");
            assert_eq!(json(&body)["code"], "invalid", "{on} {path}: {body}");
        }
        f.st.reg
            .lock()
            .unwrap()
            .namespaces
            .insert("child".into(), "d2".into());
        let path = "/v1/namespaces/child/quota/at/1?source_machine=m_source";
        let (status, _, body) = call(&f.st, "PUT", path, "api", Some(quota.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{on} pinned: {body}");
        let reg = f.st.reg.lock().unwrap();
        assert_eq!(reg.namespaces.len(), 1, "{on}");
        assert_eq!(reg.namespaces["child"], "d2", "{on}");
        drop(reg);
        assert!(ds.iter().all(|d| d.stub.calls().is_empty()), "{on}");
    }
}

/// A namespace already pinned to the source's host is placed there only while the host takes
/// new namespaces: a draining host refuses the gateway.
#[tokio::test]
async fn a_pinned_namespace_on_a_draining_source_host_is_refused() {
    let (f, ds) = forks_fleet(true).await;
    f.st.reg
        .lock()
        .unwrap()
        .namespaces
        .insert("child".into(), "d1".into());
    set_state(&f.st, "d1", "draining");
    let (status, _, body) = call(&f.st, "PUT", PUT, "api", Some(gateway())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "host_unavailable", "{body}");
    assert_eq!(f.st.reg.lock().unwrap().namespaces["child"], "d1");
    assert!(ds
        .iter()
        .all(|d| d.stub.calls().iter().all(|c| !c.contains("/gateway"))));
}

/// A source host marked down is unavailable, said before its capability is asked: the ADR's
/// refusal, not one read from a status it could not give.
#[tokio::test]
async fn a_down_source_host_is_unavailable_before_its_capability_is_asked() {
    let (f, ds) = forks_fleet(true).await;
    set_state(&f.st, "d1", "down");
    let (status, _, body) = call(&f.st, "PUT", PUT, "api", Some(gateway())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "host_unavailable", "{body}");
    assert!(!f.st.reg.lock().unwrap().namespaces.contains_key("child"));
    assert!(ds.iter().all(|d| d.stub.calls().is_empty()));
}
