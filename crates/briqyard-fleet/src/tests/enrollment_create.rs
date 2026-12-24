use super::*;

const EXACT: &str = "/v1/hosts/d1/machines";

#[tokio::test]
async fn withdrawn_machine_proxy_requires_the_same_route_on_the_daemon() {
    let (f, target, _) = enrollment_fleet().await;
    f.st.reg
        .lock()
        .unwrap()
        .machines
        .insert("sample".into(), "d1".into());
    target.stub.calls.lock().unwrap().clear();
    let (s, _, _) = call(&f.st, "GET", "/v1/machines/sample/./stats", "api", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = call(
        &f.st,
        "POST",
        "/v1/machines/sample/future-operation",
        "api",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _, _) = call(
        &f.st,
        "DELETE",
        "/v1/machines/sample/future-operation",
        "api",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(
        f.st.reg
            .lock()
            .unwrap()
            .machines
            .get("sample")
            .map(String::as_str),
        Some("d1")
    );
    assert!(target.stub.calls().is_empty());
}

#[tokio::test]
async fn exact_create_does_not_follow_a_daemon_redirect() {
    let (f, _d1, peer) = enrollment_fleet().await;
    let location = format!("{}/v1/machines", peer.url);
    let redirect = axum::Router::new().route(
        "/v1/machines",
        axum::routing::post(move || async move { axum::response::Redirect::temporary(&location) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, redirect).await });
    {
        let mut reg = f.st.reg.lock().unwrap();
        let h = reg.hosts.get_mut("d1").unwrap();
        h.url = origin;
    }
    let result = exact(&f.st, "one", create_body("proof", "probe", 256)).await;
    server.abort();
    assert_eq!(result, StatusCode::BAD_GATEWAY);
    assert!(peer.stub.creates.lock().unwrap().is_empty());
    assert!(crate::create_replay::host_unresolved(&saved(&f.st), "d1"));
}

async fn enrollment_fleet() -> (Fleet, Running, Running) {
    let d1 = start_daemon("d1", "test-d1").await;
    let peer = start_daemon("peer", "test-peer").await;
    let f = fleet(config::Config {
        token: "api".into(),
        initially_withdrawn_hosts: true,
        placement: config::Placement {
            volume_lineages: true,
            ..Default::default()
        },
        bootstrap: config::Bootstrap {
            enabled: true,
            ..Default::default()
        },
        hosts: vec![config::StaticHost {
            id: "peer".into(),
            region: "fsn".into(),
            url: peer.url.clone(),
            token: "test-peer".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    poll_static_hosts_once(&f.st).await;
    let (s, _, _) = call(&f.st, "POST", "/v1/hosts/initially-withdrawn", "api", Some(serde_json::json!({
        "id":"d1","ssh":"192.0.2.1","region":"fsn","enrollment_id":"00000000000000000000000000000001"
    }))).await;
    assert!(s.is_success(), "{s}");
    {
        let mut reg = f.st.reg.lock().unwrap();
        let peer_capacity = reg.hosts["peer"].capacity;
        let h = reg.hosts.get_mut("d1").unwrap();
        h.url = d1.url.clone();
        h.token = "test-d1".into();
        h.capacity = peer_capacity;
        h.state = "ready".into();
        h.last_seen = Utc::now();
    }
    (f, d1, peer)
}

async fn exact(st: &Arc<AppState>, id: &str, body: serde_json::Value) -> StatusCode {
    call_with(
        st,
        [127, 0, 0, 1].into(),
        &[(crate::sandbox_admissions::HEADER, id)],
        "POST",
        EXACT,
        "api",
        Some(body),
    )
    .await
    .0
}

/// A caller that chose the host is promised no retry.
#[tokio::test]
async fn an_exact_targets_refusal_is_counted_whatever_the_caller_says() {
    let (f, _d1, _peer) = enrollment_fleet().await;
    f.st.reg
        .lock()
        .unwrap()
        .hosts
        .get_mut("d1")
        .unwrap()
        .conditions = vec![pressure(api::condition::MEMORY_PRESSURE, true)];
    let (status, _, body) = call_with(
        &f.st,
        [127, 0, 0, 1].into(),
        &[
            (crate::sandbox_admissions::HEADER, "op"),
            ("x-briqyard-will-retry", "true"),
        ],
        "POST",
        EXACT,
        "api",
        Some(create_body("proof", "one", 256)),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(undispatched::refused(&f), 1);
}

#[tokio::test]
async fn exact_create_requires_a_request_identity() {
    let (mut f, daemons) = fleet_with_daemons(1).await;
    Arc::get_mut(&mut f.st)
        .unwrap()
        .cfg
        .initially_withdrawn_hosts = true;
    let (status, _, _) = call(
        &f.st,
        "POST",
        EXACT,
        "api",
        Some(create_body("proof", "probe", 256)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        exact(&f.st, "req1", create_body("proof", "probe", 256)).await,
        StatusCode::CONFLICT
    );
    let open = fleet(config::Config::default());
    assert!(!exact(&open.st, "req1", create_body("proof", "probe", 256))
        .await
        .is_success());
    assert!(pinned(&f.st, "proof").is_none());
    assert!(daemons[0].stub.creates.lock().unwrap().is_empty());
}

#[tokio::test]
async fn successful_proofs_are_sequential_and_never_redispatched() {
    let (f, d1, peer) = enrollment_fleet().await;
    let req = create_body("proof", "one", 256);
    assert_eq!(exact(&f.st, "op1", req.clone()).await, StatusCode::CREATED);
    assert_eq!(exact(&f.st, "op1", req).await, StatusCode::CONFLICT);
    let second = create_body("proof", "two", 256);
    assert_eq!(
        exact(&f.st, "op1", second.clone()).await,
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(&f.st, "POST", "/v1/machines", "api", Some(second.clone()))
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(exact(&f.st, "op2", second).await, StatusCode::CREATED);
    assert_eq!(d1.stub.creates.lock().unwrap().len(), 2);
    assert!(peer.stub.creates.lock().unwrap().is_empty());
    let saved = saved(&f.st);
    let dispatches = &saved.hosts["d1"].enrollment.as_ref().unwrap().dispatches;
    assert_eq!(dispatches.len(), 2);
    assert!(dispatches.values().all(|d| !d.unresolved()));
}

#[tokio::test]
async fn restore_and_seed_use_the_stock_create_but_locality_alone_is_never_authority() {
    let (f, d1, peer) = enrollment_fleet().await;
    let mut restore = create_body("probe", "restored", 256);
    restore["restore"] = serde_json::json!({"machine_id":"m_archived","backup":"backup"});
    restore["runtime_class"] = "default".into();
    restore["egress"] = serde_json::json!({"mode":"none"});
    assert_eq!(exact(&f.st, "restore1", restore).await, StatusCode::CREATED);
    let seed = super::templates::sandbox_body();
    let selector = &seed["sandbox_seed"];
    {
        let mut reg = f.st.reg.lock().unwrap();
        reg.machines.insert("m_operator".into(), "d1".into());
        reg.hosts.get_mut("peer").unwrap().volume_lineage_v1 = true;
        let host = reg.hosts.get_mut("d1").unwrap();
        host.named_memory_fork_v1 = true;
        host.named_memory_profiles = vec!["sandbox-ready-v1".into()];
        host.volume_lineage_v1 = true;
    }
    d1.stub.snapshots.lock().unwrap().push(serde_json::from_value(serde_json::json!({
        "id": selector["snapshot"], "machine_id":selector["machine_id"], "created_at":Utc::now(),
        "disks":["root","data"],"memory":true,"clone_profile":"sandbox-ready-v1",
        "source_host":"d1","clone_size":seed["size"],"clone_generation":selector["generation"]
    })).unwrap());
    let admission = serde_json::json!({
        "region":"fsn","size":seed["size"],
        "sandbox_seed":{"machine_id":selector["machine_id"],"snapshot":selector["snapshot"],"generation":selector["generation"]}
    });
    assert_eq!(
        call(
            &f.st,
            "PUT",
            "/v1/namespaces/destination/sandbox-admissions/req_one",
            "api",
            Some(admission)
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(&f.st, "POST", "/v1/machines", "api", Some(seed.clone()))
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert!(pinned(&f.st, "destination").is_none());
    assert_eq!(exact(&f.st, "req_one", seed).await, StatusCode::CREATED);
    let mut role = super::placement_admission::consumer(256);
    role["volume_from"] = serde_json::json!({"lineage":"cache_main", "host":"d1"});
    let (status, answer) = super::placement_admission::admit(
        &f,
        "cache",
        "cache1",
        super::placement_admission::body(&["fsn"], vec![role]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["host"], "peer");
    assert_eq!(answer["volume"]["hit"], false);
    assert_eq!(d1.stub.creates.lock().unwrap().len(), 2);
    assert!(peer.stub.creates.lock().unwrap().is_empty());
}

#[tokio::test]
async fn cancelled_exact_create_keeps_the_durable_intent_even_after_the_daemon_finishes() {
    let (f, d1, peer) = enrollment_fleet().await;
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let finished = Arc::new(tokio::sync::Notify::new());
    *d1.stub.create_gate.lock().unwrap() = Some((entered.clone(), release.clone()));
    *d1.stub.create_finished.lock().unwrap() = Some(finished.clone());
    let st = f.st.clone();
    let call =
        tokio::spawn(async move { exact(&st, "op1", create_body("proof", "one", 256)).await });
    entered.notified().await;
    assert!(crate::create_replay::host_unresolved(&saved(&f.st), "d1"));
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    release.notify_one();
    finished.notified().await;
    *f.st.reg.lock().unwrap() = saved(&f.st);
    for (id, namespace) in [("op1", "proof"), ("op2", "different")] {
        assert_eq!(
            exact(&f.st, id, create_body(namespace, "one", 256)).await,
            StatusCode::CONFLICT
        );
    }
    assert!(crate::create_replay::namespace_unresolved(
        &saved(&f.st),
        "proof"
    ));
    let (s, _, _) = super::call(
        &f.st,
        "POST",
        "/v1/hosts/d1/readmit",
        "api",
        Some(serde_json::json!({"enrollment_id":"00000000000000000000000000000001"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(d1.stub.creates.lock().unwrap().len(), 1);
    assert!(peer.stub.creates.lock().unwrap().is_empty());
}

#[tokio::test]
async fn pinned_namespace_cannot_allocate_a_gateway_or_claim_a_warm_slot() {
    let (f, target, _) = enrollment_fleet().await;
    {
        let mut reg = f.st.reg.lock().unwrap();
        reg.pin("proof", "d1");
        reg.hosts.get_mut("d1").unwrap().warm_pool_profiles = vec!["init-ready-v1".into()];
    }
    target.stub.calls.lock().unwrap().clear();
    for (method, path, body) in [
        (
            "PUT",
            "/v1/namespaces/proof/gateway",
            serde_json::json!({"image":"i","port":8080}),
        ),
        (
            "POST",
            "/v1/namespaces/proof/warm-pools/tools/claims",
            serde_json::json!({"name":"worker","request_id":"claim","fail_fast":true}),
        ),
    ] {
        assert!(!call(&f.st, method, path, "api", Some(body))
            .await
            .0
            .is_success());
    }
    assert!(target.stub.calls().is_empty());
    assert!(f.st.reg.lock().unwrap().hosts["d1"].holds.is_empty());
}

#[tokio::test]
async fn exact_target_with_no_room_or_a_conflicting_binding_never_pins_or_spills() {
    let (f, d1, peer) = enrollment_fleet().await;
    {
        let mut reg = f.st.reg.lock().unwrap();
        reg.pin("elsewhere", "peer");
        reg.machines.insert("m_peer".into(), "peer".into());
        reg.hosts.get_mut("d1").unwrap().disk_free_mb = Some(0);
    }
    let req = create_body("proof", "one", 256);
    assert_eq!(
        exact(&f.st, "op", req.clone()).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let bound = create_body("elsewhere", "one", 256);
    assert_eq!(exact(&f.st, "op", bound).await, StatusCode::CONFLICT);
    let mut fork = req;
    fork["fork"] = serde_json::json!({"machine_id":"m_peer"});
    assert_eq!(exact(&f.st, "op", fork).await, StatusCode::CONFLICT);
    let reg = f.st.reg.lock().unwrap();
    assert_eq!(reg.namespaces["elsewhere"], "peer");
    assert!(!reg.namespaces.contains_key("proof"));
    assert!(reg.hosts["d1"]
        .enrollment
        .as_ref()
        .unwrap()
        .dispatches
        .is_empty());
    assert!(reg.hosts["d1"].holds.is_empty());
    assert!(
        d1.stub.creates.lock().unwrap().is_empty() && peer.stub.creates.lock().unwrap().is_empty()
    );
}
