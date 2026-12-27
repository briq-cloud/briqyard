use super::*;
use serde_json::json;

#[tokio::test]
async fn named_clone_inherits_omitted_or_default_size_and_refuses_mismatch() {
    for (profile, advertised) in [
        ("init-ready-v1", "init-ready-v1"),
        ("service-ready-v1", "service-ready-v1"),
        ("service-ready-v1", "init-ready-v1"),
        ("sandbox-ready-v1", "sandbox-ready-v1"),
    ] {
        for size in [
            None,
            Some(json!({"vcpus":0,"memory_mb":0})),
            Some(json!({"vcpus":1,"memory_mb":256})),
            Some(json!({"vcpus":1,"memory_mb":512})),
        ] {
            let (f, ds) = fleet_with_daemons(1).await;
            let intrinsic = ds[0].stub.id.clone();
            let registered = "h_registered".to_string();
            {
                let mut reg = f.st.reg.lock().unwrap();
                let mut host = reg.hosts.remove(&intrinsic).unwrap();
                host.id = registered.clone();
                host.named_memory_fork_v1 = true;
                host.named_memory_profiles = vec![advertised.into()];
                reg.hosts.insert(registered.clone(), host);
                reg.machines.insert("m_source".into(), registered.clone());
            }
            ds[0].stub.snapshots.lock().unwrap().push(api::Snapshot {
                copy_consistency: Default::default(),
                id: "s_ready".into(),
                machine_id: "m_source".into(),
                name: None,
                created_at: Utc::now(),
                disks: vec!["root".into()],
                memory: true,
                clone_profile: Some(profile.into()),
                source_host: Some(intrinsic),
                clone_size: Some(api::Size {
                    vcpus: 1,
                    memory_mb: 256,
                    cpu_millis: None,
                }),
                clone_ram_marker: None,
                clone_generation: Some("g_one".into()),
            });
            let mismatch = size.as_ref().is_some_and(|s| s["memory_mb"] == 512);
            let mut body = json!({
                "tenant":"team_one", "name":"clone",
                "fork":{"machine_id":"m_source","snapshot":"s_ready"},
                "metadata":{"briq_id":"bq_clone","team":"team_one","stack":"test","name":"clone"},
                "start":true
            });
            if let Some(size) = size {
                body["size"] = size;
            }
            let (status, headers, response) =
                call(&f.st, "POST", "/v1/machines", "api", Some(body)).await;
            if profile != advertised || profile == "sandbox-ready-v1" {
                assert_eq!(status, StatusCode::CONFLICT, "{response}");
                assert!(ds[0].stub.creates.lock().unwrap().is_empty());
                assert!(!f.st.reg.lock().unwrap().namespaces.contains_key("team_one"));
            } else if mismatch {
                assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
                assert!(ds[0].stub.creates.lock().unwrap().is_empty());
                assert!(!f.st.reg.lock().unwrap().namespaces.contains_key("team_one"));
            } else {
                assert_eq!(status, StatusCode::CREATED, "{response}");
                assert_eq!(headers["x-briqyard-host"], registered);
                let creates = ds[0].stub.creates.lock().unwrap();
                assert_eq!(creates.len(), 1);
                assert_eq!(creates[0].size.memory_mb, 256);
                assert_eq!(creates[0].size.vcpus, 1);
            }
        }
    }
}

#[tokio::test]
async fn ordinary_create_with_omitted_or_default_size_is_refused_before_placement() {
    let (f, ds) = fleet_with_daemons(1).await;
    for size in [None, Some(json!({"vcpus":0,"memory_mb":0}))] {
        let mut body = json!({"namespace":"team_one","name":"cold","image":"alpine:3.22"});
        if let Some(size) = size {
            body["size"] = size;
        }
        let (status, _, response) = call(&f.st, "POST", "/v1/machines", "api", Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert!(json(&response)["error"]
            .as_str()
            .unwrap()
            .contains("size.vcpus"));
        assert!(ds[0].stub.creates.lock().unwrap().is_empty());
        assert!(!f.st.reg.lock().unwrap().namespaces.contains_key("team_one"));
    }
}

#[tokio::test]
async fn template_build_never_reaches_hosts_without_explicit_capability() {
    let (f, ds) = fleet_with_daemons(1).await;
    ds[0].stub.calls.lock().unwrap().clear();
    let mut body = create_body("new", "builder", 256);
    body["template_build"] = "init-ready-v1".into();
    let (status, _, response) = call(&f.st, "POST", "/v1/machines", "api", Some(body)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{response}");
    assert_eq!(json(&response)["code"], "capability_unsupported");
    assert!(!f.st.reg.lock().unwrap().namespaces.contains_key("new"));
    assert!(ds[0].stub.calls().is_empty());
}

#[tokio::test]
async fn named_fork_is_bound_to_source_capability_and_legacy_report_revokes_it() {
    let (f, ds) = fleet_with_daemons(1).await;
    let id = ds[0].stub.id.clone();
    {
        let mut reg = f.st.reg.lock().unwrap();
        reg.machines.insert("m_source".into(), id.clone());
        reg.hosts.get_mut(&id).unwrap().named_memory_fork_v1 = true;
    }
    poll_static_hosts_once(&f.st).await;
    assert!(!f.st.reg.lock().unwrap().hosts[&id].named_memory_fork_v1);
    ds[0].stub.calls.lock().unwrap().clear();
    let mut body = create_body("new", "clone", 256);
    body["fork"] = serde_json::json!({"machine_id":"m_source","snapshot":"ready"});
    let (status, _, response) = call(&f.st, "POST", "/v1/machines", "api", Some(body)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{response}");
    assert_eq!(json(&response)["code"], "capability_unsupported");
    assert!(ds[0].stub.calls().is_empty());
}

#[tokio::test]
async fn placement_only_selects_the_advertised_init_ready_profile() {
    let (f, ds) = fleet_with_daemons(1).await;
    let id = ds[0].stub.id.clone();
    {
        let mut reg = f.st.reg.lock().unwrap();
        let host = reg.hosts.get_mut(&id).unwrap();
        host.named_memory_fork_v1 = true;
        host.named_memory_profiles = vec!["service-ready-v1".into()];
    }
    let mut body = create_body("new", "builder", 256);
    body["template_build"] = "init-ready-v1".into();
    body["sleep"] = "never".into();
    let (status, _, response) =
        call(&f.st, "POST", "/v1/machines", "api", Some(body.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{response}");
    f.st.reg
        .lock()
        .unwrap()
        .hosts
        .get_mut(&id)
        .unwrap()
        .named_memory_profiles = vec!["init-ready-v1".into()];
    let (status, headers, response) = call(&f.st, "POST", "/v1/machines", "api", Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{response}");
    assert_eq!(headers["x-briqyard-host"], id);
    assert_eq!(
        ds[0].stub.creates.lock().unwrap()[0]
            .template_build
            .as_deref(),
        Some("init-ready-v1")
    );
}

pub(super) fn sandbox_body() -> serde_json::Value {
    let mut body = create_body("destination", "sandbox", 256);
    body["sandbox_seed"] = serde_json::json!({"machine_id":"m_operator","snapshot":"s_one","generation":"g_one","request_id":"req_one"});
    body["start"] = true.into();
    body["volume"] = serde_json::json!({"size_gb":2,"mount":"/work"});
    body
}
#[tokio::test]
async fn sandbox_selector_pins_source_host_generation_and_existing_namespace_placement() {
    let (f, ds) = fleet_with_daemons(2).await;
    let daemon_id = ds[0].stub.id.clone();
    let id = "h_registered".to_string();
    {
        let mut reg = f.st.reg.lock().unwrap();
        let mut host = reg.hosts.remove(&daemon_id).unwrap();
        host.id = id.clone();
        reg.hosts.insert(id.clone(), host);
        reg.machines.insert("m_operator".into(), id.clone());
        let host = reg.hosts.get_mut(&id).unwrap();
        host.named_memory_fork_v1 = true;
        host.named_memory_profiles = vec!["sandbox-ready-v1".into()];
    }
    ds[0].stub.snapshots.lock().unwrap().push(api::Snapshot {
        copy_consistency: Default::default(),
        id: "s_one".into(),
        machine_id: "m_operator".into(),
        name: None,
        created_at: Utc::now(),
        disks: vec!["root".into(), "data".into()],
        memory: true,
        clone_profile: Some("sandbox-ready-v1".into()),
        source_host: Some(daemon_id.clone()),
        clone_size: Some(api::Size {
            vcpus: 1,
            memory_mb: 256,
            cpu_millis: None,
        }),
        clone_ram_marker: None,
        clone_generation: Some("g_one".into()),
    });
    for provenance in [
        None,
        Some(String::new()),
        Some(id.clone()),
        Some("h_foreign".into()),
    ] {
        ds[0].stub.snapshots.lock().unwrap()[0].source_host = provenance;
        let (status, _, _) = call(&f.st, "POST", "/v1/machines", "api", Some(sandbox_body())).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(ds[0].stub.creates.lock().unwrap().is_empty());
        assert!(!f
            .st
            .reg
            .lock()
            .unwrap()
            .namespaces
            .contains_key("destination"));
    }
    ds[0].stub.snapshots.lock().unwrap()[0].source_host = Some(daemon_id);
    let host = f.st.reg.lock().unwrap().hosts[&id].clone();
    let status_body = serde_json::to_value(
        crate::get_json::<api::Status>(&f.st, &host, "/v1/status")
            .await
            .unwrap(),
    )
    .unwrap();
    let mut empty_identity = status_body.clone();
    empty_identity["host_id"] = "".into();
    for (status, body) in [
        (StatusCode::OK, serde_json::json!({})),
        (StatusCode::OK, empty_identity),
        (StatusCode::SERVICE_UNAVAILABLE, status_body),
    ] {
        *ds[0].stub.status_reply.lock().unwrap() = Some((status, body));
        let (status, _, _) = call(&f.st, "POST", "/v1/machines", "api", Some(sandbox_body())).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(ds[0].stub.creates.lock().unwrap().is_empty());
    }
    *ds[0].stub.status_reply.lock().unwrap() = None;
    ds[0].stub.status_body_failure.store(true, Ordering::SeqCst);
    let (status, _, _) = call(&f.st, "POST", "/v1/machines", "api", Some(sandbox_body())).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(ds[0].stub.creates.lock().unwrap().is_empty());
    ds[0]
        .stub
        .status_body_failure
        .store(false, Ordering::SeqCst);
    let mut stale = sandbox_body();
    stale["sandbox_seed"]["generation"] = "g_old".into();
    let (status, _, _) = call(&f.st, "POST", "/v1/machines", "api", Some(stale)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(ds[0].stub.creates.lock().unwrap().is_empty());
    f.st.reg
        .lock()
        .unwrap()
        .namespaces
        .insert("destination".into(), ds[1].stub.id.clone());
    let (status, _, _) = call(&f.st, "POST", "/v1/machines", "api", Some(sandbox_body())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(ds[0].stub.creates.lock().unwrap().is_empty());
    f.st.reg.lock().unwrap().namespaces.remove("destination");
    let (status, headers, response) =
        call(&f.st, "POST", "/v1/machines", "api", Some(sandbox_body())).await;
    assert_eq!(status, StatusCode::CREATED, "{response}");
    assert_eq!(headers["x-briqyard-host"], id);
    assert_eq!(
        ds[0].stub.creates.lock().unwrap()[0]
            .sandbox_seed
            .as_ref()
            .unwrap()
            .generation,
        "g_one"
    );
    assert!(ds[1].stub.creates.lock().unwrap().is_empty());
}
/// A fleet of one host that holds the seed `sandbox_body` names, its earlier calls forgotten.
async fn seeded_fleet() -> (Fleet, Vec<Running>) {
    let (f, ds) = fleet_with_daemons(1).await;
    let id = ds[0].stub.id.clone();
    {
        let mut reg = f.st.reg.lock().unwrap();
        reg.machines.insert("m_operator".into(), id.clone());
        let host = reg.hosts.get_mut(&id).unwrap();
        host.named_memory_fork_v1 = true;
        host.named_memory_profiles = vec!["sandbox-ready-v1".into()];
    }
    ds[0].stub.snapshots.lock().unwrap().push(api::Snapshot {
        copy_consistency: Default::default(),
        id: "s_one".into(),
        machine_id: "m_operator".into(),
        name: None,
        created_at: Utc::now(),
        disks: vec!["root".into(), "data".into()],
        memory: true,
        clone_profile: Some("sandbox-ready-v1".into()),
        source_host: Some(id),
        clone_size: Some(api::Size {
            vcpus: 1,
            memory_mb: 256,
            cpu_millis: None,
        }),
        clone_ram_marker: None,
        clone_generation: Some("g_one".into()),
    });
    ds[0].stub.calls.lock().unwrap().clear();
    ds[0].stub.peers.lock().unwrap().clear();
    (f, ds)
}

#[tokio::test]
async fn a_seed_check_asks_for_the_identity_while_the_listing_is_unanswered() {
    let (f, ds) = seeded_fleet().await;
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    *ds[0].stub.snapshots_gate.lock().unwrap() = Some((entered.clone(), release.clone()));
    let st = f.st.clone();
    let create = tokio::spawn(async move {
        call(&st, "POST", "/v1/machines", "api", Some(sandbox_body())).await
    });
    tokio::time::timeout(std::time::Duration::from_secs(3), entered.notified())
        .await
        .expect("the listing is asked");
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while !ds[0].stub.calls().iter().any(|c| c == "GET /v1/status") {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the status read waits for the listing");
    assert!(ds[0].stub.creates.lock().unwrap().is_empty());
    release.notify_one();
    let (status, _, response) = create.await.unwrap();
    assert_eq!(status, StatusCode::CREATED, "{response}");
}

#[tokio::test]
async fn a_refused_seed_listing_is_answered_without_the_status() {
    let (f, ds) = seeded_fleet().await;
    *ds[0].stub.snapshots_refusal.lock().unwrap() = Some(StatusCode::NOT_FOUND);
    let release = Arc::new(tokio::sync::Notify::new());
    *ds[0].stub.status_gate.lock().unwrap() =
        Some((Arc::new(tokio::sync::Notify::new()), release.clone()));
    let (status, _, response) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        call(&f.st, "POST", "/v1/machines", "api", Some(sandbox_body())),
    )
    .await
    .expect("the refusal waits for the status");
    release.notify_one();
    assert_eq!(status, StatusCode::NOT_FOUND, "{response}");
    assert!(ds[0].stub.creates.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_seeded_create_goes_over_a_connection_its_check_left_open() {
    let (f, ds) = seeded_fleet().await;
    let (status, _, response) =
        call(&f.st, "POST", "/v1/machines", "api", Some(sandbox_body())).await;
    assert_eq!(status, StatusCode::CREATED, "{response}");
    let peers = ds[0].stub.peers.lock().unwrap().clone();
    let (create, reads): (Vec<_>, Vec<_>) = peers
        .iter()
        .partition(|(line, _)| line == "POST /v1/machines");
    assert_eq!(create.len(), 1, "{peers:?}");
    assert!(
        reads.iter().any(|(_, peer)| *peer == create[0].1),
        "{peers:?}"
    );
}

/// What keeps a seeded create off a connection a hand-over closes (ADR 0208).
#[tokio::test]
async fn a_draining_host_is_sent_no_seeded_create() {
    let (f, ds) = seeded_fleet().await;
    f.st.reg
        .lock()
        .unwrap()
        .hosts
        .get_mut(&ds[0].stub.id)
        .unwrap()
        .state = "draining".into();
    let (status, _, response) =
        call(&f.st, "POST", "/v1/machines", "api", Some(sandbox_body())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{response}");
    assert!(ds[0].stub.creates.lock().unwrap().is_empty());
    assert!(f.st.reg.lock().unwrap().sandbox_requests.is_empty());
}

#[tokio::test]
async fn sandbox_seed_is_unavailable_without_configured_fleet_authentication() {
    let f = fleet(config::Config::default());
    let (status, _, _) = call(&f.st, "POST", "/v1/machines", "", Some(sandbox_body())).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(f.st.reg.lock().unwrap().namespaces.is_empty());
}

#[tokio::test]
async fn accepted_sandbox_lookup_precedes_removed_source_disabled_profile_and_full_capacity() {
    use sha2::{Digest, Sha256};
    let (f, ds) = fleet_with_daemons(1).await;
    let id = ds[0].stub.id.clone();
    let existing = ds[0].stub.machine("destination", "sandbox", 256);
    *ds[0].stub.sandbox_lookup.lock().unwrap() =
        Some((StatusCode::OK, serde_json::to_value(&existing).unwrap()));
    {
        let mut reg = f.st.reg.lock().unwrap();
        reg.namespaces.insert("destination".into(), id.clone());
        let host = reg.hosts.get_mut(&id).unwrap();
        host.named_memory_profiles.clear();
        host.named_memory_fork_v1 = false;
        host.used = host.capacity;
        host.state = "draining".into();
    }
    let body = sandbox_body();
    let parsed: api::CreateMachineRequest = serde_json::from_value(body.clone()).unwrap();
    crate::create_replay::insert_route(
        &mut f.st.reg.lock().unwrap(),
        crate::create_replay::request_route(&parsed, id.clone())
            .unwrap_or_else(|_| panic!("valid routing fixture")),
    );
    let (status, headers, response) = call(&f.st, "POST", "/v1/machines", "api", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(headers["x-briqyard-host"], id);
    assert_eq!(json(&response)["id"], existing.id);
    assert!(ds[0].stub.creates.lock().unwrap().is_empty());
    assert_eq!(
        ds[0].stub.sandbox_lookups.lock().unwrap()[0].create_sha256,
        format!(
            "{:x}",
            Sha256::digest(parsed.sandbox_create_bytes().unwrap())
        )
    );
    let (status, _, _) = call(&f.st, "DELETE", "/v1/namespaces/destination", "api", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!f
        .st
        .reg
        .lock()
        .unwrap()
        .namespaces
        .contains_key("destination"));
    assert!(
        crate::create_replay::existing_route(&f.st.reg.lock().unwrap(), &parsed)
            .unwrap_or_else(|_| panic!("valid routing fixture"))
            .is_some()
    );
    f.st.reg
        .lock()
        .unwrap()
        .namespaces
        .insert("destination".into(), "new-host".into());
    let (status, _, _) = call(
        &f.st,
        "POST",
        "/v1/machines",
        "api",
        Some(serde_json::to_value(&parsed).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        f.st.reg.lock().unwrap().namespaces["destination"],
        "new-host"
    );
    f.st.reg.lock().unwrap().forget(&id);
    let (status, _, _) = call(
        &f.st,
        "POST",
        "/v1/machines",
        "api",
        Some(serde_json::to_value(&parsed).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        crate::create_replay::existing_route(&f.st.reg.lock().unwrap(), &parsed)
            .unwrap_or_else(|_| panic!("valid routing fixture"))
            .is_some()
    );
}
#[tokio::test]
async fn existing_dispatch_intent_never_authorizes_another_create_even_after_authoritative_miss() {
    for (response_status, body, expected) in [
        (
            StatusCode::NOT_FOUND,
            serde_json::json!({"code":"not_found","error":"missing"}),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({"code":"host_unreachable","error":"unreachable"}),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            StatusCode::OK,
            serde_json::json!({"id":"m_bad"}),
            StatusCode::BAD_GATEWAY,
        ),
        (
            StatusCode::CONFLICT,
            serde_json::json!({"code":"conflict","error":"changed"}),
            StatusCode::CONFLICT,
        ),
        (
            StatusCode::NOT_FOUND,
            serde_json::json!({"code":"sandbox_request_unknown","error":"unknown"}),
            StatusCode::CONFLICT,
        ),
    ] {
        let (f, ds) = fleet_with_daemons(1).await;
        let id = ds[0].stub.id.clone();
        let request: api::CreateMachineRequest = serde_json::from_value(sandbox_body()).unwrap();
        crate::create_replay::insert_route(
            &mut f.st.reg.lock().unwrap(),
            crate::create_replay::request_route(&request, id)
                .unwrap_or_else(|_| panic!("valid routing fixture")),
        );
        *ds[0].stub.sandbox_lookup.lock().unwrap() = Some((response_status, body));
        let (status, _, _) = call(&f.st, "POST", "/v1/machines", "api", Some(sandbox_body())).await;
        // Even an authoritative daemon miss cannot replay an existing dispatch intent.
        assert_eq!(status, expected);
        assert!(ds[0].stub.creates.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn stale_namespace_delete_response_does_not_unpin_a_new_create_placement() {
    let (f, ds) = fleet_with_daemons(1).await;
    let id = ds[0].stub.id.clone();
    f.st.reg.lock().unwrap().pin("destination", &id);
    let state = f.st.clone();
    *ds[0].stub.on_delete_namespace.lock().unwrap() = Some(Box::new(move || {
        state
            .reg
            .lock()
            .unwrap()
            .note_namespace_create("destination");
    }));
    let (status, _, _) = call(&f.st, "DELETE", "/v1/namespaces/destination", "api", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(f.st.reg.lock().unwrap().namespaces["destination"], id);
}
#[tokio::test]
async fn new_request_after_namespace_cleanup_may_use_another_host_without_replaying_the_old_key() {
    let (f, ds) = fleet_with_daemons(2).await;
    let old_id = ds[0].stub.id.clone();
    let new_id = ds[1].stub.id.clone();
    let old_body = sandbox_body();
    let old_req: api::CreateMachineRequest = serde_json::from_value(old_body.clone()).unwrap();
    crate::create_replay::insert_route(
        &mut f.st.reg.lock().unwrap(),
        crate::create_replay::request_route(&old_req, old_id.clone())
            .unwrap_or_else(|_| panic!("valid routing fixture")),
    );
    {
        let mut reg = f.st.reg.lock().unwrap();
        let route = crate::create_replay::existing_route(&reg, &old_req)
            .unwrap_or_else(|_| panic!("valid route"))
            .unwrap();
        crate::create_replay::accept_route(&mut reg, &route);
    }
    f.st.reg.lock().unwrap().pin("destination", &old_id);
    let (status, _, _) = call(&f.st, "DELETE", "/v1/namespaces/destination", "api", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!f
        .st
        .reg
        .lock()
        .unwrap()
        .namespaces
        .contains_key("destination"));
    {
        let mut reg = f.st.reg.lock().unwrap();
        reg.machines.insert("m_second".into(), new_id.clone());
        let host = reg.hosts.get_mut(&new_id).unwrap();
        host.named_memory_fork_v1 = true;
        host.named_memory_profiles = vec!["sandbox-ready-v1".into()];
    }
    ds[1].stub.snapshots.lock().unwrap().push(api::Snapshot {
        copy_consistency: Default::default(),
        id: "s_two".into(),
        machine_id: "m_second".into(),
        name: None,
        created_at: Utc::now(),
        disks: vec!["root".into(), "data".into()],
        memory: true,
        clone_profile: Some("sandbox-ready-v1".into()),
        source_host: Some(new_id.clone()),
        clone_size: Some(api::Size {
            vcpus: 1,
            memory_mb: 256,
            cpu_millis: None,
        }),
        clone_ram_marker: None,
        clone_generation: Some("g_two".into()),
    });
    let mut body = sandbox_body();
    body["sandbox_seed"] = serde_json::json!({"machine_id":"m_second","snapshot":"s_two","generation":"g_two","request_id":"req_two"});
    let (status, headers, response) = call(&f.st, "POST", "/v1/machines", "api", Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{response}");
    assert_eq!(headers["x-briqyard-host"], new_id);
    let (status, _, _) = call(&f.st, "POST", "/v1/machines", "api", Some(old_body)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(ds[0].stub.creates.lock().unwrap().is_empty());
    assert_eq!(ds[1].stub.creates.lock().unwrap().len(), 1);
    assert_eq!(f.st.reg.lock().unwrap().namespaces["destination"], new_id);
}

#[tokio::test]
async fn namespace_delete_waits_for_an_admitted_create_but_tombstones_hold_no_network_resources() {
    let (f, ds) = fleet_with_daemons(1).await;
    let host = ds[0].stub.id.clone();
    let hold = {
        let mut reg = f.st.reg.lock().unwrap();
        reg.pin("destination", &host);
        let hold = reg.hold(&host, 256, 2048, 1000);
        reg.bind_hold_namespace(&host, hold, "destination");
        hold
    };
    let (status, _, _) = call(&f.st, "DELETE", "/v1/namespaces/destination", "api", None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    f.st.reg.lock().unwrap().release(&host, hold);
    let request: api::CreateMachineRequest = serde_json::from_value(sandbox_body()).unwrap();
    crate::create_replay::insert_route(
        &mut f.st.reg.lock().unwrap(),
        crate::create_replay::request_route(&request, host)
            .unwrap_or_else(|_| panic!("valid routing fixture")),
    );
    {
        let mut reg = f.st.reg.lock().unwrap();
        let route = crate::create_replay::existing_route(&reg, &request)
            .unwrap_or_else(|_| panic!("valid route"))
            .unwrap();
        crate::create_replay::accept_route(&mut reg, &route);
    }
    let (status, _, _) = call(&f.st, "DELETE", "/v1/namespaces/destination", "api", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!f
        .st
        .reg
        .lock()
        .unwrap()
        .namespaces
        .contains_key("destination"));
    assert!(
        crate::create_replay::existing_route(&f.st.reg.lock().unwrap(), &request)
            .unwrap_or_else(|_| panic!("valid routing fixture"))
            .is_some()
    );
}

fn approve_sandbox_host(st: &Arc<AppState>, daemon: &Arc<daemon::Daemon>) {
    let id = daemon.id.clone();
    {
        let mut reg = st.reg.lock().unwrap();
        reg.machines.insert("m_operator".into(), id.clone());
        let host = reg.hosts.get_mut(&id).unwrap();
        host.named_memory_fork_v1 = true;
        host.named_memory_profiles = vec!["sandbox-ready-v1".into()];
    }
    daemon.snapshots.lock().unwrap().push(api::Snapshot {
        copy_consistency: Default::default(),
        id: "s_one".into(),
        machine_id: "m_operator".into(),
        name: None,
        created_at: Utc::now(),
        disks: vec!["root".into(), "data".into()],
        memory: true,
        clone_profile: Some("sandbox-ready-v1".into()),
        source_host: Some(id),
        clone_size: Some(api::Size {
            vcpus: 1,
            memory_mb: 256,
            cpu_millis: None,
        }),
        clone_ram_marker: None,
        clone_generation: Some("g_one".into()),
    });
}

#[tokio::test]
async fn delayed_sandbox_dispatch_survives_cancellation_and_blocks_cleanup_until_acceptance() {
    for cancel in [false, true] {
        let (f, ds) = fleet_with_daemons(1).await;
        approve_sandbox_host(&f.st, &ds[0].stub);
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *ds[0].stub.create_gate.lock().unwrap() = Some((entered.clone(), release.clone()));
        let state = f.st.clone();
        let request = tokio::spawn(async move {
            call(&state, "POST", "/v1/machines", "api", Some(sandbox_body())).await
        });
        entered.notified().await;
        if cancel {
            request.abort();
        }
        // Existing pinned same-host creates remain available while A is unresolved.
        *ds[0].stub.create_gate.lock().unwrap() = None;
        assert_eq!(
            call(
                &f.st,
                "POST",
                "/v1/machines",
                "api",
                Some(create_body("destination", "sibling", 256))
            )
            .await
            .0,
            StatusCode::CREATED
        );
        // The durable fence remains even if the handler/temporary hold disappeared.
        let saved: Registry =
            serde_json::from_slice(&std::fs::read(&f.st.state_path).unwrap()).unwrap();
        assert!(crate::create_replay::namespace_unresolved(
            &saved,
            "destination"
        ));
        assert_eq!(
            call(&f.st, "DELETE", "/v1/namespaces/destination", "api", None)
                .await
                .0,
            StatusCode::CONFLICT
        );
        {
            let mut reg = f.st.reg.lock().unwrap();
            reg.unpin("destination");
            reg.forget(&ds[0].stub.id);
            assert_eq!(reg.namespaces["destination"], ds[0].stub.id);
            assert!(reg.hosts.contains_key(&ds[0].stub.id));
        }
        // An authoritative miss while the POST is still delayed is not settlement.
        *ds[0].stub.sandbox_lookup.lock().unwrap() = Some((
            StatusCode::NOT_FOUND,
            serde_json::json!({"code":"sandbox_request_unknown","error":"unknown"}),
        ));
        assert_eq!(
            call(&f.st, "POST", "/v1/machines", "api", Some(sandbox_body()))
                .await
                .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            call(&f.st, "DELETE", "/v1/namespaces/destination", "api", None)
                .await
                .0,
            StatusCode::CONFLICT
        );
        let finished = Arc::new(tokio::sync::Notify::new());
        *ds[0].stub.create_finished.lock().unwrap() = Some(finished.clone());
        release.notify_one();
        finished.notified().await;
        if !cancel {
            assert_eq!(request.await.unwrap().0, StatusCode::CREATED);
        } else {
            assert!(request.await.unwrap_err().is_cancelled());
            // Matching authenticated acceptance reconciles the durable dispatch fence.
            let machine = ds[0]
                .stub
                .machines
                .lock()
                .unwrap()
                .iter()
                .find(|m| m.name == "sandbox")
                .unwrap()
                .clone();
            *ds[0].stub.sandbox_lookup.lock().unwrap() =
                Some((StatusCode::OK, serde_json::to_value(machine).unwrap()));
            assert_eq!(
                call(&f.st, "POST", "/v1/machines", "api", Some(sandbox_body()))
                    .await
                    .0,
                StatusCode::OK
            );
        }
        assert!(!crate::create_replay::namespace_unresolved(
            &f.st.reg.lock().unwrap(),
            "destination"
        ));
        assert_eq!(
            call(&f.st, "DELETE", "/v1/namespaces/destination", "api", None)
                .await
                .0,
            StatusCode::NO_CONTENT
        );
    }
}

#[tokio::test]
async fn delayed_capacity_refusal_cannot_unpin_another_accepted_placement() {
    for same_host in [false, true] {
        let (f, ds) = fleet_with_daemons(2).await;
        let old = ds[0].stub.id.clone();
        let next = if same_host {
            old.clone()
        } else {
            ds[1].stub.id.clone()
        };
        // Force A's first admission to old without treating it as an existing namespace.
        f.st.reg
            .lock()
            .unwrap()
            .hosts
            .get_mut(&ds[1].stub.id)
            .unwrap()
            .state = "draining".into();
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *ds[0].stub.create_gate.lock().unwrap() = Some((entered.clone(), release.clone()));
        ds[0].stub.add("other", "full", daemon::DAEMON_MEMORY_MB);
        let state = f.st.clone();
        let a = tokio::spawn(async move {
            call(
                &state,
                "POST",
                "/v1/machines",
                "api",
                Some(create_body("destination", "a", 256)),
            )
            .await
        });
        entered.notified().await;
        {
            let mut reg = f.st.reg.lock().unwrap();
            reg.unpin("destination");
            reg.pin("destination", &next);
        }
        if same_host {
            *ds[0].stub.create_gate.lock().unwrap() = None;
            ds[0].stub.machines.lock().unwrap().clear();
        } else {
            f.st.reg.lock().unwrap().hosts.get_mut(&next).unwrap().state = "ready".into();
        }
        assert_eq!(
            call(
                &f.st,
                "POST",
                "/v1/machines",
                "api",
                Some(create_body("destination", "b", 256))
            )
            .await
            .0,
            StatusCode::CREATED
        );
        if same_host {
            ds[0].stub.add("other", "full", daemon::DAEMON_MEMORY_MB);
        }
        release.notify_one();
        let result = a.await.unwrap();
        assert_eq!(json(&result.2)["code"], "capacity");
        assert_eq!(f.st.reg.lock().unwrap().namespaces["destination"], next);
    }
}

#[test]
fn only_an_answer_that_certifies_nothing_was_recorded_settles_a_route() {
    use crate::create_replay::certifies_nothing_recorded as certifies;
    let body = |code: &str| json!({"code": code, "error": "x"}).to_string().into_bytes();
    for status in [400, 401, 403, 415, 422] {
        assert!(certifies(
            StatusCode::from_u16(status).unwrap(),
            &body("invalid")
        ));
    }
    assert!(certifies(
        StatusCode::SERVICE_UNAVAILABLE,
        &body("capacity")
    ));
    // A conflict may name the machine that consumed the request; a 5xx or a timeout may follow a record.
    for (status, code) in [
        (409, "conflict"),
        (409, "capacity"),
        (500, "capacity"),
        (404, "sandbox_request_unknown"),
        (500, "internal"),
        (502, "host_unreachable"),
        (503, "host_down"),
        (504, "timeout"),
    ] {
        assert!(!certifies(
            StatusCode::from_u16(status).unwrap(),
            &body(code)
        ));
    }
}

#[tokio::test]
async fn a_host_refusing_a_seed_create_for_capacity_settles_its_route() {
    let (f, ds) = fleet_with_daemons(1).await;
    approve_sandbox_host(&f.st, &ds[0].stub);
    let host = ds[0].stub.id.clone();
    ds[0].stub.add("other", "full", daemon::DAEMON_MEMORY_MB);
    let (status, _, answer) =
        call(&f.st, "POST", "/v1/machines", "api", Some(sandbox_body())).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(json(&answer)["code"], "capacity");
    {
        let reg = f.st.reg.lock().unwrap();
        let route = reg
            .sandbox_requests
            .get(&crate::create_replay::key("destination", "req_one"))
            .unwrap();
        assert!(route.refused && !route.accepted && route.settled_at.is_some());
        assert!(!crate::create_replay::namespace_unresolved(
            &reg,
            "destination"
        ));
        assert!(!crate::create_replay::host_unresolved(&reg, &host));
        assert!(!reg.namespace_inflight("destination"));
        // The daemon makes a seed's namespace before it admits the machine: the pin stays until
        // the namespace's own cleanup.
        assert_eq!(reg.namespaces["destination"], host);
    }
    // The host may have made the namespace's network before it refused: a report that does not
    // list it yet keeps the pin for as long as any fresh pin, and the host's list decides after.
    {
        let mut reg = f.st.reg.lock().unwrap();
        let mut report = reg.hosts[&host].clone();
        report.namespaces.clear();
        reg.heartbeat(report.clone(), Utc::now());
        assert_eq!(reg.namespaces["destination"], host);
        reg.heartbeat(report, Utc::now() + chrono::Duration::minutes(11));
        assert!(!reg.namespaces.contains_key("destination"));
        reg.namespaces.insert("destination".into(), host.clone());
    }
    // Persisted: a restarted fleet reads the settled route.
    let saved = Registry::load(&f.st.state_path).unwrap();
    assert!(!crate::create_replay::host_unresolved(&saved, &host));
    // The same request id is not dispatched again, and says why.
    ds[0].stub.machines.lock().unwrap().clear();
    let (status, _, answer) =
        call(&f.st, "POST", "/v1/machines", "api", Some(sandbox_body())).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(json(&answer)["error"]
        .as_str()
        .unwrap()
        .contains("refused by its host"));
    // A new request id lands, and the host can leave.
    let mut again = sandbox_body();
    again["sandbox_seed"]["request_id"] = "req_two".into();
    let (status, _, _) = call(&f.st, "POST", "/v1/machines", "api", Some(again)).await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn a_host_answer_that_may_follow_a_record_leaves_its_seed_route_fencing() {
    for (status, code) in [
        (StatusCode::CONFLICT, "conflict"),
        (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
    ] {
        let (f, ds) = fleet_with_daemons(1).await;
        approve_sandbox_host(&f.st, &ds[0].stub);
        let host = ds[0].stub.id.clone();
        *ds[0].stub.create_answer.lock().unwrap() =
            Some((status, json!({"code": code, "error": "x"})));
        let (answered, _, _) =
            call(&f.st, "POST", "/v1/machines", "api", Some(sandbox_body())).await;
        assert_eq!(answered, status);
        let reg = f.st.reg.lock().unwrap();
        assert!(crate::create_replay::host_unresolved(&reg, &host));
        assert!(crate::create_replay::namespace_unresolved(
            &reg,
            "destination"
        ));
    }
}

#[tokio::test]
async fn a_refusal_settles_the_route_only_when_the_host_then_finds_nothing_recorded() {
    for (lookup, settled) in [
        // A request the host durably took before it refused: its lookup is no miss.
        (
            Some((
                StatusCode::CONFLICT,
                json!({"code": "conflict", "error": "assignment pending"}),
            )),
            false,
        ),
        (
            Some((
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"code": "internal", "error": "x"}),
            )),
            false,
        ),
        (None, true),
    ] {
        let (f, ds) = fleet_with_daemons(1).await;
        approve_sandbox_host(&f.st, &ds[0].stub);
        let host = ds[0].stub.id.clone();
        *ds[0].stub.create_answer.lock().unwrap() = Some((
            StatusCode::FORBIDDEN,
            json!({"code": "quota", "error": "quota"}),
        ));
        *ds[0].stub.sandbox_lookup.lock().unwrap() = lookup;
        let (status, _, _) = call(&f.st, "POST", "/v1/machines", "api", Some(sandbox_body())).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(ds[0].stub.sandbox_lookups.lock().unwrap().len(), 1);
        let reg = f.st.reg.lock().unwrap();
        assert_eq!(!crate::create_replay::host_unresolved(&reg, &host), settled);
        assert_eq!(
            !crate::create_replay::namespace_unresolved(&reg, "destination"),
            settled
        );
    }
}

#[tokio::test]
async fn a_redirected_lookup_settles_nothing() {
    let (f, ds) = fleet_with_daemons(1).await;
    approve_sandbox_host(&f.st, &ds[0].stub);
    let host = ds[0].stub.id.clone();
    let other = daemon::start_daemon("other", "test-other").await;
    *ds[0].stub.create_answer.lock().unwrap() = Some((
        StatusCode::FORBIDDEN,
        json!({"code": "quota", "error": "quota"}),
    ));
    *ds[0].stub.sandbox_lookup_redirect.lock().unwrap() =
        Some(format!("{}/v1/sandbox-requests/lookup", other.url));
    let (status, _, _) = call(&f.st, "POST", "/v1/machines", "api", Some(sandbox_body())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // The target saw no request at all, not even an unauthorised one.
    assert!(other.stub.calls.lock().unwrap().is_empty());
    let reg = f.st.reg.lock().unwrap();
    assert!(crate::create_replay::host_unresolved(&reg, &host));
}
