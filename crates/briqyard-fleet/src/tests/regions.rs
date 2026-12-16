//! Placement by region, labels, quotas, logs follow (ADR 0025).

use super::*;

fn in_region(namespace: &str, name: &str, region: &str) -> serde_json::Value {
    let mut b = create_body(namespace, name, 512);
    b["region"] = region.into();
    b
}

#[tokio::test]
async fn a_namespace_is_placed_in_its_region_and_never_leaves_it() {
    let (f, ds) = fleet_in_regions(&["gra", "vin"]).await;
    // d1 is fuller: by memory alone, t1 would go to d2.
    ds[0].stub.add("t0", "big", 10_000);
    poll_static_hosts_once(&f.st).await;
    let create = |body| call(&f.st, "POST", "/v1/machines", "api", Some(body));
    let (s, headers, body) = create(in_region("t1", "a", "gra")).await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
    assert_eq!(headers["x-briqyard-host"], "d1");
    assert_eq!(f.st.reg.lock().unwrap().region_of("t1"), Some("gra"));
    // Its next machine in another region: refused before any host is asked.
    let before: Vec<usize> = ds.iter().map(|d| d.stub.calls().len()).collect();
    let (s, _, body) = create(in_region("t1", "b", "vin")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(json(&body)["code"], "invalid");
    assert_eq!(
        json(&body)["error"],
        "namespace t1 is in region \"gra\" (host d1), not \"vin\": a namespace never spans regions"
    );
    // A fork is bound to its source's host, so to its region.
    let src = json(&create(in_region("t1", "c", "")).await.2)["id"]
        .as_str()
        .unwrap()
        .to_string();
    let mut fork = in_region("t1", "f", "vin");
    fork["fork"] = serde_json::json!({ "machine_id": src });
    let (s, _, body) = create(fork).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    let after: Vec<usize> = ds.iter().map(|d| d.stub.calls().len()).collect();
    assert_eq!(after[1], before[1], "d2 was never asked");
    // No region: any, and a pinned namespace stays.
    let (s, headers, _) = create(in_region("t2", "a", "")).await;
    assert_eq!(
        (s, &headers["x-briqyard-host"]),
        (StatusCode::CREATED, &HeaderValue::from_static("d2"))
    );
    // A region with no host: 503, naming it.
    let (s, _, body) = create(in_region("t3", "a", "sgp")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["code"], "capacity");
    assert_eq!(
        json(&body)["error"],
        "no host in region sgp has room for this machine"
    );
    assert_eq!(pinned(&f.st, "t3"), None);
    // The namespaces say where they are.
    let (_, _, body) = call(&f.st, "GET", "/v1/namespaces", "api", None).await;
    let ts: Vec<api::Namespace> = serde_json::from_str(&body).unwrap();
    let t1 = ts.iter().find(|t| t.id == "t1").unwrap();
    assert_eq!((t1.host.as_str(), t1.region.as_str()), ("d1", "gra"));
    let (_, _, body) = call(&f.st, "GET", "/v1/namespaces/t1", "api", None).await;
    assert_eq!(json(&body)["region"], "gra");
    // A gateway places a new namespace in the region its query names.
    let (s, headers, body) = call(
        &f.st,
        "PUT",
        "/v1/namespaces/t4/gateway?region=vin",
        "api",
        Some(gateway_body()),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(headers["x-briqyard-host"], "d2");
    assert_eq!(
        ds[1].stub.calls().last().unwrap(),
        "PUT /v1/namespaces/t4/gateway",
        "where to place is the fleet's: the host gets the spec"
    );
}

#[tokio::test]
async fn a_quota_goes_to_the_namespaces_host_and_places_a_new_one() {
    let (f, ds) = fleet_in_regions(&["gra", "vin"]).await;
    let quota = serde_json::json!({"machines": 3, "memory_mb": 2048});
    // No host yet: placed in the region asked, with no need, and forwarded there.
    let (s, headers, body) = call(
        &f.st,
        "PUT",
        "/v1/namespaces/t1/quota?region=vin",
        "api",
        Some(quota.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(headers["x-briqyard-host"], "d2");
    assert_eq!(pinned(&f.st, "t1").as_deref(), Some("d2"));
    assert_eq!(
        saved(&f.st).namespaces.get("t1").map(String::as_str),
        Some("d2")
    );
    assert_eq!(f.st.reg.lock().unwrap().hosts["d2"].used.memory_mb, 0);
    let (s, _, body) = call(&f.st, "GET", "/v1/namespaces/t1/quota", "api", None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let q: api::NamespaceQuota = serde_json::from_str(&body).unwrap();
    assert_eq!((q.quota.machines, q.quota.memory_mb), (Some(3), Some(2048)));
    assert_eq!(
        ds[1].stub.calls().last().unwrap(),
        "GET /v1/namespaces/t1/quota"
    );
    // Pinned: the next put goes to its host, and another region is refused.
    let (s, _, _) = call(
        &f.st,
        "PUT",
        "/v1/namespaces/t1/quota",
        "api",
        Some(quota.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(ds[1].stub.quotas.lock().unwrap().len(), 2);
    let (s, _, body) = call(
        &f.st,
        "PUT",
        "/v1/namespaces/t1/quota?region=gra",
        "api",
        Some(quota),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    // A body that is not a quota is the host's to refuse (the fleet does not read it): the
    // host writes nothing, and the namespace placed for the write is not kept.
    let (s, _, _) = call(
        &f.st,
        "PUT",
        "/v1/namespaces/t2/quota",
        "api",
        Some(serde_json::json!({"machines": -1})),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(pinned(&f.st, "t2"), None);
    let (s, _, _) = call(&f.st, "GET", "/v1/namespaces/t2/quota", "api", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(ds[0].stub.quotas.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_quota_write_the_host_refuses_leaves_no_pin_and_the_namespace_goes_where_it_is_created() {
    let (f, _ds) = fleet_in_regions(&["gra", "vin"]).await;
    let (s, _, body) = put_quota(&f, "/v1/namespaces/t2/quota?region=gra", None, 0).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (s, _, body) = call(
        &f.st,
        "PUT",
        "/v1/namespaces/t4/quota?region=gra",
        "api",
        Some(serde_json::json!({ "machines": -1 })),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(pinned(&f.st, "t4"), None);
    assert_eq!(saved(&f.st).namespaces.get("t4"), None, "undone on disk");
    assert_holds(&f, 1);
    // Placed in gra by the refused write, it would be refused a machine in vin.
    let (s, headers, body) = call(
        &f.st,
        "POST",
        "/v1/machines",
        "api",
        Some(in_region("t4", "a", "vin")),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
    assert_eq!(headers["x-briqyard-host"], "d2");
}

#[tokio::test]
async fn a_first_quota_write_refused_by_host_auth_does_not_pin_the_namespace() {
    let (f, ds) = fleet_in_regions(&["gra"]).await;
    f.st.reg.lock().unwrap().hosts.get_mut("d1").unwrap().token = "wrong".into();
    let (status, _, body) = put_quota(&f, "/v1/namespaces/t1/quota", None, 1).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(json(&body)["code"], "unauthorized");
    assert!(ds[0].stub.quotas.lock().unwrap().is_empty());
    assert_eq!(pinned(&f.st, "t1"), None);
    assert!(!saved(&f.st).namespaces.contains_key("t1"));
}

#[tokio::test]
async fn a_first_quota_write_a_host_may_have_applied_keeps_its_pin_and_the_retry_goes_to_the_same_host(
) {
    let (f, ds) = fleet_in_regions(&["gra"]).await;
    let refused = [
        ("t5", StatusCode::SERVICE_UNAVAILABLE, "quota_unsynced"),
        ("t6", StatusCode::CONFLICT, "conflict"),
        ("t7", StatusCode::BAD_GATEWAY, "host_unreachable"),
    ];
    for (namespace, status, code) in refused {
        *ds[0].stub.quota_refusal.lock().unwrap() = Some((status, code));
        let path = format!("/v1/namespaces/{namespace}/quota?region=gra");
        let (s, _, body) = put_quota(&f, &path, None, 1).await;
        assert_eq!(s, status, "{body}");
        assert_eq!(pinned(&f.st, namespace).as_deref(), Some("d1"), "{code}");
    }
    *ds[0].stub.quota_refusal.lock().unwrap() = None;
    for (namespace, _, _) in refused {
        let path = format!("/v1/namespaces/{namespace}/quota");
        let (s, headers, body) = put_quota(&f, &path, None, 1).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert_eq!(headers["x-briqyard-host"], "d1");
    }
}

#[tokio::test]
async fn labels_are_passed_to_the_hosts_and_a_listing_stays_whole() {
    let (f, ds) = fleet_with_daemons(2).await;
    let label = |d: &Running, namespace: &str, name: &str, app: &str| {
        let mut m = d.stub.add(namespace, name, 256);
        m.metadata.insert("app".into(), app.into());
        let mut ms = d.stub.machines.lock().unwrap();
        *ms.iter_mut().find(|x| x.id == m.id).unwrap() = m.clone();
        m
    };
    let web1 = label(&ds[0], "t1", "web", "web");
    label(&ds[0], "t1", "db", "db");
    let web2 = label(&ds[1], "t2", "web", "web");
    poll_static_hosts_once(&f.st).await;
    let ids = |body: &str| -> Vec<String> {
        let ms: Vec<api::Machine> = serde_json::from_str(body).unwrap();
        ms.into_iter().map(|m| m.id).collect()
    };
    // Every host, the query as it came.
    let (s, _, body) = call(&f.st, "GET", "/v1/machines?label=app%3Dweb", "api", None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(ids(&body), [web1.id.as_str(), web2.id.as_str()]);
    for d in &ds {
        assert_eq!(
            d.stub.calls().last().unwrap(),
            "GET /v1/machines?label=app%3Dweb"
        );
    }
    // A namespace's: its host alone.
    let before = ds[1].stub.calls().len();
    let (_, _, body) = call(
        &f.st,
        "GET",
        "/v1/machines?namespace=t1&label=app=web&label=app",
        "api",
        None,
    )
    .await;
    assert_eq!(ids(&body), [web1.id.as_str()]);
    assert_eq!(ds[1].stub.calls().len(), before);
    // One host down: the selection fails whole, as any listing.
    set_state(&f.st, "d2", "down");
    let (s, _, body) = call(&f.st, "GET", "/v1/machines?label=app", "api", None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["code"], "host_down");
}

#[tokio::test]
async fn a_logs_follow_is_streamed_through_as_it_comes() {
    let (f, ds) = fleet_with_daemons(1).await;
    let m = ds[0].stub.add("t1", "web", 512);
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", ln.local_addr().unwrap());
    let app = app(f.st.clone());
    tokio::spawn(async move { axum::serve(ln, app).await.unwrap() });
    let mut w = reqwest::Client::new()
        .get(format!(
            "{url}/v1/machines/{}/logs?since=12&follow=true",
            m.id
        ))
        .bearer_auth("api")
        .send()
        .await
        .unwrap();
    assert_eq!(w.status(), StatusCode::OK);
    assert_eq!(w.headers()["content-type"], "application/x-ndjson");
    assert_eq!(w.headers()["x-briqyard-host"], "d1");
    assert_eq!(
        ds[0].stub.calls().last().unwrap(),
        &format!("GET /v1/machines/{}/logs?since=12&follow=true", m.id)
    );
    // Each line the host sends reaches the client while the stream stays open.
    let tx = ds[0].stub.watcher.lock().unwrap().clone().unwrap();
    for line in ["one", "two"] {
        let l = serde_json::json!({"ts": "2026-10-21T10:00:00Z", "line": line});
        tx.send(l.to_string() + "\n").await.unwrap();
        assert_eq!(chunk(&mut w).await["line"], line);
    }
}

fn put_quota(
    f: &Fleet,
    path: &str,
    at: Option<&str>,
    machines: u32,
) -> impl std::future::Future<Output = (StatusCode, HeaderMap, String)> {
    let st = f.st.clone();
    let path = path.to_owned();
    let at = at.map(str::to_owned);
    async move {
        let extra: Vec<(&str, &str)> = at.as_deref().map(|v| ("if-match", v)).into_iter().collect();
        call_with(
            &st,
            std::net::IpAddr::from([127, 0, 0, 1]),
            &extra,
            "PUT",
            &path,
            "api",
            Some(serde_json::json!({ "machines": machines })),
        )
        .await
    }
}

/// A write that was refused gave its placement hold back: the holds that remain are the
/// `made` ones of the writes that landed, none still waiting for an answer.
fn assert_holds(f: &Fleet, landed: usize) {
    let reg = f.st.reg.lock().unwrap();
    let holds: Vec<_> = reg.hosts.values().flat_map(|h| &h.holds).collect();
    assert_eq!(holds.len(), landed, "{holds:?}");
    assert!(!reg.namespace_inflight("t1"), "{holds:?}");
}

#[tokio::test]
async fn a_conditional_quota_put_to_a_namespace_with_no_host_is_404_and_places_nothing() {
    let (f, ds) = fleet_in_regions(&["gra", "vin"]).await;
    for q in [
        "/v1/namespaces/t1/quota/at/100",
        "/v1/namespaces/t1/quota/at/100?region=vin",
        "/v1/tenants/t1/quota/at/100?region=gra",
    ] {
        let (s, _, body) = put_quota(&f, q, None, 3).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{q}: {body}");
        assert_eq!(json(&body)["code"], "not_found");
    }
    assert_eq!(pinned(&f.st, "t1"), None);
    assert_eq!(saved(&f.st).namespaces.get("t1"), None);
    for d in &ds {
        assert!(d.stub.quotas.lock().unwrap().is_empty());
        assert!(!d.stub.calls().iter().any(|c| c.starts_with("PUT ")));
    }
    assert_holds(&f, 0);
    // Without the header, the same write places it, as before.
    let (s, headers, body) = put_quota(&f, "/v1/namespaces/t1/quota?region=vin", None, 3).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(headers["x-briqyard-host"], "d2");
    assert_eq!(pinned(&f.st, "t1").as_deref(), Some("d2"));
}

#[tokio::test]
async fn a_conditional_quota_put_goes_to_the_namespaces_host_on_its_version() {
    let (f, ds) = fleet_in_regions(&["gra", "vin"]).await;
    let (s, _, body) = put_quota(&f, "/v1/namespaces/t1/quota?region=vin", None, 1).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let first: api::NamespaceQuota = serde_json::from_str(&body).unwrap();
    let (_, _, body) = call(&f.st, "GET", "/v1/namespaces/t1/quota", "api", None).await;
    let read: api::NamespaceQuota = serde_json::from_str(&body).unwrap();
    assert_eq!(read.version, first.version);
    // On the version it read: the host's answer, the header passed on to it.
    let at = read.version.to_string();
    let (s, headers, body) =
        put_quota(&f, &format!("/v1/namespaces/t1/quota/at/{at}"), None, 2).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(headers["x-briqyard-host"], "d2");
    let moved: api::NamespaceQuota = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (moved.version, moved.quota.machines),
        (read.version + 1, Some(2))
    );
    // On the one it moved from: 409 with the quota as it is, which the fleet does not touch.
    let (s, _, body) = put_quota(&f, &format!("/v1/namespaces/t1/quota/at/{at}"), None, 9).await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    let e: api::ApiError = serde_json::from_str(&body).unwrap();
    assert_eq!(e.code, "conflict");
    let now = e.quota.expect("the quota as it is");
    assert_eq!((now.version, now.quota.machines), (moved.version, Some(2)));
    assert_eq!(
        ds[1].stub.quotas.lock().unwrap().len(),
        2,
        "nothing written"
    );
}

#[tokio::test]
async fn a_conditional_quota_put_is_refused_for_a_host_that_would_ignore_it() {
    let (f, ds) = fleet_in_regions(&["gra"]).await;
    let (_, _, body) = put_quota(&f, "/v1/namespaces/t1/quota", None, 1).await;
    let at = serde_json::from_str::<api::NamespaceQuota>(&body)
        .unwrap()
        .version
        .to_string();
    // A host from before versions: its status does not say it takes them.
    ds[0]
        .stub
        .quota_version
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let calls = ds[0].stub.calls().len();
    let (s, _, body) = put_quota(&f, &format!("/v1/namespaces/t1/quota/at/{at}"), None, 5).await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "capability_unsupported");
    assert!(
        json(&body)["error"].as_str().unwrap().contains("host d1"),
        "{body}"
    );
    assert_eq!(
        ds[0].stub.calls()[calls..],
        ["GET /v1/status"],
        "asked what it supports, then nothing was forwarded"
    );
    assert_eq!(
        ds[0].stub.quotas.lock().unwrap().len(),
        1,
        "nothing written"
    );
    // A write with no version restricts nothing: it goes through, as ever.
    let (s, _, body) = put_quota(&f, "/v1/namespaces/t1/quota", None, 5).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    // The host upgraded: its status says so, and the write is forwarded.
    ds[0]
        .stub
        .quota_version
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (_, _, body) = call(&f.st, "GET", "/v1/namespaces/t1/quota", "api", None).await;
    let now = serde_json::from_str::<api::NamespaceQuota>(&body)
        .unwrap()
        .version
        .to_string();
    let (s, _, body) = put_quota(&f, &format!("/v1/namespaces/t1/quota/at/{now}"), None, 6).await;
    assert_eq!(s, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_host_that_lost_versions_after_its_status_was_read_writes_nothing() {
    let (f, ds) = fleet_in_regions(&["gra"]).await;
    let (_, _, body) = put_quota(&f, "/v1/namespaces/t1/quota", None, 1).await;
    let at = serde_json::from_str::<api::NamespaceQuota>(&body)
        .unwrap()
        .version
        .to_string();
    // Its status still says it takes versions (the probe passes), but the process that
    // answers the write is an older one: its plain `PUT` would ignore `If-Match` and write.
    ds[0]
        .stub
        .quota_rolled_back
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (s, _, body) = put_quota(&f, &format!("/v1/namespaces/t1/quota/at/{at}"), None, 5).await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "capability_unsupported");
    assert_eq!(
        ds[0].stub.quotas.lock().unwrap().len(),
        1,
        "nothing written by a host that ignores the condition"
    );
    assert_holds(&f, 1);
    // A bare 404 on the route is the one of a missing capability, whichever way it is reached.
    let (s, _, body) = put_quota(&f, &format!("/v1/namespaces/t1/quota/at/{at}"), None, 5).await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "capability_unsupported");
    assert_eq!(ds[0].stub.quotas.lock().unwrap().len(), 1);
    assert_holds(&f, 1);
    ds[0]
        .stub
        .quota_rolled_back
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (s, _, body) = put_quota(&f, "/v1/namespaces/t1/quota/at/7", None, 5).await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "conflict");
}

#[tokio::test]
async fn only_an_empty_or_non_json_404_is_a_missing_route_and_any_other_is_not_known() {
    let (f, ds) = fleet_in_regions(&["gra"]).await;
    let (_, _, body) = put_quota(&f, "/v1/namespaces/t1/quota", None, 1).await;
    let at = serde_json::from_str::<api::NamespaceQuota>(&body)
        .unwrap()
        .version;
    ds[0]
        .stub
        .quota_rolled_back
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let route = format!("/v1/namespaces/t1/quota/at/{at}");
    // A router's page that is no JSON is an unknown route, as an empty body is.
    *ds[0].stub.quota_route_says.lock().unwrap() = Some(("text/html", "<html>no such page</html>"));
    let (s, _, body) = put_quota(&f, &route, None, 5).await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "capability_unsupported");
    // JSON that is no error of the API is no word on the route: retryable, not "unsupported".
    *ds[0].stub.quota_route_says.lock().unwrap() =
        Some(("application/json", r#"{"message":"not here"}"#));
    let (s, _, body) = put_quota(&f, &route, None, 5).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(json(&body)["code"], "host_unreachable");
    assert_eq!(
        ds[0].stub.quotas.lock().unwrap().len(),
        1,
        "nothing written"
    );
    assert_holds(&f, 1);
}

#[tokio::test]
async fn a_redirect_of_a_conditional_quota_write_is_not_followed_and_writes_nothing() {
    let (f, ds) = fleet_in_regions(&["gra"]).await;
    let (_, _, body) = put_quota(&f, "/v1/namespaces/t1/quota", None, 1).await;
    let at = serde_json::from_str::<api::NamespaceQuota>(&body)
        .unwrap()
        .version;
    ds[0]
        .stub
        .quota_redirects
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let path = format!("/v1/namespaces/t1/quota/at/{at}");
    let (s, _, body) = put_quota(&f, &path, None, 5).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{path}: {body}");
    assert_eq!(json(&body)["code"], "host_unreachable");
    assert_eq!(
        ds[0].stub.quotas.lock().unwrap().len(),
        1,
        "nothing written by a request sent on to the plain route"
    );
    assert_holds(&f, 1);
}

#[tokio::test]
async fn a_namespace_the_host_does_not_have_is_its_own_404_not_a_missing_capability() {
    let (f, ds) = fleet_in_regions(&["gra"]).await;
    let (_, _, body) = put_quota(&f, "/v1/namespaces/t1/quota", None, 1).await;
    let at = serde_json::from_str::<api::NamespaceQuota>(&body)
        .unwrap()
        .version;
    // The fleet still has it on d1, which does not: the host's own structured 404.
    ds[0].stub.quotas.lock().unwrap().clear();
    let path = format!("/v1/namespaces/t1/quota/at/{at}");
    let (s, _, body) = put_quota(&f, &path, None, 5).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{path}: {body}");
    assert_eq!(json(&body)["code"], "not_found", "{path}: {body}");
    assert!(ds[0].stub.quotas.lock().unwrap().is_empty());
    assert_holds(&f, 1);
}

#[tokio::test]
async fn a_quota_put_at_a_version_goes_by_the_route_of_that_version_at_the_ingress() {
    let (f, ds) = fleet_in_regions(&["gra", "vin"]).await;
    let (_, _, body) = put_quota(&f, "/v1/namespaces/t1/quota?region=vin", None, 1).await;
    let at = serde_json::from_str::<api::NamespaceQuota>(&body)
        .unwrap()
        .version;
    let route = |v: &str| format!("/v1/namespaces/t1/quota/at/{v}");
    // The path's version is the one written on, the host's answer and its name coming back.
    let (s, headers, body) = put_quota(&f, &route(&at.to_string()), None, 2).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(headers["x-briqyard-host"], "d2");
    let moved: api::NamespaceQuota = serde_json::from_str(&body).unwrap();
    assert_eq!((moved.version, moved.quota.machines), (at + 1, Some(2)));
    // A stale one: 409 with the quota as it is, nothing written.
    let (s, _, body) = put_quota(&f, &route(&at.to_string()), None, 9).await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    let e: api::ApiError = serde_json::from_str(&body).unwrap();
    assert_eq!(e.quota.expect("the quota as it is").version, moved.version);
    assert_eq!(ds[1].stub.quotas.lock().unwrap().len(), 2);
    // The path's version wins over an If-Match that says another.
    let stale = at.to_string();
    let (s, _, body) = put_quota(&f, &route(&moved.version.to_string()), Some(&stale), 3).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (s, _, body) = put_quota(&f, &route(&stale), Some(&(at + 2).to_string()), 4).await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    assert_eq!(ds[1].stub.quotas.lock().unwrap().len(), 3);
    // Not a version: refused before placement or any host.
    let calls = ds[1].stub.calls().len();
    for bad in ["0", "abc", "-1"] {
        let (s, _, body) = put_quota(&f, &route(bad), None, 3).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {body}");
        assert_eq!(json(&body)["code"], "invalid");
    }
    assert_eq!(ds[1].stub.calls().len(), calls);
    // A namespace with no host is a 404 that places nothing, as on the plain route.
    let (s, _, body) = put_quota(&f, "/v1/namespaces/t9/quota/at/100?region=gra", None, 3).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(json(&body)["code"], "not_found");
    assert_eq!(pinned(&f.st, "t9"), None);
    assert_holds(&f, 3);
}

#[tokio::test]
async fn version_zero_and_what_is_not_a_version_are_refused_before_placement() {
    let (f, ds) = fleet_in_regions(&["gra"]).await;
    for at in ["0", "-1", "abc"] {
        let (s, _, body) =
            put_quota(&f, &format!("/v1/namespaces/t1/quota/at/{at}"), None, 3).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{at:?}: {body}");
        assert_eq!(json(&body)["code"], "invalid");
    }
    // The header form is gone: a plain write that carries one is refused, whatever it holds.
    for at in ["1", "100", "abc"] {
        let (s, _, body) = put_quota(&f, "/v1/namespaces/t1/quota", Some(at), 3).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{at:?}: {body}");
        assert_eq!(json(&body)["code"], "invalid");
        assert!(
            json(&body)["error"]
                .as_str()
                .unwrap()
                .contains("quota/at/{version}"),
            "{body}"
        );
    }
    assert_eq!(pinned(&f.st, "t1"), None);
    assert!(!ds[0].stub.calls().iter().any(|c| c.starts_with("PUT ")));
}

#[tokio::test]
async fn competing_conditional_quota_puts_through_the_fleet_have_one_winner() {
    let (f, ds) = fleet_in_regions(&["gra"]).await;
    let (_, _, body) = put_quota(&f, "/v1/namespaces/t1/quota", None, 1).await;
    let at = serde_json::from_str::<api::NamespaceQuota>(&body)
        .unwrap()
        .version
        .to_string();
    let answers = futures::future::join_all(
        (2..10).map(|n| put_quota(&f, &format!("/v1/namespaces/t1/quota/at/{at}"), None, n)),
    )
    .await;
    let won: Vec<&str> = answers
        .iter()
        .filter(|(s, _, _)| *s == StatusCode::OK)
        .map(|(_, _, b)| b.as_str())
        .collect();
    assert_eq!(won.len(), 1, "{answers:?}");
    assert!(answers
        .iter()
        .all(|(s, _, _)| *s == StatusCode::OK || *s == StatusCode::CONFLICT));
    assert_eq!(ds[0].stub.quotas.lock().unwrap().len(), 2);
    let won: api::NamespaceQuota = serde_json::from_str(won[0]).unwrap();
    let (_, _, body) = call(&f.st, "GET", "/v1/namespaces/t1/quota", "api", None).await;
    let now: api::NamespaceQuota = serde_json::from_str(&body).unwrap();
    assert_eq!((now.version, now.quota), (won.version, won.quota));
}

#[tokio::test]
async fn a_conditional_quota_put_the_host_has_no_namespace_for_makes_nothing_there() {
    let (f, ds) = fleet_in_regions(&["gra"]).await;
    // Pinned by a machine; the host has no quota record of it.
    ds[0].stub.add("t1", "web", 256);
    poll_static_hosts_once(&f.st).await;
    assert_eq!(pinned(&f.st, "t1").as_deref(), Some("d1"));
    let (s, _, body) = put_quota(&f, "/v1/namespaces/t1/quota/at/100", None, 3).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{body}");
    assert!(ds[0].stub.quotas.lock().unwrap().is_empty());
}
