//! The selected host's own word gates every request that carries a gateway policy (ADR 0143).
use super::*;

pub(super) fn bound(namespace: &str) -> serde_json::Value {
    let mut body = create_body(namespace, "consumer", 128);
    body["egress"] = serde_json::json!({
        "mode": "via", "via": "gateway",
        "gateway_policy": {
            "policy_format": 1,
            "policy_digest": format!("sha256:{}", "ab".repeat(32)),
            "enforcement_version": 1
        }
    });
    body
}

#[tokio::test]
async fn a_host_without_the_capability_never_receives_a_bound_create() {
    let (f, ds) = fleet_with_daemons(1).await;
    ds[0].stub.gateway_policy.store(false, Ordering::SeqCst);
    ds[0].stub.calls.lock().unwrap().clear();
    let (status, _, body) = call(&f.st, "POST", "/v1/machines", "api", Some(bound("new"))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "capability_unsupported");
    assert!(ds[0].stub.creates.lock().unwrap().is_empty());
    // A restore that leaves egress to its backup may inherit a binding: also refused.
    let mut restore = create_body("new", "restored", 128);
    restore["restore"] = serde_json::json!({"machine_id": "m_0123456789ab", "backup": "latest"});
    let (status, _, body) = call(&f.st, "POST", "/v1/machines", "api", Some(restore)).await;
    assert_ne!(status, StatusCode::CREATED, "{body}");
    assert!(ds[0].stub.creates.lock().unwrap().is_empty());
    // A gateway put with a policy, and the readback, are refused the same way.
    let put = serde_json::json!({"image": "i", "port": 1, "policy": bound("x")["egress"]["gateway_policy"]});
    let (status, _, body) =
        call(&f.st, "PUT", "/v1/namespaces/new/gateway", "api", Some(put)).await;
    assert_eq!(
        json(&body)["code"],
        "capability_unsupported",
        "{status} {body}"
    );
    // The same host, now saying yes, receives the field untouched.
    ds[0].stub.gateway_policy.store(true, Ordering::SeqCst);
    let (status, _, body) = call(&f.st, "POST", "/v1/machines", "api", Some(bound("new"))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(ds[0].stub.creates.lock().unwrap()[0]
        .egress
        .as_ref()
        .unwrap()
        .gateway_policy
        .is_some());
}

#[test]
fn only_requests_that_carry_a_policy_need_the_capability() {
    use axum::http::Method;
    let json = |v: serde_json::Value| serde_json::to_vec(&v).unwrap();
    let needs_gateway_policy = |method: &Method, path: &str, body: &[u8]| {
        crate::forward::request_body::capabilities(method, path, body)
            .ok()
            .expect("valid request")
            .gateway_policy
    };
    let plain = json(serde_json::json!({"egress": {"mode": "via", "via": "gateway"}}));
    assert!(!needs_gateway_policy(&Method::POST, "/v1/machines", &plain));
    assert!(!needs_gateway_policy(
        &Method::PUT,
        "/v1/namespaces/t/gateway",
        &json(serde_json::json!({"image": "i", "port": 1}))
    ));
    assert!(needs_gateway_policy(
        &Method::PATCH,
        "/v1/machines/m_1",
        &bound_egress()
    ));
    assert!(needs_gateway_policy(
        &Method::POST,
        "/v1/namespaces/t/gateway/policy-status",
        b"{}"
    ));
    assert!(needs_gateway_policy(
        &Method::PUT,
        "/v1/namespaces/t/gateway",
        &json(serde_json::json!({"policy": {}}))
    ));
    assert!(!needs_gateway_policy(&Method::GET, "/v1/machines", b""));
}

fn bound_egress() -> Vec<u8> {
    serde_json::to_vec(&bound("t")).unwrap()
}

#[tokio::test]
async fn malformed_create_selectors_are_refused_before_placement() {
    let f = fleet(config::Config {
        token: "api".into(),
        ..Default::default()
    });
    for fields in [
        serde_json::json!({"restore":{"machine_id":"not an id"}, "runtime_class":"nested"}),
        serde_json::json!({"fork":{"machine_id":"m_1", "snapshot":"not a selector"}}),
        serde_json::json!({"fork":{"machine_id":"not an id"}}),
        serde_json::json!({"namespace":"not an id"}),
        serde_json::json!({"egress":[]}),
        serde_json::json!({"size":[]}),
        serde_json::json!({"restore":[]}),
    ] {
        let mut req = create_body("new", "consumer", 128);
        req.as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let (status, _, _) = call(&f.st, "POST", "/v1/machines", "api", Some(req)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{fields}");
    }
    assert!(f.st.reg.lock().unwrap().namespaces.is_empty());
}

#[tokio::test]
async fn malformed_egress_is_not_forwarded() {
    let (f, ds) = fleet_with_daemons(1).await;
    let m = ds[0].stub.add("t1", "consumer", 128);
    f.st.reg
        .lock()
        .unwrap()
        .machines
        .insert(m.id.clone(), "d1".into());
    ds[0].stub.calls.lock().unwrap().clear();
    let (status, _, _) = call(
        &f.st,
        "PATCH",
        &format!("/v1/machines/{}", m.id),
        "api",
        Some(serde_json::json!({"egress":{"siblings":"not a boolean"}})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(ds[0].stub.calls().iter().all(|c| !c.starts_with("PATCH")));
}

#[tokio::test]
async fn ordinary_create_body_stays_within_axums_two_mib_limit() {
    let f = fleet(config::Config {
        token: "api".into(),
        ..Default::default()
    });
    let mut req = create_body("new", "consumer", 128);
    req["extra"] = "x".repeat(2 * 1024 * 1024).into();
    let (status, _, _) = call(&f.st, "POST", "/v1/machines", "api", Some(req)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(f.st.reg.lock().unwrap().namespaces.is_empty());
}

#[tokio::test]
async fn a_create_without_resolution_forwards_the_original_bytes() {
    let f = fleet(config::Config::default());
    let daemon = Router::new().route(
        "/v1/machines",
        post(|body: Bytes| async move { (StatusCode::UNPROCESSABLE_ENTITY, body) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, daemon).await.unwrap() });
    seed(&f.st, "d1", 2048, 0, 0, &[]);
    f.st.reg.lock().unwrap().hosts.get_mut("d1").unwrap().url = format!("http://{addr}");
    let raw = br#"{ "tenant":"ns", "name":"ok", "image":"example", "unknown":{"future":[3,2,1]},
          "size": {"memory_mb":128, "vcpus":1} }"#;
    let req = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/v1/machines")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(raw.as_slice()))
        .unwrap();
    let response = app(f.st.clone()).oneshot(req).await.unwrap();
    server.abort();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let echoed = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(echoed.as_ref(), raw);
}

#[tokio::test]
async fn gateway_requires_a_json_object_before_considering_placement() {
    let (f, daemons) = fleet_with_daemons(1).await;
    let before = f.st.reg.lock().unwrap().rev();
    let disk = std::fs::read(&f.st.state_path).unwrap();
    daemons[0].stub.calls.lock().unwrap().clear();
    for body in [
        serde_json::json!(["fixture", null, {}, [], null, 8080]),
        serde_json::json!({"image":"fixture","port":8080,"size":[1,null,256]}),
    ] {
        let (status, _, _) = call(
            &f.st,
            "PUT",
            "/v1/namespaces/fixture/gateway",
            "api",
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(before, f.st.reg.lock().unwrap().rev());
        assert_eq!(std::fs::read(&f.st.state_path).unwrap(), disk);
        assert!(daemons[0].stub.calls().is_empty());
    }
}

fn holds(f: &Fleet) -> usize {
    f.st.reg
        .lock()
        .unwrap()
        .hosts
        .values()
        .map(|h| h.holds.len())
        .sum()
}

#[tokio::test]
async fn an_ordered_gateway_put_reaches_only_a_host_that_serves_the_route() {
    let (f, ds) = fleet_with_daemons(1).await;
    let put = |path: &'static str| {
        let f = &f;
        async move {
            call(
                &f.st,
                "PUT",
                path,
                "api",
                Some(serde_json::json!({"image": "i", "port": 1})),
            )
            .await
        }
    };
    // An ordered put never places a namespace: the fleet has none of that name.
    let (status, _, body) = put("/v1/namespaces/new/gateway/at/3").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(ds[0].stub.gateways.lock().unwrap().is_empty());
    // A plain put makes it.
    let (status, _, body) = put("/v1/namespaces/new/gateway").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    ds[0].stub.gateways.lock().unwrap().clear();
    let made = holds(&f);
    // A host that does not say it orders puts is never sent one.
    ds[0].stub.gateway_generation.store(false, Ordering::SeqCst);
    let (status, _, body) = put("/v1/namespaces/new/gateway/at/3").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "capability_unsupported");
    assert!(ds[0].stub.gateways.lock().unwrap().is_empty());
    assert_eq!(holds(&f), made);
    // An unordered put is as before.
    let (status, _, body) = put("/v1/namespaces/new/gateway").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    ds[0].stub.gateways.lock().unwrap().clear();
    // A loaded policy in an ordered put needs the host's policy gate as a plain one does.
    let bound = serde_json::json!({"image": "i", "port": 1, "policy": bound("x")["egress"]["gateway_policy"]});
    ds[0].stub.gateway_generation.store(true, Ordering::SeqCst);
    ds[0].stub.gateway_policy.store(false, Ordering::SeqCst);
    let (status, _, body) = call(
        &f.st,
        "PUT",
        "/v1/namespaces/new/gateway/at/3",
        "api",
        Some(bound),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(ds[0].stub.gateways.lock().unwrap().is_empty());
    ds[0].stub.gateway_policy.store(true, Ordering::SeqCst);
    // The one put that landed holds what it took until the host reports it; a refusal holds nothing.
    let landed = holds(&f);
    // A host whose status says yes but whose process is an older one (rolled back between the
    // probe and the put) has no such route, and writes nothing.
    ds[0].stub.gateway_generation.store(true, Ordering::SeqCst);
    ds[0]
        .stub
        .gateway_at_rolled_back
        .store(true, Ordering::SeqCst);
    let (status, _, body) = put("/v1/namespaces/new/gateway/at/3").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "capability_unsupported");
    assert!(ds[0].stub.gateways.lock().unwrap().is_empty());
    assert_eq!(holds(&f), landed);
    // A host that serves it takes the put at the generation in the path.
    ds[0]
        .stub
        .gateway_at_rolled_back
        .store(false, Ordering::SeqCst);
    let (status, _, body) = put("/v1/namespaces/new/gateway/at/3").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        *ds[0].stub.gateway_puts.lock().unwrap(),
        vec![("new".to_string(), 3)]
    );
    assert_eq!(f.st.reg.lock().unwrap().namespaces["new"], ds[0].stub.id);
    // The tenants alias takes it too; a generation that is not a number above 0 never reaches a host.
    let (status, _, _) = put("/v1/tenants/new/gateway/at/4").await;
    assert_eq!(status, StatusCode::OK);
    for bad in ["0", "-1", "x", "1.5"] {
        let path: &'static str =
            Box::leak(format!("/v1/namespaces/new/gateway/at/{bad}").into_boxed_str());
        let (status, _, _) = put(path).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(ds[0].stub.gateway_puts.lock().unwrap().len(), 2);
}
