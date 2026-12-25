use super::*;
use serde_json::json;

const LOST: &str = "/v1/hosts/h_lost/declare-lost";

fn fixture() -> Fleet {
    let mut f = join::joinable();
    let st = Arc::get_mut(&mut f.st).unwrap();
    st.cfg.retirement_floor = Some(Default::default());
    st.cfg.stopped_move_floor_epoch = Some("epoch_1".into());
    st.cfg.backup.store = format!("file://{}/backup", f._dir.path().display());
    st.cfg.backup.recipient = age::x25519::Identity::generate().to_public().to_string();
    st.backup = backup::Backup::open(&st.cfg.backup).unwrap();
    f
}

fn operation() -> api::move_reader::MoveIdentity {
    api::move_reader::MoveIdentity {
        operation: "mv_1".into(),
        machine: "m_1".into(),
        namespace: "ns_1".into(),
        stopped_version: 4,
        source: "h_lost".into(),
        target: "h_live".into(),
        endpoints: vec![],
    }
}

fn claim(pin: &str, operations: serde_json::Value) -> serde_json::Value {
    json!({
        "acknowledge_permanent_loss": true,
        "expected_predecessor": {
            "tls_fingerprint": pin,
            "enrollment_id": null
        },
        "operations": operations
    })
}

#[tokio::test]
async fn permanent_loss_rejects_missing_acknowledgement_before_host_lookup() {
    let f = fixture();
    let (status, _, body) = call(
        &f.st,
        "POST",
        LOST,
        "api",
        Some(json!({
            "acknowledge_permanent_loss": false,
            "expected_predecessor": {"tls_fingerprint": "x", "enrollment_id": null},
            "operations": []
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(f.st.reg.lock().unwrap().peer_losses.is_empty());
}

#[tokio::test]
async fn permanent_loss_requires_the_exact_sorted_operation_set() {
    let f = fixture();
    seed(&f.st, "h_lost", 4096, 0, 0, &[]);
    let pin = api::tls::fingerprint(b"lost host cert");
    let identity = operation();
    {
        let mut reg = f.st.reg.lock().unwrap();
        reg.hosts.get_mut("h_lost").unwrap().tls_fingerprint = pin.clone();
        reg.fenced_moves = serde_json::from_value(json!({
            "m_1": {
                "format": "v1",
                "identity": identity,
                "phase": "routed"
            }
        }))
        .unwrap();
    }
    let wrong_generation = api::move_reader::MoveIdentity {
        stopped_version: 3,
        ..operation()
    };
    let (status, _, body) = call(
        &f.st,
        "POST",
        LOST,
        "api",
        Some(claim(&pin, json!([wrong_generation]))),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "operation_set_changed");
    assert!(f.st.reg.lock().unwrap().peer_losses.is_empty());
}

#[tokio::test]
async fn permanent_loss_refuses_a_host_that_accepts_a_fresh_connection() {
    let f = fixture();
    seed(&f.st, "h_lost", 4096, 0, 0, &[]);
    let pin = api::tls::fingerprint(b"lost host cert");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    {
        let mut reg = f.st.reg.lock().unwrap();
        let host = reg.hosts.get_mut("h_lost").unwrap();
        host.tls_fingerprint = pin.clone();
        host.url = format!("http://127.0.0.1:{port}");
        reg.fenced_moves = serde_json::from_value(json!({
            "m_1": {"format": "v1", "identity": operation(), "phase": "routed"}
        }))
        .unwrap();
    }
    let (status, _, body) = call(
        &f.st,
        "POST",
        LOST,
        "api",
        Some(claim(&pin, json!([operation()]))),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "host_reachable_or_unknown");
    assert!(f.st.reg.lock().unwrap().peer_losses.is_empty());
    drop(listener);
}

#[tokio::test]
async fn a_reply_on_an_established_connection_invalidates_the_loss_attempt() {
    use std::time::Duration;
    use tokio::sync::Notify;

    for route in ["forward", "status", "metrics"] {
        let f = fixture();
        let (lost_cert, lost_pin) = certificate();
        let (survivor_cert, survivor_pin) = certificate();
        let tls = |cert: &rcgen::CertifiedKey| {
            api::tls::server_config(
                cert.cert.pem().as_bytes(),
                cert.key_pair.serialize_pem().as_bytes(),
            )
            .unwrap()
        };
        let lost_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lost_url = format!("https://{}", lost_listener.local_addr().unwrap());
        let survivor_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let survivor_url = format!("https://{}", survivor_listener.local_addr().unwrap());
        let sent = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let recorded = Arc::new(Notify::new());
        let lost_server = {
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls(&lost_cert)));
            let sent = sent.clone();
            let release = release.clone();
            tokio::spawn(async move {
                let (socket, _) = lost_listener.accept().await.unwrap();
                drop(lost_listener);
                let stream = tls.accept(socket).await.unwrap();
                let service =
                    hyper::service::service_fn(move |_: hyper::Request<hyper::body::Incoming>| {
                        let (sent, release) = (sent.clone(), release.clone());
                        async move {
                            sent.notify_one();
                            tokio::time::timeout(Duration::from_secs(5), release.notified())
                                .await
                                .unwrap();
                            Ok::<_, std::convert::Infallible>(
                                StatusCode::NO_CONTENT.into_response(),
                            )
                        }
                    });
                hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await
                    .unwrap();
            })
        };
        let id = operation();
        let survivor = Router::new()
            .route(
                "/v1/status",
                get(|| async { Json(json!({ "host_id": "daemon_live" })) }),
            )
            .route(
                api::move_reader::SETTLE_PEER_LOSS_PATH,
                post({
                    let (release, recorded, id) = (release.clone(), recorded.clone(), id.clone());
                    move || {
                        let (release, recorded, id) =
                            (release.clone(), recorded.clone(), id.clone());
                        async move {
                            release.notify_one();
                            tokio::time::timeout(Duration::from_secs(5), recorded.notified())
                                .await
                                .unwrap();
                            Json(json!({
                                "format":"v1", "identity":id, "daemon":"daemon_live",
                                "phase":"target_abandoned"
                            }))
                        }
                    }
                }),
            );
        let survivor_tls =
            axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(tls(&survivor_cert)));
        let survivor_server = tokio::spawn(async move {
            axum_server::from_tcp_rustls(survivor_listener, survivor_tls)
                .serve(survivor.into_make_service())
                .await
        });

        seed(&f.st, "h_lost", 4096, 0, 0, &[]);
        seed(&f.st, "h_live", 4096, 0, 0, &[]);
        let prior = {
            let mut reg = f.st.reg.lock().unwrap();
            let lost = reg.hosts.get_mut("h_lost").unwrap();
            lost.url = lost_url;
            lost.tls_fingerprint = lost_pin.clone();
            let live = reg.hosts.get_mut("h_live").unwrap();
            live.url = survivor_url;
            live.tls_fingerprint = survivor_pin;
            reg.fenced_moves = serde_json::from_value(json!({
                "m_1": {"format":"v1","identity":id,"phase":"routed"}
            }))
            .unwrap();
            reg.clone()
        };
        move_floor::tests::seed_intent(f.st.backup.as_ref().unwrap().floor_store(), &prior).await;
        let host = prior.hosts["h_lost"].clone();
        let st = f.st.clone();
        let read = tokio::spawn(async move {
            if route == "forward" {
                let response = crate::forward::forward(
                    &st,
                    &host,
                    Method::GET,
                    "/v1/status",
                    &HeaderMap::new(),
                    Bytes::new(),
                )
                .await;
                assert_eq!(response.status(), StatusCode::NO_CONTENT);
            } else if route == "status" {
                assert!(matches!(
                    crate::hosts::read_json::<serde_json::Value>(&st, &host, "/v1/status").await,
                    crate::hosts::Read::Answered(_)
                ));
            } else {
                let response = crate::scrape::host_metrics(State(st), Path(host.id)).await;
                assert_eq!(response.status(), StatusCode::NO_CONTENT);
            }
            recorded.notify_one();
        });
        tokio::time::timeout(Duration::from_secs(5), sent.notified())
            .await
            .unwrap();
        let (status, _, body) = call(
            &f.st,
            "POST",
            LOST,
            "api",
            Some(claim(&lost_pin, json!([id]))),
        )
        .await;
        read.await.unwrap();
        lost_server.await.unwrap();
        survivor_server.abort();
        assert_eq!(status, StatusCode::CONFLICT, "{route}: {body}");
        let reg = f.st.reg.lock().unwrap();
        assert!(reg.hosts.contains_key("h_lost"));
        assert!(!reg.retirements.contains_key("h_lost"));
        assert!(reg.peer_loss_pending("h_lost"));
    }
}

#[tokio::test]
async fn permanent_loss_keeps_pending_routes_fenced_until_the_exact_receipt_replays() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let f = fixture();
    let id = operation();
    let lost = std::net::TcpListener::bind("127.0.0.2:0").unwrap();
    let lost_url = format!("https://{}", lost.local_addr().unwrap());
    let lost_pin = api::tls::fingerprint(b"lost host fixture");
    let (cert, survivor_pin) = certificate();
    let tls = api::tls::server_config(
        cert.cert.pem().as_bytes(),
        cert.key_pair.serialize_pem().as_bytes(),
    )
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let survivor_url = format!("https://{}", listener.local_addr().unwrap());
    drop(lost);
    let attempts = Arc::new(AtomicUsize::new(0));
    let counter = attempts.clone();
    let replacement = Arc::new(AtomicBool::new(false));
    let report_replacement = replacement.clone();
    let expected = id.clone();
    let survivor = Router::new()
        .route(
            "/v1/status",
            get(move || {
                let is_replacement = report_replacement.load(Ordering::SeqCst);
                async move {
                    Json(json!({"host_id": if is_replacement {
                        "daemon_replacement"
                    } else {
                        "daemon_live"
                    }}))
                }
            }),
        )
        .route(
            api::move_reader::SETTLE_PEER_LOSS_PATH,
            post(move |Json(claim): Json<api::move_reader::SettlePeerLoss>| {
                let counter = counter.clone();
                let expected = expected.clone();
                async move {
                    assert_eq!(claim.lost_host, "h_lost");
                    assert_eq!(claim.identity, expected);
                    assert_eq!(claim.fleet_phase, api::move_reader::FleetPhase::Routed);
                    assert!(matches!(
                        claim.daemon.as_str(),
                        "daemon_live" | "daemon_replacement"
                    ));
                    if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                        assert_eq!(claim.daemon, "daemon_live");
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    Json(json!({
                        "format": "v1", "identity": expected,
                        "daemon": claim.daemon, "phase": "target_abandoned"
                    }))
                    .into_response()
                }
            }),
        );
    let server = tokio::spawn(async move {
        axum_server::from_tcp_rustls(
            listener,
            axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(tls)),
        )
        .serve(survivor.into_make_service())
        .await
    });
    seed(&f.st, "h_lost", 4096, 0, 0, &[]);
    seed(&f.st, "h_live", 4096, 0, 0, &[]);
    let prior = {
        let mut reg = f.st.reg.lock().unwrap();
        let lost = reg.hosts.get_mut("h_lost").unwrap();
        lost.url = lost_url.clone();
        lost.tls_fingerprint = lost_pin.clone();
        lost.token = "lost-fixture".into();
        let live = reg.hosts.get_mut("h_live").unwrap();
        live.url = survivor_url;
        live.tls_fingerprint = survivor_pin;
        reg.fenced_moves = serde_json::from_value(json!({
            "m_1": {"format": "v1", "identity": id, "phase": "routed"}
        }))
        .unwrap();
        (*reg).clone()
    };
    let store = f.st.backup.as_ref().unwrap().floor_store();
    move_floor::tests::seed_intent(store, &prior).await;
    let input = claim(&lost_pin, json!([id]));
    let (status, _, body) = call(&f.st, "POST", LOST, "api", Some(input.clone())).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let pending = Registry::load(&f.st.state_path).unwrap();
    assert!(matches!(
        pending.fence_machine("m_1"),
        registry::Fence::Unavailable(_)
    ));
    assert!(move_floor::verify(Some("epoch_1"), Some(store), &prior)
        .await
        .is_err());
    assert!(move_floor::verify(Some("epoch_1"), Some(store), &pending)
        .await
        .is_ok());
    let mut unbound = pending.clone();
    assert!(unbound
        .peer_losses
        .get_mut("h_lost")
        .unwrap()
        .survivors
        .take()
        .is_some());
    assert!(move_floor::verify(Some("epoch_1"), Some(store), &unbound)
        .await
        .is_err());
    let (status, _, body) = call(
        &f.st,
        "POST",
        "/v1/hosts/key",
        "lost-fixture",
        Some(json!({"url": lost_url})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "loss_pending");
    f.st.reg.lock().unwrap().peer_losses = pending.peer_losses.clone();
    let original_pin = {
        let mut reg = f.st.reg.lock().unwrap();
        std::mem::replace(
            &mut reg.hosts.get_mut("h_live").unwrap().tls_fingerprint,
            api::tls::fingerprint(b"replacement fixture"),
        )
    };
    let (status, _, body) = call(&f.st, "POST", LOST, "api", Some(input.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "survivor_changed");
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    f.st.reg
        .lock()
        .unwrap()
        .hosts
        .get_mut("h_live")
        .unwrap()
        .tls_fingerprint = original_pin;

    replacement.store(true, Ordering::SeqCst);
    let (status, _, body) = call(&f.st, "POST", LOST, "api", Some(input.clone())).await;
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "a changed survivor received a settlement POST"
    );
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "survivor_changed");
    {
        let reg = f.st.reg.lock().unwrap();
        assert!(reg.peer_loss_pending("h_lost"));
        assert!(!reg.retirements.contains_key("h_lost"));
    }
    replacement.store(false, Ordering::SeqCst);
    let seal = "fleet/stopped-moves/epoch_1/peer-loss/h_lost/finalized.json";
    store
        .create_verified_bytes(seal, b"conflicting test seal")
        .await
        .unwrap();
    let (status, _, body) = call(&f.st, "POST", LOST, "api", Some(input.clone())).await;
    assert!(!status.is_success(), "{body}");
    let mut unsealed = Registry::load(&f.st.state_path).unwrap();
    assert!(unsealed.peer_losses["h_lost"].finalized);
    assert!(!unsealed.hosts.contains_key("h_lost"));
    assert!(unsealed.retirements.contains_key("h_lost"));

    async fn assert_unsealed(st: &Arc<AppState>) {
        for path in [
            "/v1/machines/m_1",
            "/v1/machines",
            "/v1/machines?namespace=ns_1",
        ] {
            let (status, _, body) = call(st, "GET", path, "api", None).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
            assert_eq!(json(&body)["code"], "move_unresolved", "{path}: {body}");
        }
        let (status, headers, body) =
            call(st, "GET", "/v1/machines?partial=true", "api", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            headers[crate::lists::UNANSWERED_HOSTS],
            "h_live,h_lost",
            "{body}"
        );
        let (status, _, body) = call(st, "GET", LOST, "api", None).await;
        assert!(!status.is_success(), "{body}");
    }
    assert_unsealed(&f.st).await;
    store.delete(seal).await.unwrap();
    assert!(
        move_floor::verify_startup(Some("epoch_1"), Some(store), &mut unsealed, |_| Ok(()))
            .await
            .is_ok()
    );
    *f.st.reg.lock().unwrap() = unsealed;
    assert_unsealed(&f.st).await;
    let (status, _, body) = call(&f.st, "POST", LOST, "api", Some(input.clone())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(json(&body)["outcomes"][0]["fleet"]["phase"], "lost");
    assert_eq!(
        json(&body)["outcomes"][0]["survivor"]["daemon"],
        "daemon_live"
    );
    let mut terminal = Registry::load(&f.st.state_path).unwrap();
    assert!(matches!(
        terminal.fence_machine("m_1"),
        registry::Fence::Unavailable(_)
    ));
    move_floor::verify_startup(Some("epoch_1"), Some(store), &mut terminal, |_| Ok(()))
        .await
        .unwrap();
    assert!(matches!(
        terminal.fence_machine("m_1"),
        registry::Fence::Lost(_)
    ));
    assert!(!terminal.hosts.contains_key("h_lost"));
    assert!(terminal.retirements.contains_key("h_lost"));
    assert!(move_floor::verify(Some("epoch_1"), Some(store), &pending)
        .await
        .is_err());
    assert!(move_floor::verify(Some("epoch_1"), Some(store), &terminal)
        .await
        .is_ok());
    let (status, _, replay) = call(&f.st, "GET", LOST, "api", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body), json(&replay));
    let (status, _, lost_machine) = call(&f.st, "GET", "/v1/machines/m_1", "api", None).await;
    assert_eq!(status, StatusCode::GONE, "{lost_machine}");
    assert_eq!(json(&lost_machine)["code"], "move_lost");
    let (status, _, other_receipt) =
        call(&f.st, "GET", "/v1/hosts/h_lost/retirement", "api", None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{other_receipt}");
    assert_eq!(json(&other_receipt)["code"], "use_loss_receipt");
    let (status, _, replay) = call(&f.st, "POST", LOST, "api", Some(input)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body), json(&replay));
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    server.abort();
}
