use super::*;
use crate::registry::HostRec;
use briqyard_api::execution::{
    admission::{Journal, Role},
    KeyRole,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use tower::ServiceExt;

struct FixedClock(Option<Clock>);
impl ClockSource for FixedClock {
    fn qualified(&self) -> Option<QualifiedClock> {
        self.0.map(|interval| QualifiedClock {
            interval,
            valid_until: Instant::now() + std::time::Duration::from_secs(5),
        })
    }
}
struct StaleClock;
impl ClockSource for StaleClock {
    fn qualified(&self) -> Option<QualifiedClock> {
        Some(QualifiedClock {
            interval: Clock {
                now: 1000,
                uncertainty: 1,
            },
            valid_until: Instant::now() - std::time::Duration::from_secs(1),
        })
    }
}
fn fixture(clock: Arc<dyn ClockSource>) -> (Router, tempfile::TempDir) {
    let host = HostRec {
        id: "host".into(),
        url: "https://127.0.0.1:1".into(),
        token: "host-admin".into(),
        tls_fingerprint: "ab".repeat(32),
        ..Default::default()
    };
    let (app, dir, _) = fixture_with_host(clock, host);
    (app, dir)
}
fn fixture_with_host(
    clock: Arc<dyn ClockSource>,
    host: HostRec,
) -> (Router, tempfile::TempDir, String) {
    let (app, dir, epoch) = configured_fixture(clock, host, |_, _| {});
    (app.unwrap(), dir, epoch)
}
fn configured_fixture(
    clock: Arc<dyn ClockSource>,
    host: HostRec,
    configure: impl FnOnce(&mut String, &mut Credentials),
) -> (Result<Router, &'static str>, tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let journal =
        Journal::open(&dir.path().join("issuer"), Role::Authority("region".into())).unwrap();
    let key = Ed25519KeyPair::from_seed_unchecked(&[2; 32]).unwrap();
    let issuer =
        briqyard_api::execution::DurableIssuer::new(journal, key, "authority".into()).unwrap();
    let epoch = issuer.instance().to_owned();
    let transport = HostTransport::new(
        &host,
        "host-installer",
        "host-execution",
        std::time::Duration::from_secs(1),
    )
    .unwrap();
    let host_administrator = provision::digest(&host.token);
    let mut host_id = host.id;
    let mut credentials = Credentials {
        installer: "central-installer".into(),
        gateway: "gateway-only".into(),
        administrator: provision::digest("fleet-admin"),
        host_administrator,
    };
    configure(&mut host_id, &mut credentials);
    let app = router(
        issuer,
        transport,
        host_id,
        credentials,
        provision::digest("fleet-admin"),
        TrustConfig {
            keys: vec![VerificationKey {
                kid: "central".into(),
                role: KeyRole::Central,
                issuer: "central".into(),
                authority: None,
                public_key: [1; 32],
            }],
            central_issuer: "central".into(),
            authority_issuer: "authority".into(),
            audience: "host".into(),
        },
        clock,
    );
    (app, dir, epoch)
}
#[test]
fn constructor_checks_actual_host_and_fleet_administrator_credentials() {
    for change in 0..5 {
        let host = HostRec {
            id: "host".into(),
            url: "https://127.0.0.1:1".into(),
            token: "host-admin".into(),
            tls_fingerprint: "ab".repeat(32),
            ..Default::default()
        };
        let (result, _dir, _) =
            configured_fixture(Arc::new(FixedClock(None)), host, |host_id, credentials| {
                if change == 0 {
                    *host_id = "another-host".into();
                } else if change < 3 {
                    credentials.host_administrator = provision::digest("unrelated-placeholder");
                    if change == 1 {
                        credentials.installer = "host-admin".into();
                    } else {
                        credentials.gateway = "host-admin".into();
                    }
                } else {
                    credentials.administrator = provision::digest("unrelated-placeholder");
                    if change == 3 {
                        credentials.installer = "fleet-admin".into();
                    } else {
                        credentials.gateway = "fleet-admin".into();
                    }
                }
            });
        assert!(result.is_err());
    }
}
async fn request(app: &Router, action: &str, token: &str, body: Vec<u8>) -> Response {
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("/internal/authority/v1/{action}"))
        .header(header::CONTENT_TYPE, "application/json");
    if !token.is_empty() {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    app.clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap()
}
#[tokio::test]
async fn identity_reads_live_journals_only_for_the_installer() {
    let server = crate::execution_host::tests::server();
    let (app, _dir, epoch) = fixture_with_host(
        Arc::new(FixedClock(Some(Clock {
            now: 1000,
            uncertainty: 1,
        }))),
        server.host.clone(),
    );
    for token in [
        "",
        "gateway-only",
        "fleet-admin",
        server.host.token.as_str(),
    ] {
        assert_eq!(
            request(&app, "identity", token, b"{}".to_vec())
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        request(
            &app,
            "identity",
            "central-installer",
            br#"{"host":"other"}"#.to_vec()
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert!(server.calls.lock().unwrap().is_empty());
    for instance in ["first-host-instance", "replacement-host-instance"] {
        *server.instance.lock().unwrap() = instance.into();
        let response = request(&app, "identity", "central-installer", b"{}".to_vec()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({
                "authority":"region", "authority_epoch":epoch, "host":"host-one", "host_instance":instance,
            })
        );
    }
    assert_eq!(
        *server.calls.lock().unwrap(),
        vec![
            (
                "/internal/execution/v1/instance".into(),
                "Bearer host-installer".into()
            ),
            (
                "/internal/execution/v1/instance".into(),
                "Bearer host-installer".into()
            ),
        ]
    );
    let (replacement, _dir, next_epoch) = fixture_with_host(
        Arc::new(FixedClock(Some(Clock {
            now: 1000,
            uncertainty: 1,
        }))),
        server.host.clone(),
    );
    assert_ne!(epoch, next_epoch);
    let response = request(
        &replacement,
        "identity",
        "central-installer",
        b"{}".to_vec(),
    )
    .await;
    let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["authority_epoch"],
        next_epoch
    );
}

#[tokio::test]
async fn capabilities_answer_only_the_installer_and_read_nothing() {
    let server = crate::execution_host::tests::server();
    let (app, _dir, _epoch) = fixture_with_host(Arc::new(FixedClock(None)), server.host.clone());
    for token in ["", "gateway-only", "fleet-admin"] {
        assert_eq!(
            request(&app, "capabilities", token, b"{}".to_vec())
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        request(
            &app,
            "capabilities",
            "central-installer",
            br#"{"host":"other"}"#.to_vec()
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let response = request(&app, "capabilities", "central-installer", b"{}".to_vec()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
        serde_json::json!({ "capabilities": ["invalidate_retires_v1"] })
    );
    assert!(server.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn invalidate_retiring_is_routed_and_authorised_like_invalidate() {
    let server = crate::execution_host::tests::server();
    let (app, _dir, _epoch) = fixture_with_host(Arc::new(FixedClock(None)), server.host.clone());
    for action in ["invalidate", "invalidate_retiring"] {
        for token in ["", "gateway-only", "fleet-admin"] {
            assert_eq!(
                request(&app, action, token, b"{}".to_vec()).await.status(),
                StatusCode::UNAUTHORIZED,
                "{action}"
            );
        }
        assert_eq!(
            request(&app, action, "central-installer", b"{}".to_vec())
                .await
                .status(),
            StatusCode::BAD_REQUEST,
            "{action}"
        );
    }
    assert_eq!(
        request(
            &app,
            "invalidate_other",
            "central-installer",
            b"{}".to_vec()
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert!(server.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn identity_refuses_untrusted_host_and_unqualified_clock() {
    let server = crate::execution_host::tests::server();
    let mut host = server.host.clone();
    host.tls_fingerprint = "ab".repeat(32);
    let (app, _dir, _) = fixture_with_host(
        Arc::new(FixedClock(Some(Clock {
            now: 1000,
            uncertainty: 1,
        }))),
        host,
    );
    assert_eq!(
        request(&app, "identity", "central-installer", b"{}".to_vec())
            .await
            .status(),
        StatusCode::BAD_GATEWAY
    );
    let (app, _dir, _) = fixture_with_host(Arc::new(StaleClock), server.host.clone());
    assert_eq!(
        request(&app, "identity", "central-installer", b"{}".to_vec())
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(server.calls.lock().unwrap().is_empty());

    struct Once(std::sync::atomic::AtomicBool);
    impl ClockSource for Once {
        fn qualified(&self) -> Option<QualifiedClock> {
            self.0
                .swap(false, std::sync::atomic::Ordering::SeqCst)
                .then_some(QualifiedClock {
                    interval: Clock {
                        now: 1000,
                        uncertainty: 1,
                    },
                    valid_until: Instant::now() + std::time::Duration::from_secs(5),
                })
        }
    }
    let (app, _dir, _) = fixture_with_host(
        Arc::new(Once(std::sync::atomic::AtomicBool::new(true))),
        server.host.clone(),
    );
    assert_eq!(
        request(&app, "identity", "central-installer", b"{}".to_vec())
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(server.calls.lock().unwrap().len(), 1);
}
#[tokio::test]
async fn roles_body_limit_and_unknown_status_are_enforced_at_router() {
    let (app, _dir) = fixture(Arc::new(FixedClock(Some(Clock {
        now: 1000,
        uncertainty: 1,
    }))));
    let status = br#"{"id":"missing"}"#.to_vec();
    for action in ["projection", "projection_lookup"] {
        for token in ["", "central-installer", "fleet-admin"] {
            assert_eq!(
                request(&app, action, token, vec![]).await.status(),
                StatusCode::UNAUTHORIZED
            );
        }
    }
    assert_eq!(
        request(
            &app,
            "projection_lookup",
            "gateway-only",
            br#"{"delegation":"missing","grant":"presented"}"#.to_vec()
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(
            &app,
            "projection_lookup",
            "gateway-only",
            br#"{"delegation":"missing"}"#.to_vec()
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            &app,
            "projection",
            "gateway-only",
            br#"{"delegation_intent":"missing"}"#.to_vec()
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            &app,
            "projection",
            "gateway-only",
            br#"{"delegation_intent":"missing","grant":"presented"}"#.to_vec()
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(&app, "operation_status", "", status.clone())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            &app,
            "operation_status",
            "central-installer",
            status.clone()
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            &app,
            "installation_status",
            "gateway-only",
            br#"{"kind":"delegation","id":"missing"}"#.to_vec()
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&app, "register", "fleet-admin", vec![])
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&app, "revoke", "gateway-only", vec![])
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let response = request(&app, "operation_status", "gateway-only", status).await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
        serde_json::json!({"state":"unknown","evidence":null})
    );
    assert_eq!(
        request(
            &app,
            "installation_status",
            "central-installer",
            br#"{"kind":"delegation","id":"missing"}"#.to_vec()
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        request(&app, "exec", "gateway-only", vec![b'x'; MAX_BODY_BYTES + 1])
            .await
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
}
#[tokio::test]
async fn stale_or_absent_clock_refuses_mutation_before_host_call() {
    for source in [
        Arc::new(StaleClock) as Arc<dyn ClockSource>,
        Arc::new(FixedClock(None)),
    ] {
        let host = HostRec {
            id: "host".into(),
            url: "https://127.0.0.1:1".into(),
            token: "host-admin".into(),
            tls_fingerprint: "ab".repeat(32),
            ..Default::default()
        };
        let (app, _dir, epoch) = fixture_with_host(source, host);
        let record = HostRegistration {
            authority: "region".into(),
            epoch,
            key_id: "authority".into(),
            public_key: Ed25519KeyPair::from_seed_unchecked(&[2; 32])
                .unwrap()
                .public_key()
                .as_ref()
                .try_into()
                .unwrap(),
            host_instance: "instance".into(),
            generation: 1,
        };
        let body = serde_json::to_vec(&serde_json::json!({"id":"new","record":record})).unwrap();
        assert_eq!(
            request(&app, "register", "central-installer", body)
                .await
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            request(
                &app,
                "observe",
                "gateway-only",
                br#"{"id":"unknown"}"#.to_vec()
            )
            .await
            .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}
#[tokio::test]
async fn registration_route_returns_exact_ack_and_duplicate_is_status_only() {
    use axum::{extract::State, response::IntoResponse};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicUsize, Ordering};
    async fn endpoint(
        State(calls): State<Arc<AtomicUsize>>,
        uri: axum::http::Uri,
        body: axum::body::Bytes,
    ) -> Response {
        if uri.path().ends_with("/instance") {
            return Json(briqyard_api::execution::channel::Instance {
                host_instance: "instance".into(),
            })
            .into_response();
        }
        calls.fetch_add(1, Ordering::SeqCst);
        let record: HostRegistration = serde_json::from_slice(&body).unwrap();
        Json(briqyard_api::execution::channel::InstallationAck {
            host_instance: record.host_instance,
            generation: record.generation,
            digest: URL_SAFE_NO_PAD.encode(Sha256::digest(body)),
        })
        .into_response()
    }
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let config = briqyard_api::tls::server_config(
        cert.cert.pem().as_bytes(),
        cert.key_pair.serialize_pem().as_bytes(),
    )
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let host = HostRec {
        id: "host".into(),
        url: format!("https://{}", listener.local_addr().unwrap()),
        token: "host-admin".into(),
        tls_fingerprint: briqyard_api::tls::fingerprint(cert.cert.der()),
        ..Default::default()
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let handle = axum_server::Handle::new();
    let running = handle.clone();
    let app_host = axum::Router::new()
        .fallback(endpoint)
        .with_state(calls.clone());
    let task = tokio::spawn(async move {
        axum_server::from_tcp_rustls(
            listener,
            axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(config)),
        )
        .handle(running)
        .serve(app_host.into_make_service())
        .await
    });
    let (app, _dir, epoch) = fixture_with_host(
        Arc::new(FixedClock(Some(Clock {
            now: 1000,
            uncertainty: 1,
        }))),
        host,
    );
    let record = HostRegistration {
        authority: "region".into(),
        epoch,
        key_id: "authority".into(),
        public_key: Ed25519KeyPair::from_seed_unchecked(&[2; 32])
            .unwrap()
            .public_key()
            .as_ref()
            .try_into()
            .unwrap(),
        host_instance: "instance".into(),
        generation: 1,
    };
    let body =
        serde_json::to_vec(&serde_json::json!({"id":"registration", "record":record})).unwrap();
    let first = request(&app, "register", "central-installer", body.clone()).await;
    assert_eq!(first.status(), StatusCode::OK);
    let first: serde_json::Value =
        serde_json::from_slice(&to_bytes(first.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(first["state"], "ready");
    assert_eq!(first["evidence"]["host_instance"], "instance");
    let second = request(&app, "register", "central-installer", body).await;
    assert_eq!(second.status(), StatusCode::OK);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        request(
            &app,
            "installation_status",
            "central-installer",
            br#"{"kind":"ownership","id":"registration"}"#.to_vec()
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    handle.shutdown();
    task.abort();
}

/// A host whose install calls wait for a permit, so a test can hold a write open.
struct GatedHost {
    host: HostRec,
    gate: Arc<tokio::sync::Semaphore>,
    installs: Arc<std::sync::atomic::AtomicUsize>,
    handle: axum_server::Handle,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}
impl GatedHost {
    fn start() -> Self {
        use axum::response::IntoResponse;
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        use sha2::{Digest, Sha256};
        use std::sync::atomic::{AtomicUsize, Ordering};
        type Shared = (Arc<tokio::sync::Semaphore>, Arc<AtomicUsize>);
        async fn endpoint(
            State((gate, installs)): State<Shared>,
            uri: axum::http::Uri,
            body: axum::body::Bytes,
        ) -> Response {
            if uri.path().ends_with("/instance") {
                return Json(briqyard_api::execution::channel::Instance {
                    host_instance: "instance".into(),
                })
                .into_response();
            }
            installs.fetch_add(1, Ordering::SeqCst);
            gate.acquire().await.unwrap().forget();
            let record: HostRegistration = serde_json::from_slice(&body).unwrap();
            Json(briqyard_api::execution::channel::InstallationAck {
                host_instance: record.host_instance,
                generation: record.generation,
                digest: URL_SAFE_NO_PAD.encode(Sha256::digest(body)),
            })
            .into_response()
        }
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let config = briqyard_api::tls::server_config(
            cert.cert.pem().as_bytes(),
            cert.key_pair.serialize_pem().as_bytes(),
        )
        .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let host = HostRec {
            id: "host".into(),
            url: format!("https://{}", listener.local_addr().unwrap()),
            token: "host-admin".into(),
            tls_fingerprint: briqyard_api::tls::fingerprint(cert.cert.der()),
            ..Default::default()
        };
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let installs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handle = axum_server::Handle::new();
        let running = handle.clone();
        let app = axum::Router::new()
            .fallback(endpoint)
            .with_state((gate.clone(), installs.clone()));
        let task = tokio::spawn(async move {
            axum_server::from_tcp_rustls(
                listener,
                axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(config)),
            )
            .handle(running)
            .serve(app.into_make_service())
            .await
        });
        Self {
            host,
            gate,
            installs,
            handle,
            task,
        }
    }
    fn installs(&self) -> usize {
        self.installs.load(std::sync::atomic::Ordering::SeqCst)
    }
    async fn until_installs(&self, count: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while self.installs() < count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the host receives the install call");
    }
}
impl Drop for GatedHost {
    fn drop(&mut self) {
        self.handle.shutdown();
        self.task.abort();
    }
}

async fn json_reply(response: Response) -> serde_json::Value {
    serde_json::from_slice(&to_bytes(response.into_body(), 1 << 16).await.unwrap()).unwrap()
}

#[tokio::test]
async fn reads_proceed_while_a_write_is_held_and_writes_stay_serialized() {
    use std::time::Duration;
    let host = GatedHost::start();
    let (app, _dir, epoch) = fixture_with_host(
        Arc::new(FixedClock(Some(Clock {
            now: 1000,
            uncertainty: 1,
        }))),
        host.host.clone(),
    );
    let register = |id: &str, generation: u64| {
        let record = HostRegistration {
            authority: "region".into(),
            epoch: epoch.clone(),
            key_id: "authority".into(),
            public_key: Ed25519KeyPair::from_seed_unchecked(&[2; 32])
                .unwrap()
                .public_key()
                .as_ref()
                .try_into()
                .unwrap(),
            host_instance: "instance".into(),
            generation,
        };
        let body = serde_json::to_vec(&serde_json::json!({"id":id, "record":record})).unwrap();
        let app = app.clone();
        tokio::spawn(async move { request(&app, "register", "central-installer", body).await })
    };
    // The first registration is durable and sent; the host holds its answer.
    let first = register("registration", 1);
    host.until_installs(1).await;
    // A second write waits for the first: it has not reached the host.
    let second = register("registration-2", 2);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(host.installs(), 1);
    assert!(!second.is_finished());

    // Reads of every kind answer meanwhile, from the committed state.
    let read = |action: &'static str, body: &'static str| {
        let app = app.clone();
        let token = if action == "operation_status" {
            "gateway-only"
        } else {
            "central-installer"
        };
        async move {
            tokio::time::timeout(
                Duration::from_secs(1),
                request(&app, action, token, body.as_bytes().to_vec()),
            )
            .await
            .unwrap_or_else(|_| panic!("{action} waited for the write"))
        }
    };
    let identity = read("identity", "{}").await;
    assert_eq!(identity.status(), StatusCode::OK);
    let identity = json_reply(identity).await;
    assert_eq!(identity["authority_epoch"], epoch);
    assert_eq!(identity["authority"], "region");
    let status = read(
        "installation_status",
        r#"{"kind":"registration","id":"registration"}"#,
    )
    .await;
    assert_eq!(status.status(), StatusCode::OK);
    // The write has not returned: a read sees the state before it, not its intent.
    let status = json_reply(status).await;
    assert_eq!(status["state"], "unknown");
    // Projection reads answer too (a refusal here is an answer; a wait is not).
    let projection = read(
        "projection",
        r#"{"delegation_intent":"absent","grant":"absent"}"#,
    )
    .await;
    assert_ne!(projection.status(), StatusCode::SERVICE_UNAVAILABLE);
    let lookup = read(
        "projection_lookup",
        r#"{"delegation":"absent","grant":"absent"}"#,
    )
    .await;
    assert_ne!(lookup.status(), StatusCode::SERVICE_UNAVAILABLE);
    let operation = read("operation_status", r#"{"id":"absent"}"#).await;
    assert_eq!(json_reply(operation).await["state"], "unknown");
    assert!(!first.is_finished() && !second.is_finished());

    // Releasing the host finishes both writes, one after the other.
    host.gate.add_permits(2);
    for write in [first, second] {
        let response = tokio::time::timeout(Duration::from_secs(5), write)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(json_reply(response).await["state"], "ready");
    }
    assert_eq!(host.installs(), 2);
    // The later registration is the current one; a read now sees both commits.
    let status = read(
        "installation_status",
        r#"{"kind":"registration","id":"registration-2"}"#,
    )
    .await;
    assert_eq!(json_reply(status).await["state"], "ready");
}

#[tokio::test]
async fn a_write_queued_behind_another_records_its_lock_wait() {
    use std::time::Duration;
    let captured = crate::execution_timing::testing::capture();
    let host = GatedHost::start();
    let (app, _dir, epoch) = fixture_with_host(
        Arc::new(FixedClock(Some(Clock {
            now: 1000,
            uncertainty: 1,
        }))),
        host.host.clone(),
    );
    let register = |id: &str, generation: u64| {
        let record = HostRegistration {
            authority: "region".into(),
            epoch: epoch.clone(),
            key_id: "authority".into(),
            public_key: Ed25519KeyPair::from_seed_unchecked(&[2; 32])
                .unwrap()
                .public_key()
                .as_ref()
                .try_into()
                .unwrap(),
            host_instance: "instance".into(),
            generation,
        };
        let body = serde_json::to_vec(&serde_json::json!({"id":id, "record":record})).unwrap();
        let app = app.clone();
        tokio::spawn(async move { request(&app, "register", "central-installer", body).await })
    };
    let first = register("registration", 1);
    host.until_installs(1).await;
    let second = register("registration-2", 2);
    tokio::time::sleep(Duration::from_millis(200)).await;
    host.gate.add_permits(2);
    for write in [first, second] {
        let response = tokio::time::timeout(Duration::from_secs(5), write)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    let lines = captured.lines();
    assert_eq!(lines.len(), 2);
    let ms = |line: &serde_json::Value, field: &str| line[field].as_f64().unwrap();
    let (first, second) = (&lines[0], &lines[1]);
    assert_eq!(
        (first["op"].as_str(), second["op"].as_str()),
        (Some("register"), Some("register"))
    );
    assert_eq!(
        (first["outcome"].as_str(), second["outcome"].as_str()),
        (Some("ok"), Some("ok"))
    );
    assert!(ms(first, "lock_wait_ms") < ms(second, "lock_wait_ms"));
    assert!(ms(first, "rpc_locked_ms") >= 150.0);
    assert_eq!(ms(first, "rpc_unlocked_ms"), 0.0);
    assert!(ms(first, "lock_held_ms") >= ms(first, "rpc_locked_ms"));
    assert!(first["commit_count"].as_u64().unwrap() >= 1);
    assert!(ms(first, "commit_ms") > 0.0);
    assert!(ms(first, "commit_ms") >= ms(first, "commit_file_fsync_ms"));
    assert!(ms(first, "total_ms") >= ms(first, "lock_held_ms"));
    assert_eq!(second["lock_count"], 1);
    assert!(ms(second, "lock_wait_ms") >= 100.0);
}

#[tokio::test]
async fn a_write_cancelled_while_queued_still_reports_how_long_it_waited() {
    use std::time::Duration;
    let captured = crate::execution_timing::testing::capture();
    let host = GatedHost::start();
    let (app, _dir, epoch) = fixture_with_host(
        Arc::new(FixedClock(Some(Clock {
            now: 1000,
            uncertainty: 1,
        }))),
        host.host.clone(),
    );
    let register = |id: &str, generation: u64| {
        let record = HostRegistration {
            authority: "region".into(),
            epoch: epoch.clone(),
            key_id: "authority".into(),
            public_key: Ed25519KeyPair::from_seed_unchecked(&[2; 32])
                .unwrap()
                .public_key()
                .as_ref()
                .try_into()
                .unwrap(),
            host_instance: "instance".into(),
            generation,
        };
        let body = serde_json::to_vec(&serde_json::json!({"id":id, "record":record})).unwrap();
        let app = app.clone();
        tokio::spawn(async move { request(&app, "register", "central-installer", body).await })
    };
    let first = register("registration", 1);
    host.until_installs(1).await;
    let queued = register("registration-2", 2);
    tokio::time::sleep(Duration::from_millis(300)).await;
    queued.abort();
    assert!(queued.await.unwrap_err().is_cancelled());
    assert_eq!(host.installs(), 1);
    host.gate.add_permits(1);
    let response = tokio::time::timeout(Duration::from_secs(5), first)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let lines = captured.lines();
    assert_eq!(lines.len(), 2);
    let cancelled = &lines[0];
    assert_eq!(cancelled["op"], "register");
    assert_eq!(cancelled["outcome"], "cancelled");
    assert_eq!(cancelled["lock_count"], 0);
    assert_eq!(cancelled["lock_held_ms"].as_f64().unwrap(), 0.0);
    assert!(cancelled["lock_wait_ms"].as_f64().unwrap() >= 150.0);
    assert_eq!(lines[1]["outcome"], "ok");
}

/// A clock that is qualified except at one call: the second after it is armed. For
/// `register` that is the recheck after the host acknowledged, between the ack commit and
/// the commit that refuses readiness. It holds that call open until released.
struct WindowClock {
    armed: std::sync::atomic::AtomicBool,
    calls: std::sync::atomic::AtomicUsize,
    in_window: std::sync::atomic::AtomicBool,
    release: std::sync::atomic::AtomicBool,
}
impl ClockSource for WindowClock {
    fn qualified(&self) -> Option<QualifiedClock> {
        use std::sync::atomic::Ordering::SeqCst;
        let ok = Some(QualifiedClock {
            interval: Clock {
                now: 1000,
                uncertainty: 1,
            },
            valid_until: Instant::now() + std::time::Duration::from_secs(5),
        });
        if !self.armed.load(SeqCst) {
            return ok;
        }
        // 1st armed call: the clock given to the ack commit. 2nd: the outcome recheck.
        if self.calls.fetch_add(1, SeqCst) + 1 != 2 {
            return ok;
        }
        self.in_window.store(true, SeqCst);
        while !self.release.load(SeqCst) {
            std::thread::yield_now();
        }
        None
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_never_sees_ready_that_the_same_action_then_refuses() {
    use std::sync::atomic::Ordering::SeqCst;
    use std::time::Duration;
    let host = GatedHost::start();
    let clock = Arc::new(WindowClock {
        armed: false.into(),
        calls: 0.into(),
        in_window: false.into(),
        release: false.into(),
    });
    let (app, _dir, epoch) = fixture_with_host(clock.clone(), host.host.clone());
    let record = HostRegistration {
        authority: "region".into(),
        epoch: epoch.clone(),
        key_id: "authority".into(),
        public_key: Ed25519KeyPair::from_seed_unchecked(&[2; 32])
            .unwrap()
            .public_key()
            .as_ref()
            .try_into()
            .unwrap(),
        host_instance: "instance".into(),
        generation: 1,
    };
    let body =
        serde_json::to_vec(&serde_json::json!({"id":"registration","record":record})).unwrap();
    let writer = app.clone();
    let write =
        tokio::spawn(async move { request(&writer, "register", "central-installer", body).await });
    host.until_installs(1).await;
    clock.armed.store(true, SeqCst);
    host.gate.add_permits(1);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !clock.in_window.load(SeqCst) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    // The ack is committed; the action has not returned and will refuse readiness.
    assert!(!write.is_finished());
    let status = br#"{"kind":"registration","id":"registration"}"#.to_vec();
    let during = json_reply(
        request(
            &app,
            "installation_status",
            "central-installer",
            status.clone(),
        )
        .await,
    )
    .await;
    clock.release.store(true, SeqCst);
    let response = tokio::time::timeout(Duration::from_secs(5), write)
        .await
        .unwrap()
        .unwrap();
    let after =
        json_reply(request(&app, "installation_status", "central-installer", status).await).await;
    // Before the action: nothing. After it: the permanent refusal. Never `ready`.
    assert_eq!(during["state"], "unknown");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(after["state"], "pending");
}

#[test]
fn credential_configuration_refuses_reuse_and_empty_values() {
    // Constructor validation is pure and occurs before a listener exists.
    let c = Credentials {
        installer: "i".into(),
        gateway: "g".into(),
        administrator: provision::digest("a"),
        host_administrator: provision::digest("h"),
    };
    assert!(valid_credentials(&c));
    for (i, g, a, h) in [
        ("", "g", "a", "h"),
        ("i", "", "a", "h"),
        ("x", "x", "a", "h"),
        ("a", "g", "a", "h"),
        ("i", "h", "a", "h"),
    ] {
        assert!(!valid_credentials(&Credentials {
            installer: i.into(),
            gateway: g.into(),
            administrator: provision::digest(a),
            host_administrator: provision::digest(h)
        }));
    }
}

#[tokio::test]
async fn operation_renewal_routes_require_installer_and_remain_disabled_by_default() {
    let (app, _dir) = fixture(Arc::new(FixedClock(Some(Clock {
        now: 1000,
        uncertainty: 1,
    }))));
    for action in [
        "operation_active",
        "operation_protect",
        "operation_continue",
    ] {
        for (credential, expected) in [
            ("gateway-only", StatusCode::UNAUTHORIZED),
            ("central-installer", StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/internal/authority/v1/{action}"))
                        .header(header::AUTHORIZATION, format!("Bearer {credential}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from("{}"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
        }
    }
}
#[test]
fn one_live_dispatch_owner_cannot_be_reconstructed_from_retained_status() {
    let live = Arc::new(LiveOperations::default());
    let owner = live.enter("operation").unwrap();
    assert!(live.contains("operation"));
    assert!(live.enter("operation").is_err());
    drop(owner);
    assert!(!live.contains("operation"));
}

#[tokio::test]
async fn authorization_clock_is_installer_only_qualified_and_independent_of_renewable_gate() {
    let server = crate::execution_host::tests::server();
    let (app, _dir, _) = fixture_with_host(
        Arc::new(FixedClock(Some(Clock {
            now: 1000,
            uncertainty: 1,
        }))),
        server.host.clone(),
    );
    for token in [
        "",
        "gateway-only",
        "fleet-admin",
        "host-installer",
        "host-execution",
    ] {
        assert_eq!(
            request(&app, "authorization_clock", token, b"{}".to_vec())
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        request(
            &app,
            "authorization_clock",
            "central-installer",
            br#"{"host":"other"}"#.to_vec()
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let response = request(
        &app,
        "authorization_clock",
        "central-installer",
        b"{}".to_vec(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let result: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 1024).await.unwrap()).unwrap();
    assert_eq!(
        result,
        serde_json::json!({"authority":{"now":1000,"uncertainty":1},"host":{"now":1000,"uncertainty":1}})
    );
    assert_eq!(
        *server.calls.lock().unwrap(),
        vec![(
            "/internal/execution/v1/clock".into(),
            "Bearer host-installer".into()
        )]
    );
    for clock in [
        Arc::new(FixedClock(None)) as Arc<dyn ClockSource>,
        Arc::new(StaleClock),
    ] {
        let (app, _dir, _) = fixture_with_host(clock, server.host.clone());
        assert_eq!(
            request(
                &app,
                "authorization_clock",
                "central-installer",
                b"{}".to_vec()
            )
            .await
            .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
    assert_eq!(server.calls.lock().unwrap().len(), 1);
}
