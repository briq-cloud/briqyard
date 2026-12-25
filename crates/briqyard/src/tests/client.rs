//! The client against a stub API on loopback.

use super::*;

const ENROLLMENT_ID: &str = "00112233445566778899aabbccddeeff";

struct TempOperationFile(std::path::PathBuf);

impl Drop for TempOperationFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[tokio::test]
async fn host_enrollment_uses_only_its_dedicated_routes() {
    let receipt =
        r#"{"host_id":"h1","enrollment_id":"00112233445566778899aabbccddeeff","withdrawn":true}"#;
    let admitted = receipt.replace("true", "false");
    let stock = r#"{"id":"h_192-0-2-1","url":"https://192.0.2.1:7420","state":"provisioning","capacity":{"memory_mb":0,"vcpus":0},"used":{"memory_mb":0,"vcpus":0},"machines":0,"last_seen":"2026-12-04T00:00:00Z"}"#;
    let (url, stub) = stub(vec![
        (StatusCode::ACCEPTED, JSON.to_vec(), receipt),
        (StatusCode::OK, JSON.to_vec(), receipt),
        (StatusCode::OK, JSON.to_vec(), receipt),
        (StatusCode::OK, JSON.to_vec(), &admitted),
        (StatusCode::ACCEPTED, JSON.to_vec(), stock),
    ])
    .await;
    let c = client(&url, Some("fixture-fleet-bearer"));
    let add = [
        "host",
        "add",
        "192.0.2.1",
        "--address",
        "192.0.2.2",
        "--region",
        "test",
        "--id",
        "h1",
        "--public-tcp-ports",
        "443",
        "--initially-withdrawn",
        ENROLLMENT_ID,
    ];
    for args in [
        add.as_slice(),
        add.as_slice(),
        &["host", "enrollment", "h1"],
        &["host", "readmit", "h1", "--enrollment-id", ENROLLMENT_ID],
    ] {
        run::run(&c, parse(args).cmd).await.unwrap();
    }
    let args = &["host", "add", "192.0.2.1"];
    run::run(&c, parse(args).cmd).await.unwrap();
    let seen = stub.seen.lock().unwrap();
    assert_eq!(seen.len(), 5);
    let flattened = serde_json::json!({
        "ssh": "192.0.2.1", "address": "192.0.2.2", "region": "test",
        "id": "h1", "public_tcp_ports": [443], "enrollment_id": ENROLLMENT_ID,
    });
    for request in &seen[..2] {
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/v1/hosts/initially-withdrawn");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&request.body).unwrap(),
            flattened
        );
    }
    assert_eq!(seen[2].method, "GET");
    assert_eq!(seen[2].path, "/v1/hosts/h1/enrollment");
    assert_eq!(seen[2].body, "");
    assert_eq!(seen[3].method, "POST");
    assert_eq!(seen[3].path, "/v1/hosts/h1/readmit");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&seen[3].body).unwrap(),
        serde_json::json!({ "enrollment_id": ENROLLMENT_ID })
    );
    assert_eq!(seen[4].method, "POST");
    assert_eq!(seen[4].path, "/v1/hosts");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&seen[4].body).unwrap(),
        serde_json::json!({ "ssh": "192.0.2.1", "address": "", "region": "", "id": "" })
    );
    for request in seen.iter() {
        assert_eq!(
            request.authorization.as_deref(),
            Some("Bearer fixture-fleet-bearer")
        );
        assert!(!request.body.contains("fixture-fleet-bearer"));
    }
}

#[tokio::test]
async fn host_enrollment_rejects_bad_paths_without_sending_and_never_falls_back() {
    let (url, stub) = stub(vec![
        (StatusCode::NOT_FOUND, JSON.to_vec(), r#"{"error":"fixture-fleet-bearer","code":"not_found"}"#),
        (
            StatusCode::TEMPORARY_REDIRECT,
            vec![("location", "/v1/hosts/h1/undrain")],
            "",
        ),
        (StatusCode::OK, JSON.to_vec(), r#"{"host_id":"other","enrollment_id":"00112233445566778899aabbccddeeff","withdrawn":false}"#),
    ]).await;
    let c = Client {
        http: crate::client::http_client(None).unwrap(),
        ..client(&url, Some("fixture-fleet-bearer"))
    };
    for args in [
        ["host", "enrollment", "../h1"].as_slice(),
        &[
            "host",
            "readmit",
            "h1?other",
            "--enrollment-id",
            ENROLLMENT_ID,
        ],
        &[
            "host",
            "add",
            "192.0.2.1",
            "--initially-withdrawn",
            "00112233445566778899AABBCCDDEEFF",
        ],
        &["host", "readmit", "h1", "--enrollment-id", "short"],
    ] {
        assert_eq!(fails(args), ErrorKind::ValueValidation);
    }
    let cmd = parse(&[
        "host",
        "add",
        "192.0.2.1",
        "--id",
        "h1%2f",
        "--initially-withdrawn",
        ENROLLMENT_ID,
    ])
    .cmd;
    assert!(run::run(&c, cmd).await.is_err());
    for args in [
        [
            "host",
            "add",
            "192.0.2.1",
            "--initially-withdrawn",
            ENROLLMENT_ID,
        ]
        .as_slice(),
        &["host", "readmit", "h1", "--enrollment-id", ENROLLMENT_ID],
        &["host", "enrollment", "h1"],
    ] {
        let error = run::run(&c, parse(args).cmd).await.unwrap_err();
        assert!(!format!("{error:#}").contains("fixture-fleet-bearer"));
    }
    let seen = stub.seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0].path, "/v1/hosts/initially-withdrawn");
    assert_eq!(seen[1].path, "/v1/hosts/h1/readmit");
    assert_eq!(seen[2].path, "/v1/hosts/h1/enrollment");
}

#[tokio::test]
async fn permanent_retirement_never_falls_back_to_the_ordinary_write() {
    for (status, headers) in [
        (StatusCode::NOT_FOUND, vec![]),
        (
            StatusCode::TEMPORARY_REDIRECT,
            vec![("location", "/v1/hosts/h1/retire")],
        ),
    ] {
        let (url, stub) = stub(vec![(status, headers, "")]).await;
        let c = Client {
            base: url,
            token: Some("fleet-token".into()),
            http: crate::client::http_client(None).unwrap(),
        };
        let cmd = parse(&["host", "retire", "h1", "--permanent"]).cmd;
        assert!(run::run(&c, cmd).await.is_err());
        let seen = stub.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].method, "POST");
        assert_eq!(seen[0].path, "/v1/hosts/h1/retirement");
    }
}

#[tokio::test]
async fn permanent_loss_sends_the_exact_claim_and_reads_a_valid_receipt() {
    let operation = serde_json::json!({
        "operation": "mv_1",
        "machine": "m_1",
        "namespace": "ns_1",
        "stopped_version": 3,
        "source": "h1",
        "target": "h2",
        "endpoints": ["ep_1"]
    });
    let receipt = serde_json::json!({
        "host_id": "h1",
        "retirement_id": "0123456789abcdef0123456789abcdef",
        "operations": [operation],
        "outcomes": [{
            "survivor": {
                "format": "v1",
                "identity": operation,
                "daemon": "daemon_1",
                "phase": "target_published"
            },
            "fleet": {
                "format": "v1",
                "identity": operation,
                "phase": "published"
            }
        }],
        "member": false
    });
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "briqyard-host-loss-{}-{nanos}.json",
        std::process::id()
    ));
    let _file = TempOperationFile(path.clone());
    std::fs::write(
        &path,
        serde_json::to_vec(std::slice::from_ref(&operation)).unwrap(),
    )
    .unwrap();
    let body = receipt.to_string();
    let pin = "a".repeat(64);
    let (url, stub) = stub(vec![
        (StatusCode::OK, JSON.to_vec(), &body),
        (StatusCode::OK, JSON.to_vec(), &body),
    ])
    .await;
    let c = client(&url, Some("fixture-fleet-bearer"));
    let path_text = path.to_str().unwrap();
    let args = [
        "host",
        "declare-lost",
        "h1",
        "--operations",
        path_text,
        "--expected-tls-fingerprint",
        &pin,
        "--acknowledge-permanent-loss",
    ];
    run::run(&c, parse(&args).cmd).await.unwrap();
    run::run(&c, parse(&["host", "loss-receipt", "h1"]).cmd)
        .await
        .unwrap();
    let seen = stub.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[0].path, "/v1/hosts/h1/declare-lost");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&seen[0].body).unwrap(),
        serde_json::json!({
            "acknowledge_permanent_loss": true,
            "expected_predecessor": {"tls_fingerprint": "a".repeat(64), "enrollment_id": null},
            "operations": [operation]
        })
    );
    assert_eq!(seen[1].method, "GET");
    assert_eq!(seen[1].path, "/v1/hosts/h1/declare-lost");
    drop(seen);
}

#[tokio::test]
async fn permanent_loss_requires_ack_and_rejects_a_receipt_for_another_operation_set() {
    let (url, stub) = stub(vec![(
        StatusCode::OK,
        JSON.to_vec(),
        r#"{"host_id":"h1","retirement_id":"0123456789abcdef0123456789abcdef","operations":[],"outcomes":[],"member":false}"#,
    )])
    .await;
    let c = client(&url, Some("fixture-fleet-bearer"));
    let pin = "a".repeat(64);
    let missing_ack = parse(&[
        "host",
        "declare-lost",
        "h1",
        "--operations",
        "/does/not/matter.json",
        "--expected-tls-fingerprint",
        &pin,
    ]);
    assert!(run::run(&c, missing_ack.cmd).await.is_err());
    let receipt = parse(&["host", "loss-receipt", "h1"]);
    assert!(run::run(&c, receipt.cmd).await.is_err());
    assert_eq!(stub.seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn the_client_sends_the_token_and_the_body() {
    let (url, stub) = stub(vec![
        (
            StatusCode::OK,
            JSON.to_vec(),
            r#"{"id":"m1","state":"running"}"#,
        ),
        (StatusCode::NO_CONTENT, vec![], ""),
        (StatusCode::OK, JSON.to_vec(), r#"[]"#),
    ])
    .await;
    let c = client(&format!("{url}/"), Some("t0k"));
    assert_eq!(c.base, url, "a trailing slash is dropped");
    let v: serde_json::Value = c
        .call(
            reqwest::Method::POST,
            "/v1/machines/m1/stop",
            Some(&api::StopRequest {
                suspend: true,
                timeout_sec: 0,
            }),
        )
        .await
        .unwrap();
    assert_eq!(v["id"], "m1");
    let text = c
        .raw(reqwest::Method::DELETE, "/v1/machines/m1", NONE)
        .await
        .unwrap();
    assert_eq!(text, "");
    let open = client(&url, None);
    let v: Vec<api::Machine> = open
        .call(reqwest::Method::GET, "/v1/machines?namespace=t1", NONE)
        .await
        .unwrap();
    assert!(v.is_empty());
    let seen = stub.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[0].path, "/v1/machines/m1/stop");
    assert_eq!(seen[0].authorization.as_deref(), Some("Bearer t0k"));
    assert_eq!(seen[0].content_type.as_deref(), Some("application/json"));
    assert_eq!(seen[0].body, r#"{"suspend":true,"timeout_sec":0}"#);
    assert_eq!(seen[1].method, "DELETE");
    assert_eq!(seen[1].content_type, None, "no body, no content type");
    assert_eq!(seen[1].body, "");
    assert_eq!(
        seen[2].path, "/v1/machines?namespace=t1",
        "the query goes along"
    );
    assert_eq!(seen[2].authorization, None, "no token, no header");
}

#[tokio::test]
async fn a_write_on_a_version_goes_to_the_route_of_that_version_and_another_to_the_plain_one() {
    let (url, stub) = stub(vec![
        (
            StatusCode::OK,
            JSON.to_vec(),
            r#"{"quota_version_v1":true}"#,
        ),
        (
            StatusCode::OK,
            JSON.to_vec(),
            r#"{"namespace":"t1","version":42}"#,
        ),
        (
            StatusCode::OK,
            JSON.to_vec(),
            r#"{"namespace":"t1","version":43}"#,
        ),
    ])
    .await;
    let c = client(&url, None);
    let q = api::Quota {
        machines: Some(1),
        ..Default::default()
    };
    c.put_quota_at("/v1/namespaces/t1/quota/at/41?region=gra", &q)
        .await
        .unwrap();
    c.send(
        reqwest::Method::PUT,
        "/v1/namespaces/t1/quota",
        Some(&q),
        None,
    )
    .await
    .unwrap();
    let seen = stub.seen.lock().unwrap().clone();
    assert_eq!(
        seen.len(),
        3,
        "a status read before the conditional write only"
    );
    assert_eq!(seen[0].path, "/v1/status");
    assert_eq!(seen[1].path, "/v1/namespaces/t1/quota/at/41?region=gra");
    assert_eq!(
        seen[1].if_match, None,
        "the version is in the path, not a header"
    );
    assert_eq!(seen[2].path, "/v1/namespaces/t1/quota");
}

#[tokio::test]
async fn a_write_on_a_version_is_refused_by_a_server_that_would_ignore_it() {
    let (url, stub) = stub(vec![(
        StatusCode::OK,
        JSON.to_vec(),
        r#"{"version":"0.2.21"}"#,
    )])
    .await;
    let c = client(&url, None);
    let q = api::Quota {
        machines: Some(1),
        ..Default::default()
    };
    let e = c
        .put_quota_at("/v1/namespaces/t1/quota/at/41", &q)
        .await
        .unwrap_err();
    assert!(refused_with(&e, "capability_unsupported"), "{e}");
    let seen = stub.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "no write was sent");
    assert_eq!(seen[0].method, "GET");
}

#[tokio::test]
async fn a_404_that_says_json_and_is_no_api_error_is_not_a_missing_route() {
    let q = api::Quota {
        machines: Some(1),
        ..Default::default()
    };
    let (url, seen) = stub(vec![
        (
            StatusCode::OK,
            JSON.to_vec(),
            r#"{"quota_version_v1":true}"#,
        ),
        (
            StatusCode::NOT_FOUND,
            JSON.to_vec(),
            r#"{"message":"not here"}"#,
        ),
    ])
    .await;
    let e = client(&url, None)
        .put_quota_at("/v1/namespaces/t1/quota/at/41", &q)
        .await
        .unwrap_err();
    assert!(!refused_with(&e, "capability_unsupported"), "{e}");
    assert!(
        e.to_string()
            .contains("not known whether the route is there"),
        "{e}"
    );
    assert_eq!(seen.seen.lock().unwrap().len(), 2);
    // A page that is no JSON is a route that is not there.
    let (url, _) = stub(vec![
        (
            StatusCode::OK,
            JSON.to_vec(),
            r#"{"quota_version_v1":true}"#,
        ),
        (StatusCode::NOT_FOUND, vec![], "<html>nope</html>"),
    ])
    .await;
    let e = client(&url, None)
        .put_quota_at("/v1/namespaces/t1/quota/at/41", &q)
        .await
        .unwrap_err();
    assert!(refused_with(&e, "capability_unsupported"), "{e}");
}

#[tokio::test]
async fn a_redirected_conditional_write_is_not_followed() {
    let q = api::Quota {
        machines: Some(1),
        ..Default::default()
    };
    let (url, seen) = stub(vec![
        (
            StatusCode::OK,
            JSON.to_vec(),
            r#"{"quota_version_v1":true}"#,
        ),
        (
            StatusCode::TEMPORARY_REDIRECT,
            vec![("location", "/v1/namespaces/t1/quota")],
            "",
        ),
        (
            StatusCode::OK,
            JSON.to_vec(),
            r#"{"namespace":"t1","version":43}"#,
        ),
    ])
    .await;
    let c = Client {
        base: url.trim_end_matches('/').to_string(),
        token: None,
        http: crate::client::http_client(None).unwrap(),
    };
    let e = c
        .put_quota_at("/v1/namespaces/t1/quota/at/41", &q)
        .await
        .unwrap_err();
    assert!(
        e.to_string().contains("not known whether it was written"),
        "{e}"
    );
    assert!(!refused_with(&e, "capability_unsupported"), "{e}");
    let seen = seen.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "the plain route was never asked");
}

#[tokio::test]
async fn an_ingress_rolled_back_after_its_status_was_read_writes_nothing() {
    let q = api::Quota {
        machines: Some(1),
        ..Default::default()
    };
    for bare in [StatusCode::NOT_FOUND, StatusCode::METHOD_NOT_ALLOWED] {
        let (url, stub) = stub(vec![
            (
                StatusCode::OK,
                JSON.to_vec(),
                r#"{"quota_version_v1":true}"#,
            ),
            (bare, vec![], ""),
        ])
        .await;
        let e = client(&url, None)
            .put_quota_at("/v1/namespaces/t1/quota/at/41", &q)
            .await
            .unwrap_err();
        assert!(refused_with(&e, "capability_unsupported"), "{bare}: {e}");
        assert_eq!(stub.seen.lock().unwrap().len(), 2);
    }
    // A 404 the API explained is its own: the namespace is not there.
    let (url, _) = stub(vec![
        (
            StatusCode::OK,
            JSON.to_vec(),
            r#"{"quota_version_v1":true}"#,
        ),
        (
            StatusCode::NOT_FOUND,
            JSON.to_vec(),
            r#"{"error":"namespace not found","code":"not_found"}"#,
        ),
    ])
    .await;
    let e = client(&url, None)
        .put_quota_at("/v1/namespaces/t1/quota/at/41", &q)
        .await
        .unwrap_err();
    assert!(refused_with(&e, "not_found"), "{e}");
}

#[tokio::test]
async fn a_run_waits_for_its_create_again_and_again_and_keeps_its_host() {
    let m = |state: &str, host: &str| {
        serde_json::to_string(&api::Machine {
            id: "m1".into(),
            state: state.into(),
            host: host.into(),
            ..Default::default()
        })
        .unwrap()
    };
    let not_ready = format!(
        r#"{{"error":"machine m1 is still creating","code":"not_ready","machine":{}}}"#,
        m("creating", "")
    );
    let failed = r#"{"error":"pull failed: pull x: manifest unknown","code":"pull_failed"}"#;
    let running = m("running", "");
    let (url, stub) = stub(vec![
        (StatusCode::CONFLICT, JSON.to_vec(), &not_ready),
        (StatusCode::OK, JSON.to_vec(), &running),
        (StatusCode::CONFLICT, JSON.to_vec(), failed),
    ])
    .await;
    let c = client(&url, None);
    let creating = || serde_json::from_str::<api::Machine>(&m("creating", "h1")).unwrap();
    // ADR 0048: a wait that runs out on the way is waited again; through a fleet, the create's
    // answer named the host and the wait's does not.
    let done = c.running(creating()).await.unwrap();
    assert_eq!((done.state.as_str(), done.host.as_str()), ("running", "h1"));
    let err = c.running(creating()).await.unwrap_err();
    assert!(refused_with(&err, "pull_failed"), "{err:#}");
    let paths: Vec<String> = stub
        .seen
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.path.clone())
        .collect();
    assert_eq!(
        paths,
        vec!["/v1/machines/m1/wait?for=running&timeout=600"; 3]
    );
    // A machine past `creating` (a daemon from before ADR 0048 answers at `running`): as is.
    let old = serde_json::from_str::<api::Machine>(&m("running", "")).unwrap();
    assert_eq!(c.running(old).await.unwrap().state, "running");
    assert_eq!(stub.seen.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn an_empty_answer_is_only_fine_when_nothing_is_expected() {
    let (url, _stub) = stub(vec![
        (StatusCode::OK, vec![], ""),
        (StatusCode::OK, vec![], ""),
    ])
    .await;
    let c = client(&url, None);
    c.call::<()>(reqwest::Method::POST, "/v1/machines/m1/touch", NONE)
        .await
        .unwrap();
    let err = c
        .call::<api::Machine>(reqwest::Method::GET, "/v1/machines/m1", NONE)
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "empty response");
}

#[tokio::test]
async fn errors_name_the_code_and_the_request() {
    let (url, _stub) = stub(vec![
        (
            StatusCode::NOT_FOUND,
            vec![("content-type", "application/json"), ("x-request-id", "r-1")],
            r#"{"error":"machine not found","code":"not_found","request_id":"r-1"}"#,
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            JSON.to_vec(),
            r#"{"error":"host d1 is down: its machines answer again once it does","code":"host_down"}"#,
        ),
        (StatusCode::BAD_GATEWAY, vec![], "  <html>upstream timed out</html>\n"),
        (StatusCode::OK, JSON.to_vec(), r#"{"id":"m1""#),
    ])
    .await;
    let c = client(&url, Some("t"));
    let get = |path: &'static str| c.call::<api::Machine>(reqwest::Method::GET, path, NONE);
    assert_eq!(
        get("/v1/machines/m9").await.unwrap_err().to_string(),
        "machine not found (not_found, request r-1)",
        "the request id from the daemon's body, for a support ticket"
    );
    assert_eq!(
        get("/v1/machines/m1").await.unwrap_err().to_string(),
        "host d1 is down: its machines answer again once it does (host_down)",
        "the fleet's own errors have no request id"
    );
    assert_eq!(
        get("/v1/machines/m1").await.unwrap_err().to_string(),
        "502 Bad Gateway: <html>upstream timed out</html>",
        "a body that is not an API error is shown as is, trimmed"
    );
    let err = get("/v1/machines/m1").await.unwrap_err().to_string();
    assert!(
        err.contains("EOF") || err.contains("expected"),
        "a broken JSON answer: {err}"
    );
    // Nothing listens: the error names the base URL.
    let dead = client("http://127.0.0.1:1", None);
    let err = format!(
        "{:#}",
        dead.call::<api::Status>(reqwest::Method::GET, "/v1/status", NONE)
            .await
            .unwrap_err()
    );
    assert!(err.starts_with("request http://127.0.0.1:1: "), "{err}");
}

#[tokio::test]
async fn raw_upload_encodes_the_path_and_sends_plain_bytes() {
    let (url, stub) = stub(vec![
        (StatusCode::OK, JSON.to_vec(), NATIVE_FILES),
        (StatusCode::NO_CONTENT, vec![], ""),
    ])
    .await;
    let c = client(&url, Some("token"));
    let local = std::env::temp_dir().join(format!("briqyard-file-test-{}", std::process::id()));
    std::fs::write(&local, b"raw content").unwrap();
    let result = c
        .put_file("m1", local.to_str().unwrap(), "/tmp/a & b?")
        .await;
    let _ = std::fs::remove_file(&local);
    result.unwrap();
    let seen = stub.seen.lock().unwrap();
    assert_eq!(seen[0].path, "/v1/machines/m1/files/capabilities");
    assert_eq!(seen[1].method, "PUT");
    assert_eq!(
        seen[1].path,
        "/v1/machines/m1/files/content?path=%2Ftmp%2Fa+%26+b%3F"
    );
    assert_eq!(seen[1].body, "raw content");
    assert_eq!(
        seen[1].content_type.as_deref(),
        Some("application/octet-stream")
    );
    assert_eq!(seen[1].authorization.as_deref(), Some("Bearer token"));
}

const NATIVE_FILES: &str = r#"{"file_stream_v1":true,"init_version":"0.1.7","legacy_max_bytes":1048576,"native_max_bytes":1073741824}"#;
const LEGACY_FILES: &str = r#"{"file_stream_v1":false,"init_version":"0.1.7","legacy_max_bytes":1048576,"native_max_bytes":1073741824}"#;

#[tokio::test]
async fn an_old_init_uses_one_small_json_upload() {
    let (url, stub) = stub(vec![
        (StatusCode::OK, JSON.to_vec(), LEGACY_FILES),
        (StatusCode::NO_CONTENT, vec![], ""),
    ])
    .await;
    let c = client(&url, None);
    let local =
        std::env::temp_dir().join(format!("briqyard-legacy-file-test-{}", std::process::id()));
    std::fs::write(&local, b"small").unwrap();
    let result = c
        .put_file("m1", local.to_str().unwrap(), "/tmp/link/file")
        .await;
    let _ = std::fs::remove_file(local);
    result.unwrap();
    let seen = stub.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].path, "/v1/machines/m1/files");
    let body: serde_json::Value = serde_json::from_str(&seen[1].body).unwrap();
    assert_eq!(body["base64"], "c21hbGw=");
}

#[tokio::test]
async fn legacy_oversize_and_capability_failures_never_upload() {
    for status in [
        StatusCode::UNAUTHORIZED,
        StatusCode::NOT_FOUND,
        StatusCode::BAD_GATEWAY,
    ] {
        let (url, stub) = stub(vec![(
            status,
            JSON.to_vec(),
            r#"{"code":"not_found","error":"capability failed"}"#,
        )])
        .await;
        let err = client(&url, None)
            .put_file("m1", "/does/not/exist", "/file")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("capability failed"));
        assert_eq!(stub.seen.lock().unwrap().len(), 1);
    }
    let (url, stub) = stub(vec![(StatusCode::OK, JSON.to_vec(), LEGACY_FILES)]).await;
    let local = std::env::temp_dir().join(format!(
        "briqyard-oversize-file-test-{}",
        std::process::id()
    ));
    let file = std::fs::File::create(&local).unwrap();
    file.set_len(api::files::LEGACY_MAX_SIZE + 1).unwrap();
    let err = client(&url, None)
        .put_file("m1", local.to_str().unwrap(), "/file")
        .await
        .unwrap_err();
    std::fs::remove_file(local).unwrap();
    assert!(err.to_string().contains("image change"));
    assert_eq!(stub.seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn legacy_read_bounds_encoded_json_before_decoding() {
    let huge =
        serde_json::json!({"path":"/file", "base64":"A".repeat(api::files::LEGACY_MAX_JSON)})
            .to_string();
    let (url, stub) = stub(vec![
        (StatusCode::OK, JSON.to_vec(), LEGACY_FILES),
        (StatusCode::OK, JSON.to_vec(), &huge),
    ])
    .await;
    let err = client(&url, None)
        .get_file("m1", "/file")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("legacy file response exceeds"));
    assert_eq!(stub.seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn sibling_opt_in_requires_an_explicit_live_server_capability() {
    for capability in [r#"{}"#, r#"{"egress_siblings_v1":false}"#] {
        let (url, stub) = stub(vec![(StatusCode::OK, JSON.to_vec(), capability)]).await;
        let c = client(&url, Some("test"));
        let body = serde_json::json!({"egress":{"mode":"via","via":"gateway","siblings":true}});
        let error = c
            .call::<serde_json::Value>(reqwest::Method::POST, "/v1/machines", Some(&body))
            .await
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("does not support egress.siblings"));
        let calls = stub.seen.lock().unwrap();
        assert_eq!(calls.len(), 1, "no create reaches a legacy server");
        assert_eq!(calls[0].path, "/v1/status");
        assert_eq!(calls[0].authorization.as_deref(), Some("Bearer test"));
    }
    let (url, stub) = stub(vec![
        (
            StatusCode::OK,
            JSON.to_vec(),
            r#"{"egress_siblings_v1":true}"#,
        ),
        (StatusCode::OK, JSON.to_vec(), r#"{"ok":true}"#),
    ])
    .await;
    let c = client(&url, None);
    let body = serde_json::json!({"egress":{"mode":"via","via":"gateway","siblings":true}});
    c.call::<serde_json::Value>(reqwest::Method::PATCH, "/v1/machines/m1", Some(&body))
        .await
        .unwrap();
    let calls = stub.seen.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].method, "PATCH");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&calls[1].body).unwrap(),
        body
    );
}

#[tokio::test]
async fn an_inherited_restore_policy_is_never_sent_to_a_legacy_server() {
    let (url, stub) = stub(vec![(StatusCode::OK, JSON.to_vec(), r#"{}"#)]).await;
    let c = client(&url, None);
    let body = serde_json::json!({"size":{"vcpus":1,"memory_mb":128},"restore":{"machine_id":"m_source","backup":"latest"}});
    let error = c
        .call::<serde_json::Value>(reqwest::Method::POST, "/v1/machines", Some(&body))
        .await
        .unwrap_err();
    assert!(error
        .to_string()
        .contains("provide an explicit egress policy"));
    let calls = stub.seen.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].path, "/v1/status");
}

#[tokio::test]
async fn gateway_policy_mutations_require_the_live_server_capability() {
    let mutations = [
        (
            reqwest::Method::PUT,
            "/v1/namespaces/ns/gateway",
            serde_json::json!({"policy":{"policy_format":1,"policy_digest":"sha256:".to_owned()+&"a".repeat(64),"enforcement_version":1}}),
        ),
        (
            reqwest::Method::POST,
            "/v1/machines",
            serde_json::json!({"egress":{"mode":"via","via":"gateway","gateway_policy":{"policy_format":1,"policy_digest":"sha256:".to_owned()+&"a".repeat(64),"enforcement_version":1}}}),
        ),
        (
            reqwest::Method::PATCH,
            "/v1/machines/m1",
            serde_json::json!({"egress":{"mode":"via","via":"gateway","gateway_policy":{"policy_format":1,"policy_digest":"sha256:".to_owned()+&"a".repeat(64),"enforcement_version":1}}}),
        ),
        (
            reqwest::Method::POST,
            "/v1/machines",
            serde_json::json!({"restore":{"machine_id":"m_source","backup":"latest"}}),
        ),
    ];
    for capability in [r#"{}"#, r#"{"gateway_policy_v1":false}"#] {
        for (method, path, body) in &mutations {
            let capability = if !body["restore"].is_null() {
                if capability == r#"{}"# {
                    r#"{"egress_siblings_v1":true}"#
                } else {
                    r#"{"egress_siblings_v1":true,"gateway_policy_v1":false}"#
                }
            } else {
                capability
            };
            let (url, stub) = stub(vec![
                (StatusCode::OK, JSON.to_vec(), capability),
                (
                    StatusCode::OK,
                    JSON.to_vec(),
                    r#"{"ignored_by_legacy_server":true}"#,
                ),
            ])
            .await;
            let error = client(&url, None)
                .call::<serde_json::Value>(method.clone(), path, Some(body))
                .await
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "server does not support gateway policies"
            );
            let calls = stub.seen.lock().unwrap();
            assert_eq!(
                calls.len(),
                1,
                "unsupported mutation {method} {path} was sent"
            );
            assert_eq!(calls[0].path, "/v1/status");
        }
    }

    for (method, path, body) in &mutations {
        let (url, stub) = stub(vec![
            (
                StatusCode::OK,
                JSON.to_vec(),
                r#"{"gateway_policy_v1":true,"egress_siblings_v1":true}"#,
            ),
            (StatusCode::OK, JSON.to_vec(), r#"{"accepted":true}"#),
        ])
        .await;
        client(&url, None)
            .call::<serde_json::Value>(method.clone(), path, Some(body))
            .await
            .unwrap();
        let calls = stub.seen.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].path, "/v1/status");
        assert_eq!(calls[1].path, *path);
    }

    let (url, stub) = stub(vec![(
        StatusCode::OK,
        JSON.to_vec(),
        r#"{"accepted":true}"#,
    )])
    .await;
    client(&url, None)
        .call::<serde_json::Value>(
            reqwest::Method::POST,
            "/v1/machines",
            Some(&serde_json::json!({"image":"alpine:latest"})),
        )
        .await
        .unwrap();
    let calls = stub.seen.lock().unwrap();
    assert_eq!(calls.len(), 1, "legacy unbound create keeps its old path");
    assert_eq!(calls[0].path, "/v1/machines");
}

#[tokio::test]
async fn unreadable_gateway_capability_status_never_sends_the_mutation() {
    for (status, response) in [
        (StatusCode::OK, "not-json"),
        (StatusCode::SERVICE_UNAVAILABLE, "status unavailable"),
    ] {
        let (url, stub) = stub(vec![(status, vec![], response)]).await;
        let body = serde_json::json!({"policy":{"policy_format":1,"policy_digest":"sha256:".to_owned()+&"a".repeat(64),"enforcement_version":1}});
        assert!(client(&url, None)
            .call::<serde_json::Value>(
                reqwest::Method::PUT,
                "/v1/namespaces/ns/gateway",
                Some(&body),
            )
            .await
            .is_err());
        let calls = stub.seen.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].path, "/v1/status");
    }
}

#[tokio::test]
async fn stay_draining_requires_exact_fleet_capability_before_dispatch() {
    for value in [
        serde_json::json!({}),
        serde_json::json!({"prepared_upgrade_v1":false}),
        serde_json::json!({"prepared_upgrade_v1":"true"}),
    ] {
        let body = value.to_string();
        for flags in [
            vec!["--stay-draining"],
            vec!["--require-ready"],
            vec!["--stay-draining", "--require-ready"],
        ] {
            let (url, seen) = stub(vec![(StatusCode::OK, JSON.to_vec(), &body)]).await;
            let mut args = vec!["host", "upgrade", "h_a", "--release", "0.2.0"];
            args.extend(flags);
            let cmd = parse(&args).cmd;
            assert!(run::run(&client(&url, None), cmd)
                .await
                .unwrap_err()
                .to_string()
                .contains("nothing dispatched"));
            let seen = seen.seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].path, "/v1/status");
        }
    }
    let host = serde_json::json!({"id":"h_a","url":"http://host", "state":"draining", "capacity":{"memory_mb":4096,"vcpus":1}, "used":{"memory_mb":0,"vcpus":0},"machines":0,"last_seen":"2026-11-15T00:00:00Z"}).to_string();
    let (url, seen) = stub(vec![
        (
            StatusCode::OK,
            JSON.to_vec(),
            r#"{"prepared_upgrade_v1":true}"#,
        ),
        (StatusCode::OK, JSON.to_vec(), &host),
    ])
    .await;
    let cmd = parse(&[
        "host",
        "upgrade",
        "h_a",
        "--release",
        "0.2.0",
        "--stay-draining",
        "--require-ready",
        "--runtime-class",
        "nested",
    ])
    .cmd;
    run::run(&client(&url, None), cmd).await.unwrap();
    let seen = seen.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&seen[1].body).unwrap(),
        serde_json::json!({"release":"0.2.0","stay_draining":true,"require_ready":true,"runtime_classes":["nested"]})
    );
}

#[tokio::test]
async fn policy_fork_mutations_require_the_live_server_capability() {
    let proof = serde_json::json!({
        "proof_format": 1, "policy_format": 1, "hosts": [],
        "source": {"namespace": "a", "team_id": "t", "briq_id": "b1"},
        "target": {"namespace": "b", "team_id": "t", "briq_id": "b2"}
    });
    let fork = serde_json::json!({"fork": {"machine_id": "m_source", "policy_proof": proof}});
    let gateway = serde_json::json!({"image": "i", "port": 1});
    let path = crate::client::gateway_put_path("ns", None, Some("m_source"));
    assert_eq!(path, "/v1/namespaces/ns/gateway?source_machine=m_source");
    let mutations = [
        (reqwest::Method::POST, "/v1/machines".to_string(), fork),
        (reqwest::Method::PUT, path, gateway),
    ];
    for (method, path, body) in &mutations {
        let (url, seen) = stub(vec![
            (StatusCode::OK, JSON.to_vec(), r#"{"policy_fork_v1":false}"#),
            (StatusCode::OK, JSON.to_vec(), r#"{}"#),
        ])
        .await;
        let error = client(&url, None)
            .call::<serde_json::Value>(method.clone(), path, Some(body))
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "server does not support policy forks");
        assert_eq!(
            seen.seen.lock().unwrap().len(),
            1,
            "{method} {path} was sent"
        );
        let (url, seen) = stub(vec![
            (StatusCode::OK, JSON.to_vec(), r#"{"policy_fork_v1":true}"#),
            (StatusCode::OK, JSON.to_vec(), r#"{"accepted":true}"#),
        ])
        .await;
        client(&url, None)
            .call::<serde_json::Value>(method.clone(), path, Some(body))
            .await
            .unwrap();
        assert_eq!(seen.seen.lock().unwrap().len(), 2);
    }
}
