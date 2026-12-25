use super::*;

const RECEIPT: &str = "/v1/hosts/h_a/retirement";
const FLOOR: &str = "/v1/hosts/h_a/retirement/floor";
const EXPECTED: &str = "/v1/hosts/h_a/retirement/expected";

#[tokio::test]
async fn guarded_read_never_writes_and_distinguishes_a_live_member_from_a_receipt() {
    let f = retirement_fleet();
    seed(&f.st, "h_a", 4096, 0, 0, &[]);
    let pin = "a".repeat(64);
    let other = "b".repeat(64);
    f.st.reg
        .lock()
        .unwrap()
        .hosts
        .get_mut("h_a")
        .unwrap()
        .tls_fingerprint = pin.clone();
    f.st.save().await.unwrap();
    let check = async |path: &str, fingerprint: &str| {
        let before = std::fs::read(&f.st.state_path).unwrap();
        let (rev, member, retired) = {
            let reg = f.st.reg.lock().unwrap();
            (
                reg.rev(),
                reg.hosts.contains_key("h_a"),
                reg.retirements.contains_key("h_a"),
            )
        };
        let written = f.st.written_rev.load(Ordering::Acquire);
        let result = call(
            &f.st,
            "GET",
            &format!("{path}?tls_fingerprint={fingerprint}"),
            "api",
            None,
        )
        .await;
        let reg = f.st.reg.lock().unwrap();
        assert_eq!(reg.rev(), rev);
        assert_eq!(reg.hosts.contains_key("h_a"), member);
        assert_eq!(reg.retirements.contains_key("h_a"), retired);
        assert_eq!(f.st.written_rev.load(Ordering::Acquire), written);
        assert_eq!(std::fs::read(&f.st.state_path).unwrap(), before);
        result
    };
    for fingerprint in [&pin, &other, &pin] {
        let (s, _, b) = check(EXPECTED, fingerprint).await;
        assert_eq!(s, StatusCode::CONFLICT, "{b}");
        assert_eq!(json(&b)["code"], "host_member");
    }
    let (s, _, b) = check("/v1/hosts/missing/retirement/expected", &pin).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{b}");
    assert_eq!(json(&b)["code"], "not_found");

    let (s, _, receipt) = call(
        &f.st,
        "POST",
        EXPECTED,
        "api",
        Some(serde_json::json!({"tls_fingerprint": pin})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{receipt}");
    let (s, _, b) = check(EXPECTED, &other).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert_eq!(json(&b)["code"], "predecessor_mismatch");
    for _ in 0..2 {
        let (s, h, b) = check(EXPECTED, &pin).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        assert_eq!(b, receipt);
    }
}

#[tokio::test]
async fn guarded_read_requires_fleet_auth_and_a_strict_query() {
    let f = retirement_fleet();
    seed(&f.st, "h_a", 4096, 0, 0, &[]);
    let pin = "a".repeat(64);
    let good = format!("{EXPECTED}?tls_fingerprint={pin}");
    assert_eq!(
        call(&f.st, "GET", &good, "host-token", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    for query in [
        String::new(),
        "tls_fingerprint=".into(),
        "tls_fingerprint=%ff".into(),
        format!("tls_fingerprint={pin}&typo=1"),
        format!("tls_fingerprint={pin}&tls_fingerprint={pin}"),
        format!("tls_fingerprint={pin}&enrollment_id=invalid"),
    ] {
        let (s, _, b) = call(&f.st, "GET", &format!("{EXPECTED}?{query}"), "api", None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
        assert_eq!(json(&b)["code"], "invalid");
    }
    let reg = f.st.reg.lock().unwrap();
    assert!(reg.hosts.contains_key("h_a"));
    assert!(reg.retirements.is_empty());
    assert!(!f.st.state_path.exists());
}

#[tokio::test]
async fn guarded_retirement_refuses_a_same_id_replacement_and_checks_replays() {
    let f = retirement_fleet();
    let old_pin = api::tls::fingerprint(b"old certificate");
    let new_pin = api::tls::fingerprint(b"new certificate");
    let set_pin = |pin: &str| {
        f.st.reg
            .lock()
            .unwrap()
            .hosts
            .get_mut("h_a")
            .unwrap()
            .tls_fingerprint = pin.into();
    };
    seed(&f.st, "h_a", 4096, 0, 0, &[]);
    set_pin(&old_pin);
    assert_eq!(
        call(&f.st, "DELETE", "/v1/hosts/h_a", "api", None).await.0,
        StatusCode::NO_CONTENT
    );
    seed(&f.st, "h_a", 4096, 0, 0, &[]);
    set_pin(&new_pin.to_ascii_uppercase());
    f.st.save().await.unwrap();
    let guarded = async |st: &Arc<AppState>, pin: &str| {
        call(
            st,
            "POST",
            EXPECTED,
            "api",
            Some(serde_json::json!({"tls_fingerprint": pin})),
        )
        .await
    };
    for (expected, retired) in [(&old_pin, false), (&new_pin, true), (&old_pin, false)] {
        let before = std::fs::read(&f.st.state_path).unwrap();
        let (revision, member) = {
            let reg = f.st.reg.lock().unwrap();
            (reg.rev(), reg.hosts.contains_key("h_a"))
        };
        let written = f.st.written_rev.load(Ordering::Acquire);
        let (s, h, b) = guarded(&f.st, expected).await;
        if retired {
            assert_eq!(s, StatusCode::OK, "{b}");
            assert_eq!(h[header::CACHE_CONTROL], "no-store");
            assert_eq!(json(&b)["tls_fingerprint"], new_pin);
            assert_eq!(json(&b)["member"], false);
            let reg = load_registry(&f.st.cfg, &f.st.state_path).unwrap();
            let mut restarted = retirement_fleet();
            Arc::get_mut(&mut restarted.st).unwrap().reg = RegLock::new(reg);
            restarted.st.save().await.unwrap();
            for st in [&f.st, &restarted.st] {
                assert_eq!(guarded(st, expected).await.2, b);
                assert_eq!(call(st, "POST", RECEIPT, "api", None).await.2, b);
                assert_eq!(call(st, "GET", RECEIPT, "api", None).await.2, b);
            }
        } else {
            {
                let reg = f.st.reg.lock().unwrap();
                assert_eq!(reg.rev(), revision);
                assert_eq!(reg.hosts.contains_key("h_a"), member);
                assert_eq!(reg.retirements.contains_key("h_a"), !member);
            }
            assert_eq!(f.st.written_rev.load(Ordering::Acquire), written);
            assert_eq!(std::fs::read(&f.st.state_path).unwrap(), before);
            assert_eq!(s, StatusCode::CONFLICT, "{b}");
            assert_eq!(json(&b)["code"], "predecessor_mismatch");
        }
    }
}

#[tokio::test]
async fn guarded_retirement_requires_a_strict_identity_and_fleet_auth() {
    use serde_json::json;
    let f = retirement_fleet();
    seed(&f.st, "h_a", 4096, 0, 0, &[]);
    let pin = "a".repeat(64);
    for (token, body, status) in [
        (
            "",
            json!({"tls_fingerprint": pin}),
            StatusCode::UNAUTHORIZED,
        ),
        ("api", json!({}), StatusCode::UNPROCESSABLE_ENTITY),
        (
            "api",
            json!({"tls_fingerprint": pin, "unknown": 1}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "api",
            json!({"tls_fingerprint": ""}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "api",
            json!({"tls_fingerprint": "invalid"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "api",
            json!({"tls_fingerprint": pin, "enrollment_id": "invalid"}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (s, _, b) = call(&f.st, "POST", EXPECTED, token, Some(body)).await;
        assert_eq!(s, status, "{b}");
    }
    assert!(f.st.reg.lock().unwrap().hosts.contains_key("h_a"));
    assert!(!f.st.state_path.exists());
    let (s, _, b) = call(
        &f.st,
        "POST",
        "/v1/hosts/missing/retirement/expected",
        "api",
        Some(json!({"tls_fingerprint": pin})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{b}");
    assert_eq!(super::json(&b)["code"], "not_found");
}

#[tokio::test]
async fn guarded_retirement_distinguishes_an_enrollment_and_legacy_evidence() {
    let owner = "a".repeat(32);
    let pin = "b".repeat(64);
    let body = |pin: &str, owner: Option<&str>| {
        let mut body = serde_json::json!({"tls_fingerprint": pin});
        if let Some(owner) = owner {
            body["enrollment_id"] = owner.into();
        }
        body
    };
    for guarded in [true, false] {
        let mut f = retirement_fleet();
        Arc::get_mut(&mut f.st)
            .unwrap()
            .cfg
            .initially_withdrawn_hosts = true;
        seed(&f.st, "h_a", 4096, 0, 0, &[]);
        let tls = if guarded { pin.as_str() } else { "" };
        {
            let mut reg = f.st.reg.lock().unwrap();
            let h = reg.hosts.get_mut("h_a").unwrap();
            h.tls_fingerprint = tls.into();
            h.enrollment = Some(
                serde_json::from_value(serde_json::json!({
                    "id": owner, "add_sha256": "c".repeat(64), "released": true,
                }))
                .unwrap(),
            );
        }
        for wrong in [None, Some("00000000000000000000000000000000")] {
            let (s, _, b) = call(&f.st, "POST", EXPECTED, "api", Some(body(&pin, wrong))).await;
            assert_eq!(s, StatusCode::CONFLICT, "{b}");
            assert_eq!(json(&b)["code"], "predecessor_mismatch");
        }
        let request = body(tls, Some(&owner));
        let (route, payload) = if guarded {
            (EXPECTED, Some(request.clone()))
        } else {
            (RECEIPT, None)
        };
        let (s, _, receipt) = call(&f.st, "POST", route, "api", payload).await;
        assert_eq!(s, StatusCode::OK, "{receipt}");
        let cfg = f.st.cfg.clone();
        let reg = load_registry(&cfg, &f.st.state_path).unwrap();
        let mut restarted = fleet(cfg.clone());
        Arc::get_mut(&mut restarted.st).unwrap().reg = RegLock::new(reg);
        restarted.st.save().await.unwrap();
        let (s, _, b) = call(
            &restarted.st,
            "POST",
            EXPECTED,
            "api",
            Some(request.clone()),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{b}");
        assert_eq!(b, receipt);
        let read = format!("{EXPECTED}?tls_fingerprint={tls}&enrollment_id={owner}");
        let (s, _, b) = call(&restarted.st, "GET", &read, "api", None).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        assert_eq!(b, receipt);
        let wrong = format!(
            "{EXPECTED}?tls_fingerprint={tls}&enrollment_id=00000000000000000000000000000000"
        );
        let (s, _, b) = call(&restarted.st, "GET", &wrong, "api", None).await;
        assert_eq!(s, StatusCode::CONFLICT, "{b}");
        assert_eq!(json(&b)["code"], "predecessor_mismatch");
        let (s, _, b) = call(
            &f.st,
            "POST",
            EXPECTED,
            "api",
            Some(body(tls, Some("00000000000000000000000000000000"))),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "{b}");
        assert_eq!(json(&b)["code"], "predecessor_mismatch");

        let mut saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&f.st.state_path).unwrap()).unwrap();
        saved["retirements"]["h_a"]
            .as_object_mut()
            .unwrap()
            .remove("predecessor");
        std::fs::write(&f.st.state_path, saved.to_string()).unwrap();
        let reg = load_registry(&cfg, &f.st.state_path).unwrap();
        let mut restarted = fleet(cfg);
        Arc::get_mut(&mut restarted.st).unwrap().reg = RegLock::new(reg);
        restarted.st.save().await.unwrap();
        let (s, _, b) = call(&restarted.st, "POST", EXPECTED, "api", Some(request)).await;
        assert_eq!(s, StatusCode::CONFLICT, "{b}");
        assert_eq!(json(&b)["code"], "predecessor_mismatch");
        let (s, _, b) = call(&restarted.st, "GET", &read, "api", None).await;
        assert_eq!(s, StatusCode::CONFLICT, "{b}");
        assert_eq!(json(&b)["code"], "predecessor_unknown");
        assert_eq!(
            call(&restarted.st, "GET", RECEIPT, "api", None).await.2,
            receipt
        );
    }
}

#[tokio::test]
async fn retirement_floor_read_requires_a_file_loaded_exact_pair_and_a_committed_nonmember() {
    let f = retirement_fleet();
    seed(&f.st, "h_a", 4096, 0, 0, &[]);
    let host = f.st.reg.lock().unwrap().hosts["h_a"].clone();
    let (s, _, body) = call(&f.st, "POST", RECEIPT, "api", None).await;
    assert_eq!(s, StatusCode::OK);
    let local = json(&body);
    assert!(local.get("retirement_floor_version").is_none());
    let id = local["retirement_id"].as_str().unwrap();
    let file = f._dir.path().join("fleet.yaml");
    let config = |floor: &str| {
        std::fs::write(&file, format!("token: api\n{floor}\n")).unwrap();
        config::Config::load(Some(&file)).unwrap()
    };
    let entry = format!("retirement_floor: {{h_a: '{id}'}}");
    let matched = config(&entry);
    let mut unobserved = matched.clone();
    unobserved.loaded_identity = api::LoadedConfigIdentity::Unobserved;
    for cfg in [
        config(""),
        config("retirement_floor: {}"),
        config(&format!("retirement_floor: {{other: '{id}'}}")),
        config("retirement_floor: {h_a: '00000000000000000000000000000000'}"),
        unobserved,
    ] {
        let mut next = fleet(cfg);
        Arc::get_mut(&mut next.st).unwrap().reg =
            RegLock::new(Registry::load(&f.st.state_path).unwrap());
        next.st.save().await.unwrap();
        assert_eq!(
            call(&next.st, "GET", FLOOR, "api", None).await.0,
            StatusCode::CONFLICT
        );
    }
    let reg = load_registry(&matched, &f.st.state_path).unwrap();
    let mut next = fleet(matched);
    Arc::get_mut(&mut next.st).unwrap().reg = RegLock::new(reg);
    assert_eq!(
        call(&next.st, "GET", FLOOR, "api", None).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    next.st.save().await.unwrap();
    assert_eq!(
        call(&next.st, "GET", FLOOR, "host-token", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let before = next.st.reg.lock().unwrap().rev();
    let (s, headers, body) = call(&next.st, "GET", FLOOR, "api", None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    let mut expected = local;
    expected["retirement_floor_version"] = 1.into();
    assert_eq!(json(&body), expected);
    assert_eq!(next.st.reg.lock().unwrap().rev(), before);
    next.st.reg.lock().unwrap().hosts.insert("h_a".into(), host);
    assert_eq!(
        call(&next.st, "GET", FLOOR, "api", None).await.0,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn retirement_requires_the_heartbeat_to_include_namespaces() {
    let f = retirement_fleet();
    seed(&f.st, "h_a", 4096, 0, 0, &[]);
    let url = {
        let mut reg = f.st.reg.lock().unwrap();
        let host = reg.hosts.get_mut("h_a").unwrap();
        host.token = "host-token".into();
        host.url.clone()
    };
    let mut hb = heartbeat(&url, 4096, &[]);
    hb.as_object_mut().unwrap().remove("namespaces");
    let register = |hb| call(&f.st, "POST", "/v1/hosts/register", "host-token", Some(hb));
    assert_eq!(register(hb.clone()).await.0, StatusCode::NO_CONTENT);
    assert_eq!(
        call(&f.st, "POST", RECEIPT, "api", None).await.0,
        StatusCode::CONFLICT
    );
    hb["tenants"] = serde_json::json!([]);
    assert_eq!(register(hb).await.0, StatusCode::NO_CONTENT);
    assert_eq!(
        call(&f.st, "POST", RECEIPT, "api", None).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn retirement_ignores_delayed_empty_observations_older_than_a_busy_one() {
    let f = retirement_fleet();
    seed(&f.st, "h_a", 4096, 0, 0, &["present"]);
    let recent = std::time::Instant::now();
    {
        let mut reg = f.st.reg.lock().unwrap();
        reg.hosts.get_mut("h_a").unwrap().retirement_observation =
            Some(registry::RetirementObservation {
                started: recent,
                empty: false,
            });
        for seconds in [1, 2] {
            let mut h = reg.hosts["h_a"].clone();
            h.retirement_observation = Some(registry::RetirementObservation {
                started: recent - std::time::Duration::from_secs(seconds),
                empty: true,
            });
            h.namespaces.clear();
            reg.heartbeat(h, Utc::now());
        }
    }
    assert_eq!(
        call(&f.st, "POST", RECEIPT, "api", None).await.0,
        StatusCode::CONFLICT
    );
    seed(&f.st, "h_a", 4096, 0, 0, &[]);
    assert_eq!(
        call(&f.st, "POST", RECEIPT, "api", None).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn retirement_refuses_equal_time_observations_if_either_is_not_empty() {
    for reports in [[true, false], [false, true]] {
        let f = retirement_fleet();
        seed(&f.st, "h_a", 4096, 0, 0, &[]);
        let started = std::time::Instant::now();
        {
            let mut reg = f.st.reg.lock().unwrap();
            let host = reg.hosts.get_mut("h_a").unwrap();
            for empty in reports {
                host.observe_retirement(registry::RetirementObservation { started, empty });
            }
        }
        assert_eq!(
            call(&f.st, "POST", RECEIPT, "api", None).await.0,
            StatusCode::CONFLICT
        );
    }
}

fn retirement_fleet() -> Fleet {
    let mut f = join::joinable();
    Arc::get_mut(&mut f.st).unwrap().cfg.retirement_floor = Some(Default::default());
    f
}

#[tokio::test]
async fn permanent_retirement_refuses_a_host_with_hidden_move_custody() {
    let f = retirement_fleet();
    seed(&f.st, "h_a", 4096, 0, 0, &[]);
    let pin = api::tls::fingerprint(b"host certificate");
    {
        let mut reg = f.st.reg.lock().unwrap();
        let host = reg.hosts.get_mut("h_a").unwrap();
        host.tls_fingerprint = pin.clone();
        host.stopped_move_custody = Some(true);
    }
    for (path, body) in [
        (RECEIPT, None),
        (EXPECTED, Some(serde_json::json!({"tls_fingerprint": pin}))),
    ] {
        let (status, _, result) = call(&f.st, "POST", path, "api", body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{result}");
        assert_eq!(json(&result)["code"], "move_custody");
    }
    {
        let mut reg = f.st.reg.lock().unwrap();
        assert!(reg.retirements.is_empty());
        reg.hosts.get_mut("h_a").unwrap().stopped_move_custody = Some(false);
    }
    let (status, _, result) = call(&f.st, "POST", RECEIPT, "api", None).await;
    assert_eq!(status, StatusCode::OK, "{result}");
}

#[tokio::test]
async fn permanent_retirement_is_distinct_from_absence_and_revokes_the_old_credential() {
    let f = retirement_fleet();
    seed(&f.st, "h_a", 4096, 0, 0, &[]);
    let url;
    {
        let mut reg = f.st.reg.lock().unwrap();
        let host = reg.hosts.get_mut("h_a").unwrap();
        host.token = "old-host-token".into();
        host.tls_fingerprint = api::tls::fingerprint(b"host certificate");
        url = host.url.clone();
    }
    let key = f.st.reg.lock().unwrap().pool_key("h_a").unwrap().0;
    let joined = join::mint(&f, serde_json::json!({})).await.0;

    for method in ["GET", "POST"] {
        let (s, _, _) = call(&f.st, method, RECEIPT, "old-host-token", None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let (s, _, _) = call(&f.st, "GET", "/v1/hosts/missing/retirement", "api", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = call(&f.st, "GET", RECEIPT, "api", None).await;
    assert_eq!(
        s,
        StatusCode::CONFLICT,
        "an existing member is not evidence"
    );

    let (s, _, body) = call(&f.st, "POST", RECEIPT, "api", None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let receipt = json(&body);
    assert_eq!(receipt["host_id"], "h_a");
    assert_eq!(receipt["member"], false);
    assert!(receipt["retirement_id"].is_string());
    assert!(receipt["retired_at"].is_string());
    assert_eq!(
        receipt["tls_fingerprint"],
        api::tls::fingerprint(b"host certificate")
    );
    assert!(!body.contains("old-host-token"));
    assert!(!body.contains(key.expose()));
    assert!(!saved(&f.st).hosts.contains_key("h_a"));
    let key_id = api::poolkey::id(key.expose()).unwrap();
    assert_eq!(saved(&f.st).key_by_id(&key_id).unwrap().0, "h_a");
    let revision = f.st.reg.lock().unwrap().rev();
    for method in ["GET", "POST"] {
        let (s, _, body) = call(&f.st, method, RECEIPT, "api", None).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert_eq!(json(&body), receipt);
    }
    assert_eq!(f.st.reg.lock().unwrap().rev(), revision);

    let (s, _) = join::join(&f, join::peer(3), &joined, join::facts("h_a")).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(f.st.reg.lock().unwrap().join_tokens[0].uses, 0);
    for (id, expected) in [
        ("h_a", StatusCode::CONFLICT),
        ("h_new", StatusCode::ACCEPTED),
    ] {
        let req = serde_json::json!({ "id": id, "ssh": "10.0.0.3" });
        let (s, _, body) = call(&f.st, "POST", "/v1/hosts", "api", Some(req)).await;
        assert_eq!(s, expected, "{body}");
    }
    let replacement = f.st.reg.lock().unwrap().hosts["h_new"].clone();
    assert_eq!(url_host(&url), url_host(&replacement.url));
    assert_ne!(replacement.token, "old-host-token");
    for (path, request) in [
        ("/v1/hosts/register", heartbeat(&replacement.url, 4096, &[])),
        ("/v1/hosts/key", serde_json::json!({"url": replacement.url})),
        (
            "/v1/hosts/key",
            serde_json::json!({"url": replacement.url, "key_id": key_id}),
        ),
    ] {
        let (s, _, body) = call(&f.st, "POST", path, "old-host-token", Some(request)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{body}");
    }
    let rs = api::RestoreSpec {
        machine_id: "old-machine".into(),
        backup: "backup".into(),
    };
    let ask = serde_json::json!({"url": replacement.url, "key_id": key_id, "restore": rs});
    let get_key = || {
        call(
            &f.st,
            "POST",
            "/v1/hosts/key",
            &replacement.token,
            Some(ask.clone()),
        )
    };
    assert_eq!(get_key().await.0, StatusCode::FORBIDDEN);
    let forward = f.st.restores.open("h_new", &rs, std::time::Instant::now());
    let (s, _, body) = get_key().await;
    f.st.restores.close(forward);
    assert_eq!(s, StatusCode::OK);
    assert!(serde_json::from_str::<api::HostKey>(&body).unwrap().key == key.expose());
}

#[tokio::test]
async fn permanent_retirement_refuses_busy_and_never_proves_ordinary_removal() {
    let f = retirement_fleet();
    seed(&f.st, "h_a", 4096, 0, 1, &["pinned"]);
    let (s, _, _) = call(&f.st, "POST", RECEIPT, "api", None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(hosts(&f.st)[0].state, "ready");
    for removal in ["forget", "retire"] {
        seed(&f.st, "h_a", 4096, 0, 0, &[]);
        let (method, path) = if removal == "forget" {
            ("DELETE", "/v1/hosts/h_a")
        } else {
            ("POST", "/v1/hosts/h_a/retire")
        };
        assert!(call(&f.st, method, path, "api", None).await.0.is_success());
        assert_eq!(
            call(&f.st, "GET", RECEIPT, "api", None).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(&f.st, "POST", RECEIPT, "api", None).await.0,
            StatusCode::NOT_FOUND
        );
    }
}

#[tokio::test]
async fn retirement_checks_the_registry_fences_even_when_the_host_reports_empty() {
    for fence in ["machine", "namespace", "hold", "move", "dispatch", "stale"] {
        let f = retirement_fleet();
        seed(&f.st, "h_a", 4096, 0, 0, &[]);
        {
            let mut reg = f.st.reg.lock().unwrap();
            match fence {
                "machine" => {
                    reg.machines.insert("machine".into(), "h_a".into());
                }
                "namespace" => {
                    reg.namespaces.insert("namespace".into(), "h_a".into());
                }
                "hold" => assert_ne!(reg.hold("h_a", 32, 0, 0), 0),
                "move" => {
                    reg.namespace_moves.insert(
                        "machine".into(),
                        moves::MoveFence {
                            namespace: "namespace".into(),
                            host: "h_a".into(),
                        },
                    );
                }
                "dispatch" => {
                    reg.sandbox_requests.insert(
                        "key".into(),
                        create_replay::SandboxRoute {
                            namespace: "namespace".into(),
                            request_id: "request".into(),
                            host: "h_a".into(),
                            create_sha256: "test".into(),
                            accepted: false,
                            refused: false,
                            settled_at: None,
                        },
                    );
                }
                "stale" => {
                    let h = reg.hosts.get_mut("h_a").unwrap();
                    h.state = "draining".into();
                    h.retirement_observation = Some(registry::RetirementObservation {
                        started: std::time::Instant::now()
                            - f.st.policy.down_after.to_std().unwrap()
                            - std::time::Duration::from_secs(1),
                        empty: true,
                    });
                }
                _ => unreachable!(),
            }
        }
        let revision = f.st.reg.lock().unwrap().rev();
        let (s, _, body) = call(&f.st, "POST", RECEIPT, "api", None).await;
        assert_eq!(s, StatusCode::CONFLICT, "{fence}: {body}");
        assert_eq!(f.st.reg.lock().unwrap().rev(), revision, "{fence}");
    }
}

#[tokio::test]
async fn retirement_refuses_without_the_configured_floor_or_api_authentication() {
    let f = join::joinable();
    seed(&f.st, "h_a", 4096, 0, 0, &[]);
    let (s, _, body) = call(&f.st, "POST", RECEIPT, "api", None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(json(&body)["code"], "retirement_disabled");
    assert!(f.st.reg.lock().unwrap().hosts.contains_key("h_a"));

    let f = retirement_fleet();
    for token in ["", "wrong"] {
        let (s, _, _) = call(&f.st, "GET", RECEIPT, token, None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn pending_and_unacknowledged_saves_never_supply_a_receipt() {
    let f = retirement_fleet();
    seed(&f.st, "h_a", 4096, 0, 0, &[]);
    let pin = "a".repeat(64);
    f.st.reg
        .lock()
        .unwrap()
        .hosts
        .get_mut("h_a")
        .unwrap()
        .tls_fingerprint = pin.clone();
    let expected = serde_json::json!({"tls_fingerprint": pin});
    f.st.save().await.unwrap();
    let writer = f.st.written.lock().await;
    let mut mutation = Box::pin(call(&f.st, "POST", EXPECTED, "api", Some(expected.clone())));
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(
            std::future::Future::poll(mutation.as_mut(), cx).is_pending()
        ))
        .await
    );
    assert!(saved(&f.st).hosts.contains_key("h_a"));
    let revision = f.st.reg.lock().unwrap().rev();
    for method in ["GET", "POST"] {
        let (s, _, body) = call(&f.st, method, RECEIPT, "api", None).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    }
    let (s, _, body) = call(&f.st, "POST", EXPECTED, "api", Some(expected)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["code"], "retirement_pending");
    let read = format!("{EXPECTED}?tls_fingerprint={pin}");
    let (s, _, body) = call(&f.st, "GET", &read, "api", None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["code"], "retirement_pending");
    assert_eq!(f.st.reg.lock().unwrap().rev(), revision);
    drop(mutation);
    drop(writer);

    let result =
        f.st.save_with(|path, bytes| {
            write_registry(path, bytes)?;
            Err(std::io::Error::other("lost save acknowledgement"))
        })
        .await;
    assert!(result.is_err());
    assert!(!saved(&f.st).hosts.contains_key("h_a"));
    assert_eq!(
        call(&f.st, "GET", RECEIPT, "api", None).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        call(&f.st, "GET", &read, "api", None).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    f.st.save().await.unwrap();
    assert_eq!(
        call(&f.st, "GET", RECEIPT, "api", None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        f.st.reg.lock().unwrap().rev(),
        revision,
        "GET did not change the registry"
    );
}

#[tokio::test]
async fn retirement_fences_an_in_flight_static_poll_and_startup() {
    let d = start_daemon("h_a", "static-token").await;
    let cfg = config::Config {
        token: "api".into(),
        retirement_floor: Some(Default::default()),
        hosts: vec![config::StaticHost {
            id: "h_a".into(),
            url: d.url.clone(),
            token: "static-token".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let f = fleet(cfg.clone());
    assert_eq!(
        call(&f.st, "POST", RECEIPT, "api", None).await.0,
        StatusCode::CONFLICT
    );
    d.stub.namespaces_failure.store(true, Ordering::SeqCst);
    poll_static_hosts_once(&f.st).await;
    assert_eq!(
        call(&f.st, "POST", RECEIPT, "api", None).await.0,
        StatusCode::CONFLICT
    );
    d.stub.namespaces_failure.store(false, Ordering::SeqCst);
    poll_static_hosts_once(&f.st).await;
    let (entered, release) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    *d.stub.status_gate.lock().unwrap() = Some((entered.clone(), release.clone()));
    let (_, (_, _, receipt)) = tokio::join!(poll_static_hosts_once(&f.st), async {
        tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        let result = call(&f.st, "POST", RECEIPT, "api", None).await;
        release.notify_one();
        assert_eq!(result.0, StatusCode::OK, "{}", result.2);
        result
    });
    assert!(hosts(&f.st).is_empty());
    assert!(saved(&f.st).hosts.is_empty());
    let reg = load_registry(&cfg, &f.st.state_path).unwrap();
    assert!(
        reg.hosts.is_empty(),
        "stale static configuration on restart"
    );
    let mut restarted = fleet(cfg);
    Arc::get_mut(&mut restarted.st).unwrap().reg = RegLock::new(reg);
    assert_eq!(
        call(&restarted.st, "GET", RECEIPT, "api", None).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    restarted.st.save().await.unwrap();
    poll_static_hosts_once(&restarted.st).await;
    let (s, headers, body) = call(&restarted.st, "GET", RECEIPT, "api", None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(json(&body), json(&receipt));
    assert!(hosts(&restarted.st).is_empty());
}

#[tokio::test]
async fn retirement_refuses_an_upgrade_before_it_dispatches() {
    let f = retirement_fleet();
    seed(&f.st, "h_a", 4096, 0, 0, &[]);
    let turn = f.st.upgrade.lock().await;
    let (s, _, body) = call(&f.st, "POST", RECEIPT, "api", None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    assert!(f.st.reg.lock().unwrap().hosts.contains_key("h_a"));
    drop(turn);
    assert_eq!(
        call(&f.st, "POST", RECEIPT, "api", None).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn retirement_refuses_an_invalid_pin_and_canonicalizes_a_valid_one_before_writing() {
    let f = retirement_fleet();
    seed(&f.st, "h_a", 4096, 0, 0, &[]);
    f.st.reg
        .lock()
        .unwrap()
        .hosts
        .get_mut("h_a")
        .unwrap()
        .tls_fingerprint = "invalid".into();
    let (s, _, _) = call(&f.st, "POST", RECEIPT, "api", None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let pin = api::tls::fingerprint(b"public test certificate");
    f.st.reg
        .lock()
        .unwrap()
        .hosts
        .get_mut("h_a")
        .unwrap()
        .tls_fingerprint = pin.to_ascii_uppercase();
    let (s, _, body) = call(&f.st, "POST", RECEIPT, "api", None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(json(&body)["tls_fingerprint"], pin);
    assert!(load_registry(&f.st.cfg, &f.st.state_path).is_ok());
}

#[tokio::test]
async fn retirement_restore_requires_the_trusted_floor_and_retains_the_backup_key() {
    let f = retirement_fleet();
    seed(&f.st, "h_a", 4096, 0, 0, &[]);
    let key = f.st.reg.lock().unwrap().pool_key("h_a").unwrap().0;
    let key_id = api::poolkey::id(key.expose()).unwrap();
    let identity = f._dir.path().join("identity");
    let mut cfg = f.st.cfg.clone();
    cfg.backup = config::Backup {
        store: format!("file://{}", f._dir.path().join("store").display()),
        recipient: backup::keygen(&identity).unwrap(),
        ..Default::default()
    };
    let store = backup::Backup::open(&cfg.backup).unwrap().unwrap();
    assert!(store.push(&f.st.reg).await.unwrap());
    f.st.save().await.unwrap();
    let before = f._dir.path().join("pre-retirement.json");
    std::fs::copy(&f.st.state_path, &before).unwrap();

    let (s, _, body) = call(&f.st, "POST", RECEIPT, "api", None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let receipt: api::HostRetirement = serde_json::from_str(&body).unwrap();
    cfg.retirement_floor
        .as_mut()
        .unwrap()
        .insert(receipt.host_id.clone(), receipt.retirement_id.clone());
    assert!(load_registry(&cfg, &before)
        .unwrap_err()
        .to_string()
        .contains("retirement_floor"));
    let path = f._dir.path().join("restored.json");
    assert!(restore(&cfg, &path, &identity, backup::LATEST)
        .await
        .unwrap_err()
        .to_string()
        .contains("retirement_floor"));
    assert!(!path.exists(), "restore did not write a stale registry");

    assert!(
        store.push(&f.st.reg).await.unwrap(),
        "retirement changes the encrypted backup"
    );
    let mut wrong = cfg.clone();
    wrong
        .retirement_floor
        .as_mut()
        .unwrap()
        .insert("h_a".into(), "0".repeat(32));
    assert!(restore(&wrong, &path, &identity, backup::LATEST)
        .await
        .is_err());
    restore(&cfg, &path, &identity, backup::LATEST)
        .await
        .unwrap();
    let reg = load_registry(&cfg, &path).unwrap();
    assert!(!reg.hosts.contains_key("h_a"));
    assert_eq!(reg.key_by_id(&key_id), Some(("h_a".into(), key)));
    assert!(load_registry(&config::Config::default(), &path).is_err());
    let mut restored = fleet(cfg);
    Arc::get_mut(&mut restored.st).unwrap().reg = RegLock::new(reg);
    restored.st.save().await.unwrap();
    let (s, _, body) = call(&restored.st, "GET", RECEIPT, "api", None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<api::HostRetirement>(&body).unwrap(),
        receipt
    );
}

#[tokio::test]
async fn retirement_receipts_and_startup_refuse_a_conflicting_live_member() {
    let f = retirement_fleet();
    seed(&f.st, "h_a", 4096, 0, 0, &[]);
    let host = f.st.reg.lock().unwrap().hosts["h_a"].clone();
    assert_eq!(
        call(&f.st, "POST", RECEIPT, "api", None).await.0,
        StatusCode::OK
    );
    f.st.reg.lock().unwrap().hosts.insert("h_a".into(), host);
    for method in ["GET", "POST"] {
        let (s, _, body) = call(&f.st, method, RECEIPT, "api", None).await;
        assert_eq!(s, StatusCode::CONFLICT, "{body}");
    }
    f.st.save().await.unwrap();
    assert!(load_registry(&f.st.cfg, &f.st.state_path)
        .unwrap_err()
        .to_string()
        .contains("both a host and a permanent retirement"));
}
