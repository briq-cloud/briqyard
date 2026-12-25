//! The fleet's reader of a stopped machine's move between hosts (ADR 0187): the registry entry,
//! and the fence every route, listing and heartbeat answers to.

use super::*;
use registry::{Fence, FencedMoves};
use serde_json::{json, Value};

fn entry(machine: &str, namespace: &str, endpoints: &[&str], phase: &str) -> Value {
    json!({
        "format": "v1",
        "identity": {
            "operation": format!("mv_{machine}"),
            "machine": machine,
            "namespace": namespace,
            "stopped_version": 3,
            "source": "d1",
            "target": "d2",
            "endpoints": endpoints,
        },
        "phase": phase,
    })
}

fn moves(entries: &[(&str, Value)]) -> FencedMoves {
    let map: serde_json::Map<String, Value> = entries
        .iter()
        .map(|(machine, entry)| (machine.to_string(), entry.clone()))
        .collect();
    serde_json::from_value(Value::Object(map)).unwrap()
}

fn fence(f: &Fleet, machine: &str, namespace: &str, endpoints: &[&str], phase: &str) {
    f.st.reg.lock().unwrap().fenced_moves =
        moves(&[(machine, entry(machine, namespace, endpoints, phase))]);
}

async fn get(f: &Fleet, path: &str) -> (StatusCode, HeaderMap, Value) {
    let (s, h, b) = call(&f.st, "GET", path, "api", None).await;
    (s, h, serde_json::from_str(&b).unwrap_or(Value::String(b)))
}

fn unavailable(s: StatusCode, b: &Value) {
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{b}");
    assert_eq!(b["code"], "move_unresolved", "{b}");
}

#[test]
fn a_registry_entry_that_cannot_be_read_in_full_is_refused() {
    let good = entry("m_1", "ns", &["ep_1"], "preparing");
    let parse = |text: String| serde_json::from_str::<FencedMoves>(&text);
    assert!(parse(json!({ "m_1": good }).to_string()).is_ok());
    let with = |edit: &dyn Fn(&mut Value)| {
        let mut e = good.clone();
        edit(&mut e);
        json!({ "m_1": e }).to_string()
    };
    for (what, text) in [
        ("another machine's key", json!({ "m_2": good }).to_string()),
        (
            "an unknown phase",
            with(&|e| e["phase"] = "committed".into()),
        ),
        ("an unknown format", with(&|e| e["format"] = "v2".into())),
        (
            "an unknown field",
            with(&|e| e["identity"]["extra"] = 1.into()),
        ),
        (
            "a target that is the source",
            with(&|e| e["identity"]["target"] = "d1".into()),
        ),
        (
            "a bad namespace",
            with(&|e| e["identity"]["namespace"] = "../ns".into()),
        ),
        (
            "an endpoint twice",
            with(&|e| e["identity"]["endpoints"] = json!(["ep_1", "ep_1"])),
        ),
    ] {
        assert!(parse(text).is_err(), "{what}");
    }
    let twice = format!(
        r#"{{"m_1":{good},"m_1":{good}}}"#,
        good = serde_json::to_string(&good).unwrap()
    );
    assert!(parse(twice).unwrap_err().to_string().contains("twice"));
    let other = entry("m_2", "ns2", &[], "preparing");
    let mut same_operation = other.clone();
    same_operation["identity"]["operation"] = good["identity"]["operation"].clone();
    let same_endpoint = entry("m_2", "ns2", &["ep_1"], "preparing");
    for text in [
        json!({ "m_1": good, "m_2": same_operation }).to_string(),
        json!({ "m_1": good, "m_2": same_endpoint }).to_string(),
    ] {
        assert!(parse(text).is_err());
    }
    assert!(parse(json!({ "m_1": good, "m_2": other }).to_string()).is_ok());
}

#[test]
fn a_registry_that_holds_a_bad_entry_does_not_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.json");
    let bad = json!({
        "hosts": {}, "namespaces": {}, "machines": {},
        "fenced_moves": { "m_1": entry("m_2", "ns", &[], "routed") },
    });
    std::fs::write(&path, bad.to_string()).unwrap();
    assert!(Registry::load(&path).is_err());
    let good = json!({
        "hosts": {}, "namespaces": {}, "machines": {},
        "fenced_moves": { "m_1": entry("m_1", "ns", &[], "routed") },
    });
    std::fs::write(&path, good.to_string()).unwrap();
    let reg = Registry::load(&path).unwrap();
    let saved = serde_json::to_value(&reg).unwrap();
    assert_eq!(saved["fenced_moves"]["m_1"]["phase"], "routed");
}

#[tokio::test]
async fn only_a_settled_move_has_an_owner_and_only_the_expected_one() {
    let (f, _ds) = fleet_with_daemons(2).await;
    let owner = |f: &Fleet, phase: &str| {
        fence(f, "m_1", "ns", &["ep_1"], phase);
        let reg = f.st.reg.lock().unwrap();
        let fences = [
            reg.fence_machine("m_1"),
            reg.fence_namespace("ns"),
            reg.fence_endpoint("ep_1"),
        ];
        let owners: Vec<Option<String>> = fences
            .iter()
            .map(|fence| match fence {
                Fence::Owner(host) => Some(host.to_string()),
                _ => None,
            })
            .collect();
        assert!(
            owners.iter().all(|o| *o == owners[0]),
            "one answer for every key: {owners:?}"
        );
        owners[0].clone()
    };
    assert_eq!(owner(&f, "preparing"), None);
    assert_eq!(owner(&f, "routed"), None);
    assert_eq!(owner(&f, "published").as_deref(), Some("d2"));
    assert_eq!(owner(&f, "aborted").as_deref(), Some("d1"));
    // An owner the fleet does not know is no owner.
    f.st.reg.lock().unwrap().hosts.remove("d2");
    assert_eq!(owner(&f, "published"), None);
    // Two settled moves of one namespace that disagree leave it with no owner.
    f.st.reg.lock().unwrap().fenced_moves = moves(&[
        ("m_1", entry("m_1", "ns", &[], "aborted")),
        ("m_2", entry("m_2", "ns", &[], "published")),
    ]);
    let reg = f.st.reg.lock().unwrap();
    assert!(matches!(reg.fence_namespace("ns"), Fence::Unavailable(_)));
    assert!(matches!(reg.fence_machine("m_1"), Fence::Unavailable(_)));
}

#[tokio::test]
async fn an_unresolved_move_routes_nothing_and_leaves_other_routes_alone() {
    for phase in ["preparing", "routed"] {
        let (f, ds) = fleet_with_daemons(2).await;
        let m = ds[0].stub.add("ns", "web", 256);
        let ep = ds[0].stub.add_endpoint(&m.id);
        let other = ds[1].stub.add("other", "web", 256);
        {
            let mut reg = f.st.reg.lock().unwrap();
            reg.machines.insert(m.id.clone(), "d1".into());
            reg.endpoints.insert(ep.id.clone(), "d1".into());
            reg.machines.insert(other.id.clone(), "d2".into());
            reg.pin("ns", "d1");
            reg.pin("other", "d2");
        }
        fence(&f, &m.id, "ns", &[&ep.id], phase);
        let before = (ds[0].stub.calls(), ds[1].stub.calls());
        for (method, path, body) in [
            ("GET", format!("/v1/machines/{}", m.id), None),
            ("POST", format!("/v1/machines/{}/start", m.id), None),
            ("POST", format!("/v1/machines/{}/exec", m.id), None),
            ("GET", format!("/v1/machines/{}/backups", m.id), None),
            (
                "DELETE",
                format!("/v1/machines/{}?namespace=ns", m.id),
                None,
            ),
            ("GET", format!("/v1/endpoints/{}", ep.id), None),
            ("GET", "/v1/namespaces/ns".into(), None),
            ("GET", "/v1/namespaces/%6Es".into(), None),
            ("GET", "/v1/namespaces/ns/warm-catalog".into(), None),
            ("GET", "/v1/namespaces/ns/warm-pools".into(), None),
            ("PUT", "/v1/namespaces/ns/quota".into(), None),
            ("GET", "/v1/machines?namespace=ns".into(), None),
            (
                "GET",
                "/v1/machines?namespace=other&tenant=%6Es".into(),
                None,
            ),
            ("GET", "/v1/events?namespace=ns".into(), None),
            ("GET", format!("/v1/events?machine={}", m.id), None),
            (
                "POST",
                "/v1/machines".into(),
                Some(create_body("ns", "late", 256)),
            ),
            (
                "POST",
                format!("/v1/machines/{}/move", other.id),
                Some(json!({ "namespace": "ns" })),
            ),
            (
                "POST",
                "/v1/machines".into(),
                Some(json!({ "namespace": "other", "name": "f", "fork": { "machine_id": m.id } })),
            ),
        ] {
            let (s, _, text) = call(&f.st, method, &path, "api", body).await;
            unavailable(s, &json(&text));
        }
        assert_eq!(
            (ds[0].stub.calls(), ds[1].stub.calls()),
            before,
            "no host was asked, {phase}"
        );
        // What the move does not name is served as before.
        let (s, h, b) = get(&f, &format!("/v1/machines/{}", other.id)).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        assert_eq!(h["x-briqyard-host"], "d2");
        let (s, _, b) = get(&f, "/v1/machines?namespace=other").await;
        assert_eq!((s, b.as_array().map(Vec::len)), (StatusCode::OK, Some(1)));
        let (s, _, b) = get(&f, "/v1/namespaces/other").await;
        assert_eq!(s, StatusCode::OK, "{b}");
        // A listing that must be complete is not, and says so.
        for path in ["/v1/machines", "/v1/endpoints", "/v1/top", "/v1/namespaces"] {
            let (s, _, b) = get(&f, path).await;
            unavailable(s, &b);
        }
        let (s, _, usage) = get(&f, "/v1/usage?from=2026-10-20T14:00:00Z").await;
        assert_eq!(s, StatusCode::OK, "{usage}");
        // A partial one leaves the machine out and names the hosts it cannot answer for.
        let (s, h, b) = get(&f, "/v1/machines?partial=true").await;
        assert_eq!(s, StatusCode::OK, "{b}");
        assert_eq!(h[registry_header()], "d1,d2");
        let ids: Vec<&str> = b
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m["id"].as_str())
            .collect();
        assert_eq!(ids, [other.id.as_str()], "{b}");
    }
}

fn registry_header() -> &'static str {
    crate::lists::UNANSWERED_HOSTS
}

#[tokio::test]
async fn loss_claim_started_during_a_listing_is_not_reported_as_absence() {
    use std::time::Duration;
    use tokio::sync::Notify;

    for path in [
        "/v1/machines",
        "/v1/machines?namespace=ns",
        "/v1/machines?partial=true",
        "/v1/endpoints",
        "/v1/top",
        "/v1/backups",
        "/v1/lineages",
    ] {
        let (f, _daemons) = fleet_with_daemons(2).await;
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let router = Router::new().fallback({
            let entered = entered.clone();
            let release = release.clone();
            move || {
                let entered = entered.clone();
                let release = release.clone();
                async move {
                    entered.notify_one();
                    tokio::time::timeout(Duration::from_secs(5), release.notified())
                        .await
                        .unwrap();
                    Json(json!([]))
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let move_entry = entry("m_1", "ns", &[], "published");
        let loss: crate::peer_loss::LossIntent = serde_json::from_value(json!({
            "claim": {
                "acknowledge_permanent_loss": true,
                "expected_predecessor": {
                    "tls_fingerprint": "a".repeat(64),
                    "enrollment_id": null
                },
                "operations": [move_entry["identity"]]
            },
            "retirement_id": "0123456789abcdef0123456789abcdef"
        }))
        .unwrap();
        {
            let mut reg = f.st.reg.lock().unwrap();
            reg.hosts.get_mut("d2").unwrap().url = url;
            reg.fenced_moves = moves(&[("m_1", move_entry)]);
            reg.settle_fences();
        }
        let st = f.st.clone();
        let request = tokio::spawn(async move { call(&st, "GET", path, "api", None).await });
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        f.st.reg
            .lock()
            .unwrap()
            .peer_losses
            .insert("d1".into(), loss);
        release.notify_one();
        let (status, headers, body) = request.await.unwrap();
        server.abort();
        if path.contains("partial=true") {
            assert_eq!(status, StatusCode::OK, "{path}: {body}");
            assert_eq!(headers.get(registry_header()).unwrap(), "d1,d2", "{path}");
        } else {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
            unavailable(status, &json(&body));
        }
    }
}

#[tokio::test]
async fn a_lost_move_never_routes_or_allows_replacement_from_stale_indexes() {
    let (f, ds) = fleet_with_daemons(2).await;
    let m = ds[0].stub.add("ns", "web", 256);
    let ep = ds[0].stub.add_endpoint(&m.id);
    let other = ds[1].stub.add("other", "web", 256);
    {
        let mut reg = f.st.reg.lock().unwrap();
        reg.machines.insert(m.id.clone(), "d1".into());
        reg.endpoints.insert(ep.id.clone(), "d1".into());
        reg.pin("ns", "d1");
    }
    fence(&f, &m.id, "ns", &[&ep.id], "lost");
    let before = (ds[0].stub.calls(), ds[1].stub.calls());
    for (method, path, body) in [
        ("GET", format!("/v1/machines/{}", m.id), None),
        ("POST", format!("/v1/machines/{}/start", m.id), None),
        ("GET", format!("/v1/endpoints/{}", ep.id), None),
        ("GET", "/v1/machines?namespace=ns".into(), None),
        ("GET", "/v1/namespaces/ns/warm-pools".into(), None),
        ("DELETE", "/v1/namespaces/ns".into(), None),
        (
            "POST",
            "/v1/machines".into(),
            Some(create_body("ns", "replacement", 256)),
        ),
    ] {
        let (status, _, result) = call(&f.st, method, &path, "api", body).await;
        assert_eq!(status, StatusCode::GONE, "{path}: {result}");
        assert_eq!(json(&result)["code"], "move_lost", "{path}");
    }
    assert_eq!((ds[0].stub.calls(), ds[1].stub.calls()), before);
    let (status, _, body) = get(&f, "/v1/machines").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids: Vec<_> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|machine| machine["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [other.id]);
}

#[tokio::test]
async fn a_published_move_routes_to_its_target_and_an_aborted_one_to_its_source() {
    let (f, ds) = fleet_with_daemons(2).await;
    let moved = ds[1].stub.add("ns", "web", 256);
    let ep = ds[1].stub.add_endpoint(&moved.id);
    {
        let mut reg = f.st.reg.lock().unwrap();
        reg.machines.insert(moved.id.clone(), "d1".into());
        reg.endpoints.insert(ep.id.clone(), "d1".into());
        reg.pin("ns", "d1");
    }
    fence(&f, &moved.id, "ns", &[&ep.id], "published");
    let before = ds[0].stub.calls();
    let (s, h, b) = get(&f, &format!("/v1/machines/{}", moved.id)).await;
    assert_eq!(
        (s, h["x-briqyard-host"].to_str().unwrap()),
        (StatusCode::OK, "d2"),
        "{b}"
    );
    let (s, h, b) = get(&f, &format!("/v1/endpoints/{}", ep.id)).await;
    assert_eq!(
        (s, h["x-briqyard-host"].to_str().unwrap()),
        (StatusCode::OK, "d2"),
        "{b}"
    );
    let (s, h, _) = get(&f, "/v1/namespaces/ns").await;
    assert_eq!(
        (s, h["x-briqyard-host"].to_str().unwrap()),
        (StatusCode::OK, "d2")
    );
    assert_eq!(ds[0].stub.calls(), before, "the source is never asked");

    // The registry's indexes are the owner's too, once it is pruned.
    f.st.reg.lock().unwrap().prune(Utc::now());
    assert_eq!(pinned(&f.st, "ns").as_deref(), Some("d2"));
    assert_eq!(
        f.st.reg
            .lock()
            .unwrap()
            .machines
            .get(&moved.id)
            .map(String::as_str),
        Some("d2")
    );

    // An abort goes back to the source alone.
    let kept = ds[0].stub.add("back", "web", 256);
    f.st.reg
        .lock()
        .unwrap()
        .machines
        .insert(kept.id.clone(), "d2".into());
    fence(&f, &kept.id, "back", &[], "aborted");
    let (s, h, b) = get(&f, &format!("/v1/machines/{}", kept.id)).await;
    assert_eq!(
        (s, h["x-briqyard-host"].to_str().unwrap()),
        (StatusCode::OK, "d1"),
        "{b}"
    );
}

#[tokio::test]
async fn a_host_never_teaches_the_fleet_a_stale_observation() {
    let (f, ds) = fleet_with_daemons(2).await;
    // d1 still lists the machine and its namespace after the move was published to d2.
    let stale = ds[0].stub.add("ns", "web", 256);
    let live = ds[1].stub.add("ns", "web", 256);
    let ep = ds[0].stub.add_endpoint(&stale.id);
    fence(&f, &stale.id, "ns", &[&ep.id], "published");
    let (s, _, b) = get(&f, "/v1/machines").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let ids: Vec<&str> = b
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert_eq!(ids, [live.id.as_str()], "{b}");
    let (s, _, b) = get(&f, "/v1/endpoints").await;
    assert_eq!(
        (s, b.as_array().map(Vec::len)),
        (StatusCode::OK, Some(0)),
        "{b}"
    );
    {
        let reg = f.st.reg.lock().unwrap();
        assert_ne!(reg.machines.get(&stale.id).map(String::as_str), Some("d1"));
        assert!(!reg.endpoints.contains_key(&ep.id) || reg.endpoints[&ep.id] == "d2");
    }

    // A heartbeat from the source does not pin the namespace back; one from a host with an
    // unresolved move's namespace pins nothing.
    fence(&f, &stale.id, "ns", &[&ep.id], "routed");
    f.st.reg.lock().unwrap().namespaces.remove("ns");
    let now = Utc::now();
    let mut rec = f.st.reg.lock().unwrap().hosts["d1"].clone();
    rec.namespaces = vec!["ns".into(), "free".into()];
    f.st.reg.lock().unwrap().heartbeat(rec, now);
    assert_eq!(pinned(&f.st, "ns"), None);
    assert_eq!(pinned(&f.st, "free").as_deref(), Some("d1"));
}

#[tokio::test]
async fn the_status_advertises_the_reader() {
    let f = fleet(config::Config {
        token: "api".into(),
        ..Default::default()
    });
    let (s, _, b) = get(&f, "/v1/status").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["stopped_move_reader_v1"], true, "{b}");
}

#[tokio::test]
async fn a_daemon_fence_missing_from_the_registry_is_not_a_not_found() {
    let (f, ds) = fleet_with_daemons(1).await;
    *ds[0].stub.machine_get_reply.lock().unwrap() = Some((
        StatusCode::SERVICE_UNAVAILABLE,
        json!({"code": "move_unresolved", "error": "stopped move ownership is not available here"}),
    ));
    let (status, _, body) = get(&f, "/v1/machines/m_unknown").await;
    unavailable(status, &body);
}

#[tokio::test]
async fn published_move_does_not_hide_historical_usage_on_the_source() {
    let (f, _ds) = fleet_with_daemons(2).await;
    fence(&f, "m_d1", "t1", &[], "published");
    let (s, _, usage) = get(&f, "/v1/usage?from=2026-10-20T14:00:00Z").await;
    assert_eq!(s, StatusCode::OK, "{usage}");
    assert!(usage
        .as_array()
        .unwrap()
        .iter()
        .any(|bucket| { bucket["machine_id"] == "m_d1" && bucket["host"] == "d1" }));
}

#[tokio::test]
async fn a_settled_move_does_not_let_namespace_release_divert_the_next_create() {
    let (f, ds) = fleet_with_daemons(3).await;
    fence(&f, "m_moved", "ns", &[], "published");
    f.st.reg.lock().unwrap().prune(Utc::now());
    let before = (ds[0].stub.calls(), ds[1].stub.calls(), ds[2].stub.calls());
    for (method, route) in [
        ("POST", "/v1/namespaces/ns/unpin"),
        ("DELETE", "/v1/namespaces/ns"),
    ] {
        let (status, _, body) = call(&f.st, method, route, "api", None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(json(&body)["code"], "move_owned");
    }
    assert_eq!(
        before,
        (ds[0].stub.calls(), ds[1].stub.calls(), ds[2].stub.calls())
    );
    assert_eq!(pinned(&f.st, "ns").as_deref(), Some("d2"));
    let (status, headers, body) = call(
        &f.st,
        "POST",
        "/v1/machines",
        "api",
        Some(create_body("ns", "new", 256)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(headers["x-briqyard-host"], "d2");
    assert_eq!(before.2, ds[2].stub.calls());
}

#[tokio::test]
async fn an_empty_inventory_does_not_retire_or_forget_a_move_participant() {
    let (f, _ds) = fleet_with_daemons(3).await;
    for phase in ["preparing", "routed"] {
        fence(&f, "m_moved", "ns", &[], phase);
        {
            let mut reg = f.st.reg.lock().unwrap();
            for h in reg.hosts.values_mut() {
                h.state = "retiring".into();
                h.machines = 0;
                h.namespaces.clear();
            }
            let retirable: Vec<_> = reg.retirable().into_iter().map(|h| h.id).collect();
            assert_eq!(retirable, ["d3"]);
        }
        for host in ["d1", "d2"] {
            for (method, path) in [
                ("POST", format!("/v1/hosts/{host}/retire")),
                ("DELETE", format!("/v1/hosts/{host}")),
                ("DELETE", format!("/v1/hosts/{host}?force=true")),
            ] {
                let (status, _, body) = call(&f.st, method, &path, "api", None).await;
                assert_eq!(status, StatusCode::CONFLICT, "{body}");
                assert_eq!(json(&body)["code"], "move_custody");
            }
            let rec = f.st.reg.lock().unwrap().hosts[host].clone();
            assert!(retired(&f.st, &rec).await.is_err());
            assert!(f.st.reg.lock().unwrap().hosts.contains_key(host));
        }
    }
    assert_eq!(
        call(&f.st, "POST", "/v1/hosts/d3/retire", "api", None)
            .await
            .0,
        StatusCode::OK
    );
    assert!(!f.st.reg.lock().unwrap().hosts.contains_key("d3"));
}

#[tokio::test]
async fn a_settled_route_does_not_clear_the_nonowner_participants_custody() {
    let (f, _ds) = fleet_with_daemons(2).await;
    for (phase, nonowner) in [("published", "d1"), ("aborted", "d2")] {
        fence(&f, "m_moved", "ns", &[], phase);
        let (status, _, body) = call(
            &f.st,
            "DELETE",
            &format!("/v1/hosts/{nonowner}?force=true"),
            "api",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(json(&body)["code"], "move_custody");
        assert!(f.st.reg.lock().unwrap().hosts.contains_key(nonowner));
    }
}

#[tokio::test]
async fn a_newer_received_heartbeat_cannot_clear_reported_custody() {
    let (f, _ds) = fleet_with_daemons(1).await;
    let mut reg = f.st.reg.lock().unwrap();
    let mut observation = reg.hosts["d1"].clone();
    let started = std::time::Instant::now();
    observation.retirement_observation = Some(registry::RetirementObservation {
        started,
        empty: false,
    });
    observation.stopped_move_custody = Some(true);
    reg.heartbeat(observation.clone(), Utc::now());
    observation.stopped_move_custody = None;
    observation.retirement_observation = Some(registry::RetirementObservation {
        started: started + std::time::Duration::from_millis(2),
        empty: true,
    });
    reg.heartbeat(observation.clone(), Utc::now());
    assert!(reg.holds_stopped_move_custody("d1"));
    reg.forget("d1");
    assert!(reg.hosts.contains_key("d1"));
    observation.stopped_move_custody = Some(false);
    observation.retirement_observation = Some(registry::RetirementObservation {
        started: started + std::time::Duration::from_millis(1),
        empty: true,
    });
    reg.heartbeat(observation.clone(), Utc::now());
    assert!(reg.holds_stopped_move_custody("d1"));
    observation.retirement_observation = Some(registry::RetirementObservation {
        started: started + std::time::Duration::from_millis(3),
        empty: true,
    });
    reg.heartbeat(observation, Utc::now());
    assert!(reg.holds_stopped_move_custody("d1"));
}

#[tokio::test]
async fn registered_custody_survives_a_legacy_heartbeat_and_registry_reload() {
    let (f, ds) = fleet_with_daemons(1).await;
    let mut heartbeat = json!({
        "id": "d1",
        "url": ds[0].url,
        "capacity": {"memory_mb": 4096, "vcpus": 4},
        "used": {"memory_mb": 0, "vcpus": 0},
        "machines": 0,
        "namespaces": [],
        "stopped_move_custody": true,
    });
    for report in [Some(true), None, Some(false)] {
        match report {
            Some(held) => heartbeat["stopped_move_custody"] = json!(held),
            None => {
                heartbeat
                    .as_object_mut()
                    .unwrap()
                    .remove("stopped_move_custody");
            }
        }
        let (status, _, body) = call(
            &f.st,
            "POST",
            "/v1/hosts/register",
            "tok-1",
            Some(heartbeat.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let reg = Registry::load(&f.st.state_path).unwrap();
        assert!(reg.holds_stopped_move_custody("d1"));
    }
}

#[tokio::test]
async fn a_status_probe_latches_custody_before_a_delayed_negative_heartbeat() {
    let (f, ds) = fleet_with_daemons(1).await;
    let heartbeat = json!({
        "id": "d1",
        "url": ds[0].url,
        "capacity": {"memory_mb": 4096, "vcpus": 4},
        "used": {"memory_mb": 0, "vcpus": 0},
        "machines": 0,
        "namespaces": [],
        "stopped_move_custody": false,
    });
    *ds[0].stub.stopped_move_custody.lock().unwrap() = Some(true);
    let host = f.st.reg.lock().unwrap().hosts["d1"].clone();
    assert!(
        crate::locate::refresh_within(&f.st, &host, std::time::Duration::from_secs(5), "read")
            .await
    );
    let reg = Registry::load(&f.st.state_path).unwrap();
    assert!(reg.holds_stopped_move_custody("d1"));
    let (status, _, body) = call(
        &f.st,
        "POST",
        "/v1/hosts/register",
        "tok-1",
        Some(heartbeat),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(Registry::load(&f.st.state_path)
        .unwrap()
        .holds_stopped_move_custody("d1"));
    let (status, _, body) = call(&f.st, "DELETE", "/v1/hosts/d1?force=true", "api", None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "move_custody");
}
