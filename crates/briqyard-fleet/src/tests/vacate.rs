//! A fresh namespace vacated from a host the fleet cannot reach (ADR 0173): the probe, the
//! first-create record, the vacate and each of its refusals, the tombstone on every path that
//! could place the namespace there again, and the reclaim.

use super::placement_admission::{admit, both, create_under, fill};
use super::placement_suspect::{
    at, config, refused_host, silent_host, slow_host, suspect, two_hosts,
};
use super::*;
use serde_json::{json, Value};
use std::time::Duration as Wait;

async fn eventually(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..250 {
        if ok() {
            return;
        }
        tokio::time::sleep(Wait::from_millis(20)).await;
    }
    panic!("never: {what}");
}

async fn create(f: &Fleet, namespace: &str, name: &str) -> (StatusCode, Value) {
    let body = create_body(namespace, name, 256);
    let (s, _, b) = call(&f.st, "POST", "/v1/machines", "api", Some(body)).await;
    (s, json(&b))
}

async fn vacate(f: &Fleet, namespace: &str, host: &str) -> (StatusCode, Value) {
    let (s, _, b) = call(
        &f.st,
        "POST",
        &format!("/v1/namespaces/{namespace}/vacate"),
        "api",
        Some(json!({ "host": host })),
    )
    .await;
    (s, json(&b))
}

async fn get(f: &Fleet, path: &str) -> (StatusCode, Value) {
    let (s, _, b) = call(&f.st, "GET", path, "api", None).await;
    (s, serde_json::from_str(&b).unwrap_or(Value::String(b)))
}

/// The host stops answering: a connection to it is refused, and a read of it has failed.
async fn cut(f: &Fleet, host: &str) {
    let url = refused_host().await;
    let mut reg = f.st.reg.lock().unwrap();
    reg.hosts.get_mut(host).unwrap().url = url;
    reg.mark_suspect(host, "forward");
}

/// The host answers again at `url`.
fn heal(f: &Fleet, host: &str, url: &str) {
    f.st.reg.lock().unwrap().hosts.get_mut(host).unwrap().url = url.into();
}

fn first(f: &Fleet, namespace: &str) -> Option<registry::FirstCreate> {
    f.st.reg
        .lock()
        .unwrap()
        .first_creates
        .get(namespace)
        .cloned()
}

fn tombstone(f: &Fleet, namespace: &str) -> Option<registry::Vacated> {
    f.st.reg.lock().unwrap().vacated.get(namespace).cloned()
}

fn registry_text(f: &Fleet) -> String {
    serde_json::to_string(&*f.st.reg.lock().unwrap()).unwrap()
}

/// `ns` created on `d1` of two daemons, then `d1` cut and vacated: the fleet and its daemons.
async fn vacated_world() -> (Fleet, Vec<Running>, String, String) {
    let (f, ds) = fleet_with_daemons(2).await;
    let (s, m) = create(&f, "ns", "web").await;
    assert_eq!(s, StatusCode::CREATED, "{m}");
    assert_eq!(pinned(&f.st, "ns").as_deref(), Some("d1"));
    let id = m["id"].as_str().unwrap().to_string();
    let url = ds[0].url.clone();
    cut(&f, "d1").await;
    let (s, b) = vacate(&f, "ns", "d1").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    (f, ds, id, url)
}

// The probe.

#[tokio::test]
async fn the_probe_marks_a_silent_host_and_clears_it_when_it_answers() {
    let (f, ds) = fleet_with_daemons(2).await;
    let live = ds[0].url.clone();
    heal(&f, "d1", &silent_host(false).await);
    probe_once(&f.st).await;
    eventually("d1 is a suspect", || suspect(&f, "d1")).await;
    assert!(!suspect(&f, "d2"));
    let (_, _, m) = call(&f.st, "GET", "/metrics", "api", None).await;
    for series in [
        r#"briqyard_fleet_host_probes_total{result="failed"} 1"#,
        r#"briqyard_fleet_host_probes_total{result="answered"} 1"#,
        r#"briqyard_fleet_host_suspect_transitions_total{to="suspect",cause="probe"} 1"#,
    ] {
        assert!(m.contains(series), "{series}\n{m}");
    }
    heal(&f, "d1", &live);
    probe_once(&f.st).await;
    eventually("d1 is cleared", || !suspect(&f, "d1")).await;
    let (_, _, m) = call(&f.st, "GET", "/metrics", "api", None).await;
    assert!(
        m.contains(r#"briqyard_fleet_host_suspect_transitions_total{to="clear",cause="probe"} 1"#),
        "{m}"
    );
}

/// One round of the probe, waited for.
async fn probe_once(st: &Arc<AppState>) {
    crate::vacate::probe_hosts(st);
    eventually("the probes are over", || {
        st.reg.lock().unwrap().probing.is_empty()
    })
    .await;
}

#[tokio::test]
async fn the_probe_is_bounded_by_the_suspect_read() {
    let mut c = config();
    c.placement.suspect_read_ms = 150;
    let f = fleet(c);
    two_hosts(&f);
    heal(&f, "h1", &silent_host(false).await);
    heal(&f, "h2", &silent_host(false).await);
    let started = std::time::Instant::now();
    crate::vacate::probe_hosts(&f.st);
    eventually("both are suspects", || {
        suspect(&f, "h1") && suspect(&f, "h2")
    })
    .await;
    assert!(
        started.elapsed() < Wait::from_millis(1500),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_host_whose_probe_is_in_flight_is_skipped() {
    let (f, ds) = fleet_with_daemons(2).await;
    f.st.reg.lock().unwrap().probing.insert("d1".into());
    ds[0].stub.calls.lock().unwrap().clear();
    crate::vacate::probe_hosts(&f.st);
    eventually("d2 is probed", || {
        f.st.reg.lock().unwrap().probes.get("answered") == Some(&1)
    })
    .await;
    assert!(ds[0].stub.calls.lock().unwrap().is_empty());
    assert!(f.st.reg.lock().unwrap().probing.contains("d1"));
}

/// A probe does not stand for the read of ADR 0169 at admission: a host that went silent just
/// after a probe tick is still found by the admission's own read of the host it lands on.
#[tokio::test]
async fn an_admission_after_a_probe_still_reads_the_host_it_lands_on() {
    let f = fleet(config());
    two_hosts(&f);
    at(&f, "h1", slow_host(Wait::from_millis(0)).await);
    at(&f, "h2", slow_host(Wait::from_millis(0)).await);
    probe_once(&f.st).await;
    assert!(!suspect(&f, "h1"));
    assert!(
        f.st.busy_reads.lock().unwrap().is_empty(),
        "the probe registers no read"
    );
    at(&f, "h1", silent_host(false).await);
    let (s, b) = admit(&f, "ns", "r1", both(&["bhs"])).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["host"], "h2", "{b}");
    assert!(suspect(&f, "h1"));
}

#[tokio::test]
async fn a_host_that_is_down_is_not_probed() {
    let (f, ds) = fleet_with_daemons(2).await;
    set_state(&f.st, "d1", "down");
    ds[0].stub.calls.lock().unwrap().clear();
    crate::vacate::probe_hosts(&f.st);
    eventually("d2 is read", || {
        f.st.reg.lock().unwrap().probes.get("answered") == Some(&1)
    })
    .await;
    assert!(ds[0].stub.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn probe_ms_zero_turns_the_probe_off() {
    let mut c = config();
    c.placement.probe_ms = 0;
    let f = fleet(c);
    tokio::time::timeout(Wait::from_secs(1), crate::vacate::run(f.st.clone()))
        .await
        .expect("returns at once");
}

#[tokio::test]
async fn the_probe_task_reads_every_host_each_period() {
    let d = start_daemon("d1", "tok-1").await;
    let mut c = config::Config {
        token: "api".into(),
        hosts: vec![config::StaticHost {
            id: "d1".into(),
            url: d.url.clone(),
            token: "tok-1".into(),
            region: "fsn".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    c.placement.probe_ms = 100;
    let f = fleet(c);
    poll_static_hosts_once(&f.st).await;
    d.stub.calls.lock().unwrap().clear();
    let task = tokio::spawn(crate::vacate::run(f.st.clone()));
    eventually("several reads", || {
        d.stub
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.as_str() == "GET /v1/status")
            .count()
            >= 3
    })
    .await;
    task.abort();
}

// The first-create record.

#[tokio::test]
async fn a_plain_first_create_leaves_a_record_with_the_machine_the_host_answered() {
    let (f, ds) = fleet_with_daemons(2).await;
    let (s, m) = create(&f, "ns", "web").await;
    assert_eq!(s, StatusCode::CREATED, "{m}");
    let record = first(&f, "ns").expect("a record");
    assert_eq!(record.host, "d1");
    assert_eq!(record.machine.as_deref(), m["id"].as_str());
    assert_eq!(
        record.version,
        f.st.reg.lock().unwrap().namespace_version("ns")
    );
    assert!(saved(&f.st).first_creates.contains_key("ns"), "saved");
    assert_eq!(ds[0].stub.machines.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_plain_first_create_and_its_delete_do_not_write_the_backup_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let recipient = crate::backup::keygen(&dir.path().join("backup.key")).unwrap();
    let (f, _ds) = fleet_in_regions_with(&["fsn"], |c| {
        c.backup = config::Backup {
            store: format!("file://{}", dir.path().join("store").display()),
            recipient,
            ..Default::default()
        };
    })
    .await;
    let backup = f.st.backup.as_ref().unwrap();
    assert!(backup.push(&f.st.reg).await.unwrap());
    for i in 0..3 {
        let namespace = format!("ns{i}");
        let (s, m) = create(&f, &namespace, "web").await;
        assert_eq!(s, StatusCode::CREATED, "{m}");
        assert!(first(&f, &namespace).is_some(), "a plain first create");
        assert!(!backup.push(&f.st.reg).await.unwrap(), "create {i}");
        let path = format!("/v1/machines/{}", m["id"].as_str().unwrap());
        let (s, _, b) = call(&f.st, "DELETE", &path, "api", None).await;
        assert!(s.is_success(), "{s} {b}");
        assert!(!backup.push(&f.st.reg).await.unwrap(), "delete {i}");
    }
}

#[tokio::test]
async fn a_second_create_a_gateway_a_quota_and_a_move_end_the_record() {
    let (f, _ds) = fleet_with_daemons(2).await;
    create(&f, "ns", "a").await;
    assert!(first(&f, "ns").is_some());
    create(&f, "ns", "b").await;
    assert!(first(&f, "ns").is_none(), "a later create");
    for (what, path, body) in [
        ("a gateway", "gateway", json!({"image": "i", "port": 1})),
        ("a quota", "quota", json!({})),
    ] {
        let ns = format!("g{}", what.len());
        create(&f, &ns, "a").await;
        assert!(first(&f, &ns).is_some());
        let (s, _, b) = call(
            &f.st,
            "PUT",
            &format!("/v1/namespaces/{ns}/{path}"),
            "api",
            Some(body),
        )
        .await;
        assert!(s.is_success() || s.is_client_error(), "{what}: {s} {b}");
        assert!(first(&f, &ns).is_none(), "{what} ends the record");
    }
    fill(&f, "d2");
    let (_, m) = create(&f, "src", "a").await;
    create(&f, "dst", "a").await;
    assert!(first(&f, "dst").is_some());
    let id = m["id"].as_str().unwrap();
    let (s, _, b) = call(
        &f.st,
        "POST",
        &format!("/v1/machines/{id}/move"),
        "api",
        Some(json!({"namespace": "dst"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(first(&f, "dst").is_none(), "a move ends the record");
}

#[tokio::test]
async fn creates_that_are_not_plain_leave_no_record() {
    let (f, _ds) = fleet_with_daemons(2).await;
    // A gateway policy, an admission, a namespace placed before, a fork source.
    let (s, _, b) = call(
        &f.st,
        "POST",
        "/v1/machines",
        "api",
        Some(super::gateway_policy::bound("bound")),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert!(first(&f, "bound").is_none(), "a gateway policy");
    let (s, b) = admit(&f, "adm", "r1", both(&["fsn"])).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, _, b) = create_under(&f, "adm", "fsn", "r1", 256).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert!(first(&f, "adm").is_none(), "an admission");
    let (s, _, _) = call(
        &f.st,
        "PUT",
        "/v1/namespaces/before/quota",
        "api",
        Some(json!({})),
    )
    .await;
    assert!(s.is_success());
    create(&f, "before", "a").await;
    assert!(first(&f, "before").is_none(), "a namespace placed before");
}

#[tokio::test]
async fn the_record_expires_after_the_window() {
    let (f, _ds) = fleet_with_daemons(2).await;
    create(&f, "ns", "a").await;
    let late = Utc::now() + chrono::Duration::seconds(601);
    f.st.reg.lock().unwrap().sweep(&f.st.policy, late);
    assert!(first(&f, "ns").is_none());
}

// The vacate.

#[tokio::test]
async fn a_vacated_namespace_loses_its_pin_its_index_and_its_record_and_is_placed_again() {
    let (f, ds, id, _) = vacated_world().await;
    assert!(pinned(&f.st, "ns").is_none());
    assert!(first(&f, "ns").is_none());
    assert!(!f.st.reg.lock().unwrap().machines.contains_key(&id));
    let t = tombstone(&f, "ns").unwrap();
    assert_eq!(
        (t.host.as_str(), t.machines.clone()),
        ("d1", vec![id.clone()])
    );
    let on_disk = saved(&f.st);
    assert!(!on_disk.namespaces.contains_key("ns"));
    assert_eq!(
        on_disk.vacated["ns"].machines,
        vec![id.clone()],
        "saved before the answer"
    );
    // The same namespace and name again, on the other host.
    let (s, m) = create(&f, "ns", "web").await;
    assert_eq!(s, StatusCode::CREATED, "{m}");
    assert_eq!(pinned(&f.st, "ns").as_deref(), Some("d2"));
    assert_eq!(m["host"], "d2");
    assert_eq!(ds[1].stub.machines.lock().unwrap().len(), 1);
    // A repeat of the call that crashed after its answer is answered the same, whatever the
    // namespace became since.
    let (s, b) = vacate(&f, "ns", "d1").await;
    assert_eq!(
        (s, b["vacated"].as_bool(), b["host"].as_str()),
        (StatusCode::OK, Some(true), Some("d1")),
        "{b}"
    );
    assert_eq!(
        pinned(&f.st, "ns").as_deref(),
        Some("d2"),
        "the repeat changes nothing"
    );
}

#[tokio::test]
async fn the_tombstone_survives_a_restart() {
    let (f, _ds, id, _) = vacated_world().await;
    let loaded = Registry::load(&f.st.state_path).unwrap();
    assert_eq!(loaded.vacated["ns"].host, "d1");
    assert_eq!(loaded.vacated["ns"].machines, vec![id]);
    assert!(loaded.vacated_on("ns", "d1"));
    assert!(!loaded.namespaces.contains_key("ns"));
}

#[tokio::test]
async fn vacate_refuses_a_host_that_is_not_a_suspect() {
    let (f, _ds) = fleet_with_daemons(2).await;
    create(&f, "ns", "a").await;
    let url = refused_host().await;
    heal(&f, "d1", &url);
    let before = registry_text(&f);
    let (s, b) = vacate(&f, "ns", "d1").await;
    assert_eq!(
        (s, b["code"].as_str()),
        (StatusCode::CONFLICT, Some("host_reachable")),
        "{b}"
    );
    assert_eq!(registry_text(&f), before, "nothing changed");
}

#[tokio::test]
async fn vacate_refuses_a_suspect_that_accepts_a_new_connection() {
    let (f, _ds) = fleet_with_daemons(2).await;
    create(&f, "ns", "a").await;
    f.st.reg.lock().unwrap().mark_suspect("d1", "forward");
    let before = registry_text(&f);
    let (s, b) = vacate(&f, "ns", "d1").await;
    assert_eq!(
        (s, b["code"].as_str()),
        (StatusCode::CONFLICT, Some("host_reachable")),
        "{b}"
    );
    assert_eq!(registry_text(&f), before);
}

#[tokio::test]
async fn a_host_that_accepts_and_stays_silent_is_reachable_and_a_name_that_does_not_resolve_proves_nothing(
) {
    // Accepting is a connection: the host is reachable even when it answers nothing.
    let (f, _ds) = fleet_with_daemons(2).await;
    create(&f, "ns", "a").await;
    heal(&f, "d1", &silent_host(false).await);
    f.st.reg.lock().unwrap().mark_suspect("d1", "read");
    let (s, b) = vacate(&f, "ns", "d1").await;
    assert_eq!(
        (s, b["code"].as_str()),
        (StatusCode::CONFLICT, Some("host_reachable")),
        "{b}"
    );
    let name = crate::vacate::unreachable_by_connect(
        "http://no-such-host.invalid:7420",
        Wait::from_millis(300),
    )
    .await;
    assert!(
        name.is_err(),
        "a name that does not resolve proves nothing: {name:?}"
    );
}

#[tokio::test]
async fn vacate_refuses_what_is_not_a_plain_first_create_on_that_host() {
    let (f, _ds) = fleet_with_daemons(2).await;
    for ns in ["other", "twice", "gated", "old", "touched"] {
        create(&f, ns, "a").await;
    }
    create(&f, "twice", "b").await;
    let (_, _, _) = call(
        &f.st,
        "PUT",
        "/v1/namespaces/touched/quota",
        "api",
        Some(json!({})),
    )
    .await;
    f.st.reg
        .lock()
        .unwrap()
        .first_creates
        .get_mut("old")
        .unwrap()
        .at = Utc::now() - chrono::Duration::seconds(601);
    cut(&f, "d1").await;
    cut(&f, "d2").await;
    for (ns, host, why) in [
        ("nobody", "d1", "unknown namespace"),
        ("other", "d2", "another host"),
        ("twice", "d1", "a second create"),
        ("old", "d1", "past the window"),
        ("touched", "d1", "a quota after the create"),
        ("other", "nope", "unknown host"),
    ] {
        let before = registry_text(&f);
        let (s, b) = vacate(&f, ns, host).await;
        assert_eq!(
            (s, b["code"].as_str()),
            (StatusCode::CONFLICT, Some("not_vacatable")),
            "{why}: {b}"
        );
        assert_eq!(registry_text(&f), before, "{why}");
    }
}

#[tokio::test]
async fn vacate_refuses_while_the_create_is_in_flight() {
    let (f, ds) = fleet_with_daemons(2).await;
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    *ds[0].stub.create_gate.lock().unwrap() = Some((started.clone(), release.clone()));
    let st = f.st.clone();
    let pending = tokio::spawn(async move {
        call(
            &st,
            "POST",
            "/v1/machines",
            "api",
            Some(create_body("ns", "a", 256)),
        )
        .await
    });
    tokio::time::timeout(Wait::from_secs(5), started.notified())
        .await
        .unwrap();
    cut(&f, "d1").await;
    let (s, b) = vacate(&f, "ns", "d1").await;
    assert_eq!(
        (s, b["code"].as_str()),
        (StatusCode::CONFLICT, Some("not_vacatable")),
        "{b}"
    );
    release.notify_one();
    let (s, _, _) = pending.await.unwrap();
    assert_eq!(s, StatusCode::CREATED);
}

#[tokio::test]
async fn vacate_refuses_a_namespace_vacated_from_another_host() {
    let (f, _ds, _id, _) = vacated_world().await;
    let (s, _) = create(&f, "ns", "web").await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(pinned(&f.st, "ns").as_deref(), Some("d2"));
    cut(&f, "d2").await;
    let before = registry_text(&f);
    let (s, b) = vacate(&f, "ns", "d2").await;
    assert_eq!(
        (s, b["code"].as_str()),
        (StatusCode::CONFLICT, Some("vacated_elsewhere")),
        "{b}"
    );
    assert_eq!(registry_text(&f), before);
}

#[tokio::test]
async fn a_failed_first_create_that_unpinned_its_namespace_cannot_be_vacated() {
    let (f, _ds) = fleet_with_daemons(1).await;
    fill(&f, "d1");
    let (s, _) = create(&f, "ns", "a").await;
    assert_ne!(s, StatusCode::CREATED);
    assert!(first(&f, "ns").is_none());
}

// The tombstone, path by path. `d1` was vacated and then answers again: nothing may put the
// namespace back on it.

async fn healed_world() -> (Fleet, Vec<Running>, String) {
    let (f, ds, id, url) = vacated_world().await;
    heal(&f, "d1", &url);
    f.st.reg.lock().unwrap().mark_heard("d1", "probe");
    (f, ds, id)
}

#[tokio::test]
async fn placement_never_picks_the_vacated_host() {
    let (f, _ds, _) = healed_world().await;
    // d1 is the emptier host and would be picked.
    let (s, m) = create(&f, "ns", "again").await;
    assert_eq!(s, StatusCode::CREATED, "{m}");
    assert_eq!(m["host"], "d2");
    // Other namespaces still go there.
    let (_, m) = create(&f, "elsewhere", "a").await;
    assert_eq!(m["host"], "d1");
}

#[tokio::test]
async fn with_no_other_host_with_room_the_create_fails_as_before() {
    let (f, _ds, _) = healed_world().await;
    fill(&f, "d2");
    let (s, m) = create(&f, "ns", "again").await;
    assert_eq!(
        (s, m["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("capacity")),
        "{m}"
    );
    assert!(pinned(&f.st, "ns").is_none());
}

#[tokio::test]
async fn gateway_and_quota_placement_never_pick_the_vacated_host() {
    let (f, _ds, _) = healed_world().await;
    fill(&f, "d2");
    for (path, body) in [
        ("gateway", json!({"image": "i", "port": 1})),
        ("quota", json!({})),
    ] {
        let (s, _, b) = call(
            &f.st,
            "PUT",
            &format!("/v1/namespaces/ns/{path}"),
            "api",
            Some(body),
        )
        .await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{path}: {b}");
        assert!(pinned(&f.st, "ns").is_none(), "{path}");
    }
}

#[tokio::test]
async fn a_move_into_the_vacated_namespace_on_that_host_is_refused() {
    let (f, _ds, _) = healed_world().await;
    let (_, m) = create(&f, "other", "a").await;
    assert_eq!(m["host"], "d1");
    let id = m["id"].as_str().unwrap();
    let (s, _, b) = call(
        &f.st,
        "POST",
        &format!("/v1/machines/{id}/move"),
        "api",
        Some(json!({"namespace": "ns"})),
    )
    .await;
    assert_eq!(
        (s, json(&b)["code"].as_str().map(str::to_string)),
        (StatusCode::CONFLICT, Some("vacated".into())),
        "{b}"
    );
    assert!(pinned(&f.st, "ns").is_none());
}

#[tokio::test]
async fn a_seed_admission_on_the_vacated_host_is_refused() {
    let (f, ds, _) = healed_world().await;
    super::placement_admission::seed_on(&f, &ds[0], "m_seed");
    let seed = json!({"region": "fsn", "size": {"vcpus": 1, "memory_mb": 256},
        "sandbox_seed": {"machine_id": "m_seed", "snapshot": "s_one", "generation": "g_one"}});
    let (s, _, text) = call(
        &f.st,
        "PUT",
        "/v1/namespaces/ns/sandbox-admissions/req_one",
        "api",
        Some(seed.clone()),
    )
    .await;
    assert_eq!(
        (s, json(&text)["code"].as_str().map(str::to_string)),
        (StatusCode::CONFLICT, Some("vacated".into())),
        "{text}"
    );
    assert!(pinned(&f.st, "ns").is_none());
    let (s, _, text) = call(
        &f.st,
        "PUT",
        "/v1/namespaces/fresh/sandbox-admissions/req_two",
        "api",
        Some(seed),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::OK,
        "another namespace is seeded there: {text}"
    );
}

#[tokio::test]
async fn a_placement_admission_walks_past_the_vacated_host() {
    let (f, _ds, _) = healed_world().await;
    let (s, b) = admit(&f, "ns", "r1", both(&["fsn"])).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["host"], "d2", "{b}");
    fill(&f, "d2");
    let (s, b) = admit(&f, "ns", "r2", both(&["fsn"])).await;
    assert_ne!(s, StatusCode::OK, "no other host has room: {b}");
}

#[test]
fn a_pin_to_the_vacated_host_is_refused_by_the_registry_itself() {
    let mut reg = Registry::default();
    reg.vacated.insert(
        "ns".into(),
        registry::Vacated {
            host: "h1".into(),
            at: Utc::now(),
            machines: vec![],
            reclaimed_at: None,
        },
    );
    reg.pin("ns", "h1");
    assert!(reg.namespaces.is_empty());
    reg.pin("ns", "h2");
    assert_eq!(reg.namespaces.get("ns").map(String::as_str), Some("h2"));
}

#[tokio::test]
async fn a_report_from_the_vacated_host_neither_pins_nor_ends_the_tombstone_early() {
    let (f, _ds, _) = healed_world().await;
    let report = |namespaces: &[&str], at: chrono::DateTime<Utc>| {
        let mut reg = f.st.reg.lock().unwrap();
        let mut h = reg.hosts["d1"].clone();
        h.namespaces = namespaces.iter().map(|n| n.to_string()).collect();
        reg.heartbeat(h, at);
    };
    let made = tombstone(&f, "ns").unwrap().at;
    report(&["ns", "kept"], Utc::now());
    assert!(pinned(&f.st, "ns").is_none(), "not pinned again");
    assert_eq!(
        pinned(&f.st, "kept").as_deref(),
        Some("d1"),
        "its other namespaces are"
    );
    // Not cleaned yet: a report that omits it does not end the tombstone.
    report(&["kept"], made + chrono::Duration::seconds(2000));
    assert!(tombstone(&f, "ns").is_some());
    let done = made + chrono::Duration::seconds(1);
    f.st.reg.lock().unwrap().reclaimed("ns", "d1", made, done);
    // A report from before the clean, or one soon after it, does not end it.
    report(&["kept"], done - chrono::Duration::milliseconds(500));
    assert!(
        tombstone(&f, "ns").is_some(),
        "a report from before the clean"
    );
    report(&["kept"], made + chrono::Duration::seconds(899));
    assert!(
        tombstone(&f, "ns").is_some(),
        "the tombstone stands for a forward's time"
    );
    report(&["kept"], made + chrono::Duration::seconds(901));
    assert!(tombstone(&f, "ns").is_none());
}

#[tokio::test]
async fn a_namespace_listed_again_after_the_clean_is_cleaned_again() {
    let (f, ds, _id, url) = vacated_world().await;
    heal(&f, "d1", &url);

    probe_once(&f.st).await;
    eventually("cleaned", || {
        tombstone(&f, "ns").is_some_and(|t| t.reclaimed_at.is_some())
    })
    .await;
    assert!(ds[0].stub.machines.lock().unwrap().is_empty());
    // A create that reached the host late.
    let late = ds[0].stub.add("ns", "late", 128);
    tokio::time::sleep(Wait::from_millis(5)).await;
    {
        let mut reg = f.st.reg.lock().unwrap();
        let mut h = reg.hosts["d1"].clone();
        h.namespaces = vec!["ns".into()];
        reg.heartbeat(h, Utc::now());
        assert!(reg.vacated["ns"].reclaimed_at.is_none(), "owed again");
        assert!(!reg.namespaces.contains_key("ns"), "and still not pinned");
        assert_eq!(reg.unreclaimed("d1"), vec!["ns".to_string()]);
        reg.reclaim_started.clear();
    }
    probe_once(&f.st).await;
    eventually("cleaned again", || {
        tombstone(&f, "ns").is_some_and(|t| t.reclaimed_at.is_some())
    })
    .await;
    assert!(ds[0]
        .stub
        .machines
        .lock()
        .unwrap()
        .iter()
        .all(|m| m.id != late.id));
}

#[tokio::test]
async fn forgetting_the_host_drops_its_tombstones() {
    let (f, _ds, _) = healed_world().await;
    f.st.reg.lock().unwrap().forget("d1");
    assert!(tombstone(&f, "ns").is_none());
}

#[tokio::test]
async fn what_a_returned_host_still_holds_of_the_namespace_is_not_learned_listed_or_asked() {
    let (f, ds, id) = healed_world().await;
    let stray = ds[0].stub.add("ns", "stray", 128);
    let kept = ds[0].stub.add("other", "kept", 128);
    let ep = ds[0].stub.add_endpoint(&id);
    ds[0].stub.log(1, "ns", "started");
    ds[0].stub.log(2, "other", "started");
    // Index re-learning: asked by id, the host's answer is not taken.
    let (s, b) = get(&f, &format!("/v1/machines/{}", stray.id)).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{b}");
    assert!(!f.st.reg.lock().unwrap().machines.contains_key(&stray.id));
    let (s, b) = get(&f, &format!("/v1/endpoints/{}", ep.id)).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{b}");
    // Fan-out lists leave the entries out and still learn the others.
    let (_, all) = get(&f, "/v1/machines").await;
    let ids: Vec<&str> = all
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![kept.id.as_str()], "{all}");
    assert!(!f.st.reg.lock().unwrap().machines.contains_key(&stray.id));
    let (_, eps) = get(&f, "/v1/endpoints").await;
    assert!(eps.as_array().unwrap().is_empty(), "{eps}");
    let (_, top) = get(&f, "/v1/top").await;
    let names: Vec<&str> = top
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["kept"], "{top}");
    let (_, events) = get(&f, "/v1/events").await;
    let namespaces: Vec<&str> = events["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["namespace"].as_str().unwrap())
        .collect();
    assert_eq!(namespaces, vec!["other"], "{events}");
    // A namespace-scoped read never asks the host.
    ds[0].stub.calls.lock().unwrap().clear();
    for path in [
        "/v1/machines?namespace=ns",
        "/v1/top?namespace=ns",
        "/v1/backups?namespace=ns",
        "/v1/usage?from=2026-10-20T00:00:00Z&namespace=ns",
    ] {
        let (s, b) = get(&f, path).await;
        assert!(s.is_success(), "{path}: {b}");
    }
    let (s, b) = get(&f, "/v1/events?namespace=ns").await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{b}");
    let (s, b) = get(&f, "/v1/events?namespace=ns&host=d1").await;
    assert_eq!(
        (s, b["code"].as_str()),
        (StatusCode::GONE, Some("vacated")),
        "{b}"
    );
    let asked: Vec<String> = ds[0].stub.calls.lock().unwrap().clone();
    assert!(
        !asked.iter().any(|c| c.contains("namespace=ns")),
        "d1 was asked about ns: {asked:?}"
    );
}

#[tokio::test]
async fn backups_and_usage_of_the_vacated_namespace_are_left_out() {
    // The stub's backup and usage rows are of namespace t1.
    let (f, ds) = fleet_with_daemons(2).await;
    create(&f, "t1", "a").await;
    cut(&f, "d1").await;
    let (s, b) = vacate(&f, "t1", "d1").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let url = ds[0].url.clone();
    heal(&f, "d1", &url);
    let (_, backups) = get(&f, "/v1/backups").await;
    let hosts: Vec<&str> = backups
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["machine_id"].as_str().unwrap())
        .collect();
    assert_eq!(hosts, vec!["m_d2"], "{backups}");
    let (_, usage) = get(&f, "/v1/usage?from=2026-10-20T00:00:00Z").await;
    let hosts: Vec<&str> = usage
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["host"].as_str().unwrap())
        .collect();
    assert_eq!(hosts, vec!["d2"], "{usage}");
}

#[tokio::test]
async fn a_vacated_machine_id_answers_410_never_404() {
    let (f, _ds, id) = healed_world().await;
    for (method, path) in [
        ("GET", format!("/v1/machines/{id}")),
        ("DELETE", format!("/v1/machines/{id}")),
        ("POST", format!("/v1/machines/{id}/wait")),
        ("GET", format!("/v1/machines/{id}/backups")),
    ] {
        let (s, _, b) = call(&f.st, method, &path, "api", None).await;
        assert_eq!(
            (s, json(&b)["code"].as_str().map(str::to_string)),
            (StatusCode::GONE, Some("vacated".into())),
            "{method} {path}: {b}"
        );
    }
    let (s, _) = get(&f, "/v1/machines/m_000000000000").await;
    assert_eq!(s, StatusCode::NOT_FOUND, "an unknown id is still a 404");
}

// The reclaim.

#[tokio::test]
async fn a_probe_answer_cleans_the_returned_host_and_a_later_report_ends_the_tombstone() {
    let (f, ds, id, url) = vacated_world().await;
    let stray = ds[0].stub.add("ns", "stray", 128);
    let other = ds[0].stub.add("other", "kept", 128);
    // Still cut: nothing is asked of the host.
    ds[0].stub.calls.lock().unwrap().clear();
    crate::vacate::probe_hosts(&f.st);
    eventually("the probe failed", || {
        f.st.reg.lock().unwrap().probes.get("failed") == Some(&1)
    })
    .await;
    assert!(ds[0].stub.calls.lock().unwrap().is_empty());
    heal(&f, "d1", &url);
    probe_once(&f.st).await;
    eventually("the host is cleaned", || {
        tombstone(&f, "ns").is_some_and(|t| t.reclaimed_at.is_some())
    })
    .await;
    let calls = ds[0].stub.calls.lock().unwrap().clone();
    for want in [
        "GET /v1/machines?namespace=ns".to_string(),
        format!("DELETE /v1/machines/{id}"),
        format!("DELETE /v1/machines/{}", stray.id),
        "DELETE /v1/namespaces/ns".to_string(),
    ] {
        assert!(calls.contains(&want), "{want} in {calls:?}");
    }
    let held: Vec<String> = ds[0]
        .stub
        .machines
        .lock()
        .unwrap()
        .iter()
        .map(|m| m.id.clone())
        .collect();
    assert_eq!(
        held,
        vec![other.id.clone()],
        "only the other namespace's machine is left"
    );
    assert!(saved(&f.st).vacated["ns"].reclaimed_at.is_some());
    // The host reports without the namespace, after the clean.
    tokio::time::sleep(Wait::from_millis(5)).await;
    let mut reg = f.st.reg.lock().unwrap();
    let mut h = reg.hosts["d1"].clone();
    h.namespaces = vec!["other".into()];
    let made = reg.vacated["ns"].at;
    reg.heartbeat(h.clone(), Utc::now());
    assert!(!reg.vacated.is_empty(), "a forward's time has not passed");
    reg.heartbeat(h, made + chrono::Duration::seconds(901));
    assert!(reg.vacated.is_empty());
}

#[tokio::test]
async fn a_clean_that_fails_is_tried_again_and_the_tombstone_stands() {
    let (f, ds, _id, url) = vacated_world().await;
    *ds[0].stub.list_answer.lock().unwrap() =
        Some((StatusCode::INTERNAL_SERVER_ERROR, "{}".into()));
    heal(&f, "d1", &url);
    probe_once(&f.st).await;
    tokio::time::sleep(Wait::from_millis(200)).await;
    assert!(tombstone(&f, "ns").unwrap().reclaimed_at.is_none());
    *ds[0].stub.list_answer.lock().unwrap() = None;
    // Not again within the pause.
    f.st.reg.lock().unwrap().reclaim_started.clear();
    probe_once(&f.st).await;
    eventually("cleaned", || {
        tombstone(&f, "ns").is_some_and(|t| t.reclaimed_at.is_some())
    })
    .await;
}

// What a client sees.

#[tokio::test]
async fn the_status_advertises_the_capability() {
    let f = fleet(config());
    let (_, b) = get(&f, "/v1/status").await;
    assert_eq!(b["namespace_vacate_v1"], true, "{b}");
}

#[tokio::test]
async fn an_unreachable_host_is_named_in_its_answer() {
    let (f, _ds) = fleet_with_daemons(2).await;
    let (_, m) = create(&f, "ns", "a").await;
    let id = m["id"].as_str().unwrap();
    cut(&f, "d1").await;
    let (s, b) = get(&f, &format!("/v1/machines/{id}")).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{b}");
    assert_eq!(
        (b["code"].as_str(), b["host"].as_str()),
        (Some("host_unreachable"), Some("d1")),
        "{b}"
    );
    set_state(&f.st, "d1", "down");
    let (s, b) = get(&f, &format!("/v1/machines/{id}")).await;
    assert_eq!(
        (s, b["code"].as_str(), b["host"].as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("host_down"),
            Some("d1")
        ),
        "{b}"
    );
}

#[tokio::test]
async fn vacate_needs_the_api_token_and_a_valid_body() {
    let (f, _ds) = fleet_with_daemons(1).await;
    let (s, _, _) = call(
        &f.st,
        "POST",
        "/v1/namespaces/ns/vacate",
        "",
        Some(json!({"host": "d1"})),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = call(
        &f.st,
        "POST",
        "/v1/namespaces/ns/vacate",
        "api",
        Some(json!({})),
    )
    .await;
    assert!(s.is_client_error());
    let (s, _, b) = call(
        &f.st,
        "POST",
        "/v1/namespaces/Bad%20Name/vacate",
        "api",
        Some(json!({"host": "d1"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
}

// What review found.

fn ready<I: Iterator<Item = std::net::SocketAddr>>(
    addresses: I,
) -> std::future::Ready<std::io::Result<I>> {
    std::future::ready(Ok(addresses))
}

#[tokio::test]
async fn a_name_that_does_not_resolve_in_time_proves_nothing() {
    let never = std::future::pending::<std::io::Result<std::vec::IntoIter<std::net::SocketAddr>>>();
    let proof = crate::vacate::unreachable_at(never, Wait::from_millis(100)).await;
    assert!(proof.is_err(), "{proof:?}");
    let failed = std::future::ready(Err::<std::vec::IntoIter<std::net::SocketAddr>, _>(
        std::io::Error::other("no such name"),
    ));
    assert!(
        crate::vacate::unreachable_at(failed, Wait::from_millis(100))
            .await
            .is_err()
    );
    let none = ready(Vec::new().into_iter());
    assert!(crate::vacate::unreachable_at(none, Wait::from_millis(100))
        .await
        .is_err());
}

#[tokio::test]
async fn every_address_of_the_name_must_refuse() {
    let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live = live.local_addr().unwrap();
    let dead = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let one =
        crate::vacate::unreachable_at(ready(vec![dead].into_iter()), Wait::from_millis(500)).await;
    assert!(one.is_ok(), "{one:?}");
    for order in [vec![dead, live], vec![live, dead]] {
        let proof =
            crate::vacate::unreachable_at(ready(order.into_iter()), Wait::from_millis(500)).await;
        assert!(
            proof.is_err(),
            "one address that answers is a host that is there: {proof:?}"
        );
    }
}

#[tokio::test]
async fn a_repeat_of_a_vacate_whose_save_failed_saves_before_it_answers() {
    let (f, _ds) = fleet_with_daemons(2).await;
    create(&f, "ns", "web").await;
    cut(&f, "d1").await;
    // The registry file cannot be replaced: a directory with something in it stands there.
    let path = f.st.state_path.clone();
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir_all(path.join("blocked")).unwrap();
    let (s, b) = vacate(&f, "ns", "d1").await;
    assert_eq!(
        (s, b["code"].as_str()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("registry")),
        "{b}"
    );
    assert!(tombstone(&f, "ns").is_some(), "made in memory");
    std::fs::remove_dir_all(&path).unwrap();
    let (s, b) = vacate(&f, "ns", "d1").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(
        saved(&f.st).vacated.contains_key("ns"),
        "on disk before the answer"
    );
}

#[test]
fn a_clean_runs_one_at_a_time_per_namespace() {
    let mut reg = Registry::default();
    let at = Utc::now();
    reg.vacated.insert(
        "ns".into(),
        registry::Vacated {
            host: "h1".into(),
            at,
            machines: vec![],
            reclaimed_at: None,
        },
    );
    let pause = Wait::from_secs(10);
    assert_eq!(reg.start_reclaim("ns", pause), Some(at));
    assert_eq!(reg.start_reclaim("ns", pause), None, "one is running");
    assert_eq!(
        reg.start_reclaim("ns", Wait::ZERO),
        None,
        "however long it runs"
    );
    reg.end_reclaim("ns");
    assert_eq!(
        reg.start_reclaim("ns", pause),
        None,
        "not again within the pause"
    );
    reg.reclaim_started.clear();
    assert_eq!(reg.start_reclaim("ns", pause), Some(at));
    assert_eq!(
        reg.start_reclaim("other", pause),
        None,
        "no tombstone, no clean"
    );
}

#[tokio::test]
async fn a_clean_whose_tombstone_is_gone_or_new_deletes_nothing() {
    let (f, ds, _id, url) = vacated_world().await;
    heal(&f, "d1", &url);
    let host = f.st.reg.lock().unwrap().hosts["d1"].clone();
    let generation = tombstone(&f, "ns").unwrap().at;
    // The tombstone ended and the namespace was placed on the host again.
    let kept = ds[0].stub.add("ns", "new", 128);
    ds[0].stub.calls.lock().unwrap().clear();
    f.st.reg.lock().unwrap().vacated.clear();
    let gone = crate::vacate::clean(&f.st, &host, "ns", generation).await;
    assert!(gone.is_err(), "{gone:?}");
    // A tombstone of a later vacate is not the one this clean was started for.
    f.st.reg.lock().unwrap().vacated.insert(
        "ns".into(),
        registry::Vacated {
            host: "d1".into(),
            at: generation + chrono::Duration::seconds(1),
            machines: vec![],
            reclaimed_at: None,
        },
    );
    let newer = crate::vacate::clean(&f.st, &host, "ns", generation).await;
    assert!(newer.is_err(), "{newer:?}");
    let calls = ds[0].stub.calls.lock().unwrap().clone();
    assert!(!calls.iter().any(|c| c.starts_with("DELETE")), "{calls:?}");
    assert!(ds[0]
        .stub
        .machines
        .lock()
        .unwrap()
        .iter()
        .any(|m| m.id == kept.id));
}

#[tokio::test]
async fn forgetting_the_host_fences_a_clean_in_flight() {
    let (f, ds, _id, url) = vacated_world().await;
    heal(&f, "d1", &url);
    let host = f.st.reg.lock().unwrap().hosts["d1"].clone();
    let generation = tombstone(&f, "ns").unwrap().at;
    f.st.reg.lock().unwrap().forget("d1");
    ds[0].stub.calls.lock().unwrap().clear();
    assert!(crate::vacate::clean(&f.st, &host, "ns", generation)
        .await
        .is_err());
    assert!(!ds[0]
        .stub
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|c| c.starts_with("DELETE")));
}

#[tokio::test]
async fn host_scoped_events_and_egress_signals_leave_out_the_vacated_namespace() {
    let (f, ds, id) = healed_world().await;
    ds[0].stub.log(1, "ns", "started");
    ds[0].stub.log(2, "other", "started");
    let signal = |namespace: &str| api::RaisedEgressSignal {
        machine_id: if namespace == "ns" {
            id.clone()
        } else {
            "m_other".into()
        },
        namespace: namespace.into(),
        signal: "volume".into(),
        raised_seq: 1,
        raised_at: Utc::now(),
        data: json!({}),
    };
    ds[0]
        .stub
        .raised
        .lock()
        .unwrap()
        .extend([signal("ns"), signal("other")]);
    let (s, page) = get(&f, "/v1/events?host=d1").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let names: Vec<&str> = page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["namespace"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["other"], "{page}");
    let (s, page) = get(&f, "/v1/egress-signals?host=d1").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let names: Vec<&str> = page["raised"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["namespace"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["other"], "{page}");
    // A stream cannot be filtered.
    let (s, b) = get(&f, "/v1/events?host=d1&watch=true").await;
    assert_eq!(
        (s, b["code"].as_str()),
        (StatusCode::CONFLICT, Some("vacated")),
        "{b}"
    );
    // The other host is read as before.
    let (s, _) = get(&f, "/v1/events?host=d2").await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn a_machine_answered_after_its_namespace_was_vacated_is_not_indexed_to_the_host() {
    let (f, ds) = fleet_with_daemons(2).await;
    let st = f.st.clone();
    *ds[0].stub.on_create.lock().unwrap() = Some(Box::new(move || {
        st.reg.lock().unwrap().vacate("ns", "d1", Utc::now());
    }));
    let (s, m) = create(&f, "ns", "web").await;
    assert_eq!(s, StatusCode::CREATED, "{m}");
    let id = m["id"].as_str().unwrap();
    let reg = f.st.reg.lock().unwrap();
    assert!(
        !reg.machines.contains_key(id),
        "never indexed to the host again"
    );
    assert!(
        reg.vacated["ns"].machines.iter().any(|m| m == id),
        "the tombstone names it"
    );
    drop(reg);
    let (s, b) = get(&f, &format!("/v1/machines/{id}")).await;
    assert_eq!(
        (s, b["code"].as_str()),
        (StatusCode::GONE, Some("vacated")),
        "{b}"
    );
}

#[tokio::test]
async fn a_create_with_published_ports_is_not_a_plain_first_create() {
    let (f, _ds) = fleet_with_daemons(2).await;
    let mut body = create_body("ns", "web", 256);
    body["ports"] = json!([80]);
    let (s, _, b) = call(&f.st, "POST", "/v1/machines", "api", Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert!(first(&f, "ns").is_none());
}
