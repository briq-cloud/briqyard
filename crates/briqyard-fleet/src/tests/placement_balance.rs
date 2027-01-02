//! Placement by memory and CPU (`placement.balance_cpu`, ADR 0216).

use super::placement_admission::{admit, body, both, consumer, create_under};
use super::*;
use crate::registry::{choose, Choice, HostRec, Ranked};
use chrono::{DateTime, Duration, Utc};
use serde_json::json;

const CAP: u32 = 100_000;

fn cpu(threads: u32, busy_millis: u32) -> Option<api::HostCpu> {
    Some(api::HostCpu {
        threads,
        busy_millis,
        max_mhz: None,
    })
}

fn host(id: &str, used: u32, cpu: Option<api::HostCpu>) -> HostRec {
    let mut h = HostRec {
        id: id.into(),
        url: format!("http://{id}:7420"),
        last_seen: Utc::now(),
        cpu,
        ..Default::default()
    };
    h.capacity = api::Capacity {
        memory_mb: CAP,
        vcpus: 32,
        cpu_millis: Some(64_000),
    };
    h.used.memory_mb = used;
    h.used.cpu_millis = Some(0);
    h
}

fn registry(hosts: impl IntoIterator<Item = HostRec>) -> Registry {
    let mut reg = Registry::default();
    for h in hosts {
        reg.heartbeat(h, Utc::now());
    }
    reg
}

fn balanced() -> Policy {
    Policy {
        balance_cpu: true,
        ..Default::default()
    }
}

/// The host a new namespace asking 1000 MB and `cpu_millis` takes.
fn place(reg: &mut Registry, cpu_millis: u32, policy: &Policy) -> String {
    let namespace = format!("ns{}", reg.namespaces.len());
    reg.place(&namespace, "", 1000, 0, cpu_millis, policy)
        .unwrap()
}

/// The same, holding the machine on the host as a create does.
fn create(reg: &mut Registry, cpu_millis: u32, policy: &Policy) -> (String, u64) {
    let host = place(reg, cpu_millis, policy);
    let hold = reg.hold(&host, 1000, 0, cpu_millis);
    (host, hold)
}

fn ranked(hosts: &[HostRec], seeded: &str, spill: Option<u32>) -> (String, Option<Ranked>) {
    let candidates: Vec<&HostRec> = hosts.iter().collect();
    let choice = Choice {
        second_choice: &[],
        balance_cpu: true,
        all_default: true,
        spill,
        cpu_millis: 1000,
    };
    let (best, ranked) = choose(
        &candidates,
        &choice,
        |h| h.id == seeded,
        |_| 1000,
        Utc::now(),
    )
    .unwrap();
    (best.id.clone(), ranked)
}

fn placed_millis(reg: &Registry, host: &str, at: DateTime<Utc>) -> u64 {
    reg.hosts[host].just_placed_millis(at)
}

#[test]
fn off_the_cpu_figures_change_nothing() {
    let mut reg = registry([
        host("a", 10_000, cpu(8, 8000)),
        host("b", 50_000, cpu(64, 0)),
    ]);
    assert_eq!(place(&mut reg, 1000, &Policy::default()), "a");
    assert_eq!(place(&mut reg, 1000, &balanced()), "b");
}

#[test]
fn the_wider_host_takes_new_work_until_memory_says_otherwise() {
    let narrow = || host("narrow", 0, cpu(8, 6000));
    let mut reg = registry([narrow(), host("wide", 0, cpu(16, 6000))]);
    assert_eq!(place(&mut reg, 1000, &balanced()), "wide");
    assert_eq!(
        place(&mut reg, 1000, &Policy::default()),
        "narrow",
        "the id"
    );
    let mut reg = registry([narrow(), host("wide", 90_000, cpu(16, 6000))]);
    assert_eq!(place(&mut reg, 1000, &balanced()), "narrow");
}

#[test]
fn room_is_free_memory_not_the_share_of_the_host() {
    // The small host has the larger share free, the large one more memory free.
    let large = |busy_millis| {
        let mut h = host("large", CAP, cpu(16, busy_millis));
        h.capacity.memory_mb = 2 * CAP;
        h
    };
    let small = || host("small", 30_000, cpu(16, 0));
    let mut reg = registry([large(0), small()]);
    assert_eq!(place(&mut reg, 1000, &Policy::default()), "small");
    assert_eq!(place(&mut reg, 1000, &balanced()), "large");
    // Short of CPU, the large host loses it.
    let mut reg = registry([large(12_000), small()]);
    assert_eq!(place(&mut reg, 1000, &balanced()), "small");
}

#[test]
fn idle_cpu_does_not_make_up_for_short_memory() {
    let mut reg = registry([
        host("short", 80_000, cpu(16, 0)),
        host("roomy", 20_000, cpu(16, 8000)),
    ]);
    assert_eq!(place(&mut reg, 1000, &balanced()), "roomy");
}

#[test]
fn a_burst_spreads_on_the_cpu_of_what_was_just_placed() {
    let mut reg = registry([host("a", 0, cpu(8, 0)), host("b", 30_000, cpu(8, 0))]);
    let picks: Vec<String> = (0..2)
        .map(|_| create(&mut reg, 2000, &balanced()).0)
        .collect();
    assert_eq!(picks, ["a", "a"]);
    // The host's report lists the two creates and its busy figure does not show them yet.
    for hold in reg.hosts["a"]
        .just_placed
        .keys()
        .copied()
        .collect::<Vec<_>>()
    {
        reg.made("a", hold, Utc::now());
    }
    reg.heartbeat(
        host("a", 2000, cpu(8, 0)),
        Utc::now() + Duration::seconds(1),
    );
    assert!(reg.hosts["a"].holds.is_empty());
    assert_eq!(placed_millis(&reg, "a", Utc::now()), 4000);
    assert_eq!(create(&mut reg, 2000, &balanced()).0, "b");
}

#[test]
fn a_create_that_did_not_happen_gives_its_cpu_back() {
    let mut reg = registry([host("a", 0, cpu(8, 0))]);
    let now = Utc::now();
    let id = reg.hold("a", 1000, 0, 2000);
    reg.release("a", id);
    assert_eq!(placed_millis(&reg, "a", now), 0);
    reg.hold_for("a", (1000, 0, 2000), "k#consumer".into(), now);
    reg.release_owned("k#");
    assert_eq!(placed_millis(&reg, "a", now), 0);
    reg.hold_for("a", (1000, 0, 2000), "j#consumer".into(), now);
    reg.expire_holds(now + Duration::seconds(1));
    assert_eq!(placed_millis(&reg, "a", now), 0);
}

#[test]
fn a_just_placed_machine_counts_for_a_minute() {
    let mut reg = registry([host("a", 0, cpu(8, 0))]);
    let now = Utc::now();
    let old = reg.hold("a", 1000, 0, 2000);
    assert_eq!(placed_millis(&reg, "a", now + Duration::seconds(59)), 2000);
    assert_eq!(placed_millis(&reg, "a", now + Duration::seconds(61)), 0);
    let placed = &mut reg.hosts.get_mut("a").unwrap().just_placed;
    placed.get_mut(&old).unwrap().1 = now - Duration::seconds(61);
    reg.hold("a", 1000, 0, 500);
    assert_eq!(reg.hosts["a"].just_placed.len(), 1, "pruned");
}

#[test]
fn saturated_hosts_are_still_ordered_by_compute() {
    // `a` has more room and the lower id, and is further past its threads.
    let mut reg = registry([
        host("a", 0, cpu(8, 12_000)),
        host("b", 50_000, cpu(8, 8000)),
    ]);
    assert_eq!(place(&mut reg, 1000, &balanced()), "b");
}

#[test]
fn a_busy_host_loses_new_work_and_regains_it() {
    let mut reg = registry([host("a", 0, cpu(8, 7000)), host("b", 30_000, cpu(8, 0))]);
    assert_eq!(place(&mut reg, 1000, &balanced()), "b");
    reg.heartbeat(host("a", 0, cpu(8, 0)), Utc::now());
    assert_eq!(place(&mut reg, 1000, &balanced()), "a");
}

#[test]
fn a_second_choice_and_a_nested_host_still_come_before_the_score() {
    let hosts = || [host("a", 0, cpu(64, 0)), host("b", 70_000, cpu(8, 4000))];
    let second = Policy {
        second_choice_hosts: vec!["a".into()],
        ..balanced()
    };
    assert_eq!(place(&mut registry(hosts()), 1000, &second), "b");
    let [mut a, b] = hosts();
    a.runtime_classes = vec![api::RuntimeClassInfo {
        name: "nested".into(),
        nested: true,
        ..Default::default()
    }];
    assert_eq!(place(&mut registry([a, b]), 1000, &balanced()), "b");
}

#[test]
fn a_seed_is_worth_a_quarter_of_a_host() {
    let near = [
        host("empty", 50_000, cpu(16, 0)),
        host("seeded", 60_000, cpu(16, 0)),
    ];
    let (best, why) = ranked(&near, "seeded", None);
    assert_eq!(best, "seeded");
    assert!(matches!(why, Some(Ranked::Score(s)) if s.seeded), "{why:?}");
    let far = [
        host("empty", 10_000, cpu(16, 0)),
        host("seeded", 60_000, cpu(16, 0)),
    ];
    assert_eq!(ranked(&far, "seeded", None).0, "empty");
    // A deep host loses the seed (ADR 0130), here to an equal number of waves elsewhere.
    let mut deep = near;
    for h in &mut deep {
        h.boots_at_once = Some(1);
        h.boot_queue = Some(2);
    }
    assert_eq!(ranked(&deep, "seeded", Some(2)).0, "empty");
}

#[test]
fn one_candidate_without_figures_keeps_the_order_by_memory() {
    for unknown in [None, cpu(0, 0)] {
        let hosts = [
            host("a", 10_000, cpu(8, 8000)),
            host("b", 50_000, cpu(64, 0)),
            host("c", 60_000, unknown),
        ];
        let (best, why) = ranked(&hosts, "", None);
        assert_eq!(best, "a");
        assert_eq!(
            why,
            Some(Ranked::Memory {
                lacking: "c".into()
            })
        );
        assert_eq!(ranked(&hosts, "c", None).0, "c", "the seed is a key again");
    }
}

#[test]
fn clocks_count_only_when_every_candidate_says_one() {
    let clocked = |id: &str, mhz: Option<u32>| {
        let mut h = host(id, 0, cpu(8, 4000));
        h.cpu.as_mut().unwrap().max_mhz = mhz;
        h
    };
    let both = [clocked("a", Some(3000)), clocked("b", Some(6000))];
    assert_eq!(ranked(&both, "", None).0, "b");
    for silent in [None, Some(0)] {
        let one = [clocked("a", silent), clocked("b", Some(6000))];
        let (best, why) = ranked(&one, "", None);
        assert_eq!(best, "a", "equal hosts: the lower id");
        assert!(
            matches!(why, Some(Ranked::Score(s)) if s.compute == 0.375),
            "{why:?}"
        );
    }
}

#[test]
fn a_slower_saturated_host_ranks_below_a_faster_one() {
    let clocked = |id: &str, mhz| {
        let mut h = host(id, 0, cpu(8, 12_000));
        h.cpu.as_mut().unwrap().max_mhz = Some(mhz);
        h
    };
    let hosts = [clocked("a", 3000), clocked("b", 6000)];
    assert_eq!(ranked(&hosts, "", None).0, "b");
}

#[test]
fn a_restarted_fleet_has_no_cpu_figures_and_no_ledger() {
    let mut reg = registry([host("a", 0, cpu(8, 0))]);
    reg.hold("a", 1000, 0, 2000);
    let saved = serde_json::to_string(&reg).unwrap();
    let back: Registry = serde_json::from_str(&saved).unwrap();
    assert_eq!(back.hosts["a"].cpu, None);
    assert!(back.hosts["a"].just_placed.is_empty());
}

#[test]
fn a_report_older_than_one_taken_leaves_the_cpu_figures() {
    let report = |seq, busy| {
        let mut h = host("a", 0, cpu(8, busy));
        h.counted = Some(api::Counted {
            epoch: "e".into(),
            since: Default::default(),
            seq,
            tokens: Vec::new(),
        });
        h
    };
    let mut reg = registry([report(2, 1000)]);
    let busy = |reg: &Registry| reg.hosts["a"].cpu.unwrap().busy_millis;
    reg.heartbeat(report(1, 2000), Utc::now());
    assert_eq!(busy(&reg), 1000, "late");
    // A status probe overtook the next heartbeat: it is superseded.
    let probe = report(5, 0).counted;
    let h = reg.hosts.get_mut("a").unwrap();
    h.report(Default::default(), None, probe, Utc::now());
    reg.heartbeat(report(3, 3000), Utc::now());
    assert_eq!(busy(&reg), 1000, "superseded");
    // A daemon that stops saying, as an older one: the figure goes.
    let mut silent = report(6, 0);
    silent.cpu = None;
    reg.heartbeat(silent, Utc::now());
    assert_eq!(reg.hosts["a"].cpu, None);
}

#[test]
fn a_heartbeat_with_or_without_cpu_figures_parses() {
    let mut body = json!({
        "id": "h1", "url": "http://h1:7420",
        "capacity": {"memory_mb": 1000, "vcpus": 4}, "used": {"memory_mb": 0, "vcpus": 0},
        "machines": 0
    });
    let older: api::RegisterHostRequest = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(older.cpu, None);
    assert!(serde_json::to_value(&older).unwrap().get("cpu").is_none());
    // A fleet ignores what it does not know, as one before this field does with it.
    body["cpu"] = json!({"threads": 8, "busy_millis": 1500});
    body["later"] = 1.into();
    let newer: api::RegisterHostRequest = serde_json::from_value(body).unwrap();
    assert_eq!(newer.cpu, cpu(8, 1500));
}

#[tokio::test]
async fn the_poll_the_read_and_the_heartbeat_take_the_figures() {
    let (f, ds) = fleet_in_regions(&["bhs"]).await;
    let held = |f: &Fleet| f.st.reg.lock().unwrap().hosts["d1"].cpu;
    *ds[0].stub.cpu.lock().unwrap() = cpu(8, 1000);
    poll_static_hosts_once(&f.st).await;
    assert_eq!(held(&f), cpu(8, 1000));
    let record = f.st.reg.lock().unwrap().hosts["d1"].clone();
    *ds[0].stub.cpu.lock().unwrap() = cpu(8, 2000);
    crate::locate::refresh(&f.st, &record).await;
    assert_eq!(held(&f), cpu(8, 2000));
    *ds[0].stub.cpu.lock().unwrap() = None;
    crate::locate::refresh(&f.st, &record).await;
    assert_eq!(held(&f), None);

    let mut beat = heartbeat(&record.url, DAEMON_MEMORY_MB, &[]);
    beat["id"] = "d1".into();
    beat["cpu"] = json!({"threads": 8, "busy_millis": 500});
    let (s, _, text) = call(&f.st, "POST", "/v1/hosts/register", "tok-1", Some(beat)).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{text}");
    assert_eq!(held(&f), cpu(8, 500));
    let (_, _, text) = call(&f.st, "GET", "/v1/hosts", "api", None).await;
    assert_eq!(json(&text)[0]["cpu"]["busy_millis"], 500, "{text}");
}

#[tokio::test]
async fn an_admission_ranks_by_cpu_and_its_dispatch_counts_the_machine_once() {
    let (f, ds) = fleet_in_regions_with(&["bhs", "bhs"], |cfg| {
        cfg.placement.balance_cpu = true;
    })
    .await;
    *ds[0].stub.cpu.lock().unwrap() = cpu(8, 8000);
    *ds[1].stub.cpu.lock().unwrap() = cpu(8, 0);
    poll_static_hosts_once(&f.st).await;
    let (s, b) = admit(&f, "ns", "req", body(&["bhs"], vec![consumer(256)])).await;
    assert_eq!((s, &b["host"]), (StatusCode::OK, &json!("d2")), "{b}");

    let admitted = Utc::now() - Duration::seconds(50);
    let placed = || {
        let reg = f.st.reg.lock().unwrap();
        let placed: Vec<(u32, DateTime<Utc>)> =
            reg.hosts["d2"].just_placed.values().copied().collect();
        placed
    };
    let used = |mb| {
        let mut reg = f.st.reg.lock().unwrap();
        let host = reg.hosts.get_mut("d2").unwrap();
        std::mem::replace(&mut host.used.memory_mb, mb)
    };
    for (_, at) in
        f.st.reg
            .lock()
            .unwrap()
            .hosts
            .get_mut("d2")
            .unwrap()
            .just_placed
            .values_mut()
    {
        *at = admitted;
    }
    let cpu_millis = placed()[0].0;

    // A refused dispatch leaves the admission's count as it was.
    let free = used(2 * DAEMON_MEMORY_MB);
    let (s, _, text) = create_under(&f, "ns", "bhs", "req", 256).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{text}");
    assert_eq!(placed(), [(cpu_millis, admitted)]);
    used(free);

    // The machine starts at the dispatch: counted once, from then.
    let dispatched = Utc::now();
    let (s, _, text) = create_under(&f, "ns", "bhs", "req", 256).await;
    assert_eq!(s, StatusCode::CREATED, "{text}");
    let after = placed();
    assert_eq!(after.len(), 1, "{after:?}");
    assert_eq!(after[0].0, cpu_millis);
    assert!(after[0].1 >= dispatched, "{after:?}");
}

#[tokio::test]
async fn a_repeated_gateway_put_is_counted_once() {
    let (f, ds) = fleet_in_regions_with(&["bhs"], |cfg| {
        cfg.placement.balance_cpu = true;
    })
    .await;
    *ds[0].stub.cpu.lock().unwrap() = cpu(8, 0);
    poll_static_hosts_once(&f.st).await;
    let put = || async {
        let path = "/v1/namespaces/ns/gateway?region=bhs";
        let (s, _, text) = call(&f.st, "PUT", path, "api", Some(gateway_body())).await;
        assert_eq!(s, StatusCode::OK, "{text}");
    };
    let placed = || placed_millis(&f.st.reg.lock().unwrap(), "d1", Utc::now());
    put().await;
    let first = placed();
    assert!(first > 0);
    for _ in 0..3 {
        put().await;
    }
    assert_eq!(placed(), first);
}

#[tokio::test]
async fn a_repeated_admitted_gateway_put_is_counted_once() {
    let (f, ds) = fleet_in_regions_with(&["bhs"], |cfg| {
        cfg.placement.balance_cpu = true;
    })
    .await;
    *ds[0].stub.cpu.lock().unwrap() = cpu(8, 0);
    poll_static_hosts_once(&f.st).await;
    let (s, b) = admit(&f, "ns", "req", both(&["bhs"])).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let placed = || placed_millis(&f.st.reg.lock().unwrap(), "d1", Utc::now());
    // The gateway's and the consumer's admission holds.
    let admitted = placed();
    assert!(admitted > 0);
    for _ in 0..4 {
        let path = "/v1/namespaces/ns/gateway?region=bhs&placement_request_id=req";
        let (s, _, text) = call(&f.st, "PUT", path, "api", Some(gateway_body())).await;
        assert_eq!(s, StatusCode::OK, "{text}");
        assert_eq!(placed(), admitted);
    }
}
