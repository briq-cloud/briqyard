//! Host reports that arrive while creates are in flight (ADR 0214): a create a report counts is
//! not counted again by its hold, and one it does not count yet is not missed.

use super::placement_admission::{admit, body, consumer, create_under};
use super::*;
use chrono::{DateTime, Duration, Utc};
use tokio::sync::Notify;

/// The stub's capacity holds exactly this many machines of `MACHINE_MB`.
const MACHINES: u32 = 4;
const MACHINE_MB: u32 = DAEMON_MEMORY_MB / MACHINES;

#[tokio::test]
async fn a_report_taken_while_creates_are_unanswered_does_not_count_them_twice() {
    let (f, ds) = fleet_in_regions(&["bhs"]).await;
    let requirement = vec![consumer(MACHINE_MB)];
    for i in 0..MACHINES {
        let (s, b) = admit(
            &f,
            &format!("ns{i}"),
            "req",
            body(&["bhs"], requirement.clone()),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "admission {i}: {b}");
    }
    let (recorded, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *ds[0].stub.answer_gate.lock().unwrap() = Some((recorded.clone(), release.clone()));
    let mut in_flight = Vec::new();
    for i in 0..MACHINES - 1 {
        let st = f.st.clone();
        in_flight.push(tokio::spawn(async move {
            let f = Fleet {
                st,
                _dir: tempfile::tempdir().unwrap(),
            };
            create_under(&f, &format!("ns{i}"), "bhs", "req", MACHINE_MB).await
        }));
        recorded.notified().await;
    }

    // The host's report counts the three machines it has recorded and not answered.
    assert!(!poll_static_hosts_once(&f.st).await);
    *ds[0].stub.answer_gate.lock().unwrap() = None;

    let (s, _, text) = create_under(&f, "ns3", "bhs", "req", MACHINE_MB).await;
    assert_eq!(s, StatusCode::CREATED, "the host has room for it: {text}");

    release.notify_waiters();
    for create in in_flight {
        let (s, _, text) = create.await.unwrap();
        assert_eq!(s, StatusCode::CREATED, "{text}");
    }
    let used = f.st.reg.lock().unwrap().hosts["d1"].used.memory_mb;
    assert_eq!(used, DAEMON_MEMORY_MB, "each machine once");
}

/// A report of daemon process `epoch`: `memory_mb` used, with the creates `listed` counted in it.
fn report(f: &Fleet, epoch: &str, seq: u64, memory_mb: u32, listed: &[&str], at: DateTime<Utc>) {
    let used = api::Capacity {
        memory_mb,
        vcpus: 0,
        cpu_millis: Some(0),
    };
    // Processes are named in the order they started.
    let since = DateTime::from_timestamp(epoch.as_bytes()[0].into(), 0).unwrap();
    let counted = api::Counted {
        epoch: epoch.into(),
        since,
        seq,
        tokens: listed.iter().map(|t| t.to_string()).collect(),
    };
    let mut reg = f.st.reg.lock().unwrap();
    let host = reg.hosts.get_mut("d1").unwrap();
    host.report(used, Some(100_000), Some(counted), at);
}

/// A hold of 1000 MB and 10 MB of disk on `d1` with its token, as a create takes.
fn held(f: &Fleet) -> (u64, String) {
    let mut reg = f.st.reg.lock().unwrap();
    let hold = reg.hold("d1", 1000, 10, 0);
    (hold, reg.count_token("d1", hold).unwrap())
}

/// `d1`'s used memory and how many holds are on it.
fn on_d1(f: &Fleet) -> (u32, usize) {
    let reg = f.st.reg.lock().unwrap();
    let host = &reg.hosts["d1"];
    (host.used.memory_mb, host.holds.len())
}

fn made(f: &Fleet, hold: u64, at: DateTime<Utc>) {
    f.st.reg.lock().unwrap().made("d1", hold, at);
}

#[tokio::test]
async fn late_repeated_and_out_of_order_reports_count_each_create_once() {
    let (f, _) = fleet_with_daemons(1).await;
    let t0 = Utc::now();
    let at = |secs| t0 + Duration::seconds(secs);
    let (first, one) = held(&f);
    let (second, two) = held(&f);
    made(&f, first, at(1));

    // Composed before either machine was recorded, received after the first was answered.
    report(&f, "a", 1, 0, &[], at(2));
    assert_eq!(on_d1(&f), (2000, 2), "neither is missed");

    // 500 of a machine woken or forked there, which holds nothing, and both creates.
    report(&f, "a", 3, 2500, &[&one, &two], at(3));
    assert_eq!(on_d1(&f), (2500, 1), "the answered one is the host's");
    let free = f.st.reg.lock().unwrap().hosts["d1"].disk_free_mb;
    assert_eq!(free, Some(99_990), "the unanswered one's disk stays held");

    // The same report again, then an older one: neither changes anything.
    report(&f, "a", 3, 2500, &[&one, &two], at(4));
    report(&f, "a", 2, 0, &[], at(5));
    assert_eq!(on_d1(&f), (2500, 1));

    // A create still unanswered an hour later is still counted once.
    report(&f, "a", 4, 2500, &[&two], at(3600));
    assert_eq!(on_d1(&f), (2500, 1));

    // Answered, and the reports in between lost: the next one that lists it takes it over.
    made(&f, second, at(3601));
    report(&f, "a", 9, 2500, &[&two], at(3630));
    assert_eq!(on_d1(&f), (2500, 0));
}

#[tokio::test]
async fn a_late_report_of_an_earlier_daemon_changes_nothing() {
    let (f, _) = fleet_with_daemons(1).await;
    let t0 = Utc::now();
    let at = |secs| t0 + Duration::seconds(secs);
    let (hold, token) = held(&f);
    made(&f, hold, at(0));
    report(&f, "b", 2, 1000, &[&token], at(1));
    report(&f, "c", 1, 1000, &[], at(2));
    // Two processes back, one back, and one the fleet never heard of: all late.
    report(&f, "b", 3, 0, &[], at(3));
    report(&f, "a", 1, 0, &[], at(4));
    assert_eq!(on_d1(&f), (1000, 0));
    report(&f, "c", 2, 1200, &[], at(5));
    assert_eq!(on_d1(&f), (1200, 0), "the live one is still heard");
}

#[tokio::test]
async fn a_daemon_whose_clock_was_set_back_is_heard_again() {
    let (f, _) = fleet_with_daemons(1).await;
    let t0 = Utc::now();
    let at = |secs| t0 + Duration::seconds(secs);
    report(&f, "b", 1, 1000, &[], at(0));
    report(&f, "a", 1, 500, &[], at(59));
    assert_eq!(on_d1(&f), (1000, 0));
    report(&f, "a", 2, 500, &[], at(60));
    assert_eq!(on_d1(&f), (500, 0));
}

/// A static host's poll reads its status, then its namespaces; a probe's status can land in
/// between, every time the second read is slow.
#[tokio::test]
async fn only_a_probe_overtaking_a_poll_leaves_the_rest_of_it_taken() {
    let (f, _) = fleet_with_daemons(1).await;
    let mut reg = f.st.reg.lock().unwrap();
    let since = Utc::now();
    let counted = |seq| api::Counted {
        epoch: "a".into(),
        since,
        seq,
        tokens: vec![],
    };
    let mut poll = reg.hosts["d1"].clone();
    let mut beat = |reg: &mut Registry, seq, queue, machines| {
        poll.counted = Some(counted(seq));
        poll.boot_queue = Some(queue);
        poll.machines = machines;
        poll.namespaces = (0..machines).map(|i| format!("ns{i}")).collect();
        reg.heartbeat(poll.clone(), Utc::now());
    };
    let figures = api::Capacity {
        memory_mb: 1000,
        ..Default::default()
    };
    let seen = |reg: &Registry| {
        let h = &reg.hosts["d1"];
        (
            h.used.memory_mb,
            h.boot_queue,
            h.machines,
            h.namespaces.len(),
        )
    };
    beat(&mut reg, 100, 3, 1);
    // A probe at 102 lands before the poll that read 101.
    let host = reg.hosts.get_mut("d1").unwrap();
    host.report(figures, None, Some(counted(102)), Utc::now());
    beat(&mut reg, 101, 0, 2);
    assert_eq!(seen(&reg), (1000, Some(3), 2, 2));
    // A heartbeat from before that poll changes nothing.
    beat(&mut reg, 99, 0, 0);
    assert_eq!(seen(&reg), (1000, Some(3), 2, 2));
}

#[tokio::test]
async fn an_answered_create_no_report_lists_is_counted_until_it_settles() {
    let (f, _) = fleet_with_daemons(1).await;
    let t0 = Utc::now();
    let at = |secs| t0 + Duration::seconds(secs);
    let (hold, _) = held(&f);
    made(&f, hold, at(0));
    // A restarted daemon numbers its reports from 1 again and lists nothing from before.
    report(&f, "a", 7, 0, &[], at(1));
    report(&f, "b", 1, 1000, &[], at(30));
    assert_eq!(on_d1(&f), (2000, 1), "over-counted rather than missed");
    report(&f, "b", 2, 1000, &[], at(60));
    assert_eq!(on_d1(&f), (1000, 0));
}

#[tokio::test]
async fn a_create_that_fails_after_a_report_counted_it_gives_back_no_memory_twice() {
    let (f, _) = fleet_with_daemons(1).await;
    let (hold, token) = held(&f);
    report(&f, "a", 1, 1000, &[&token], Utc::now());
    f.st.reg.lock().unwrap().release("d1", hold);
    assert_eq!(on_d1(&f), (1000, 0), "the host's figure stands");
    report(&f, "a", 2, 0, &[], Utc::now());
    assert_eq!(on_d1(&f), (0, 0));
}

#[tokio::test]
async fn a_daemon_that_lists_nothing_keeps_the_rule_of_the_answer() {
    let (f, _) = fleet_with_daemons(1).await;
    let t0 = Utc::now();
    let (hold, _) = held(&f);
    let used = api::Capacity {
        memory_mb: 1000,
        ..Default::default()
    };
    let older = |at| {
        let mut reg = f.st.reg.lock().unwrap();
        reg.hosts
            .get_mut("d1")
            .unwrap()
            .report(used, None, None, at);
    };
    older(t0);
    assert_eq!(on_d1(&f), (2000, 1));
    made(&f, hold, t0);
    older(t0 + Duration::seconds(1));
    assert_eq!(on_d1(&f), (1000, 0));
}

#[tokio::test]
async fn a_daemon_rolled_back_during_a_create_is_never_counted_less() {
    let (f, _) = fleet_with_daemons(1).await;
    let t0 = Utc::now();
    let (hold, token) = held(&f);
    report(&f, "a", 1, 1000, &[&token], t0);
    assert_eq!(on_d1(&f), (1000, 1));
    let used = api::Capacity {
        memory_mb: 1000,
        ..Default::default()
    };
    let older = |at| {
        let mut reg = f.st.reg.lock().unwrap();
        reg.hosts
            .get_mut("d1")
            .unwrap()
            .report(used, None, None, at);
    };
    // The older daemon counts the machine and lists nothing: the hold is added again.
    older(t0);
    assert_eq!(on_d1(&f), (2000, 1));
    made(&f, hold, t0);
    older(t0 + Duration::seconds(1));
    assert_eq!(on_d1(&f), (1000, 0));
}

#[tokio::test]
async fn a_restarted_fleet_counts_from_the_report_alone_and_draws_new_tokens() {
    let (f, _) = fleet_with_daemons(1).await;
    let (_, old) = held(&f);
    let saved = serde_json::to_vec(&*f.st.reg.lock().unwrap()).unwrap();
    *f.st.reg.lock().unwrap() = serde_json::from_slice(&saved).unwrap();
    report(&f, "a", 1, 1000, &[&old], Utc::now());
    assert_eq!(on_d1(&f), (1000, 0));
    let (_, new) = held(&f);
    assert_ne!(new, old);
    report(&f, "a", 2, 1000, &[&old], Utc::now());
    assert_eq!(
        on_d1(&f),
        (2000, 1),
        "an earlier run's token counts nothing"
    );
}

#[tokio::test]
async fn a_full_host_overflows_to_another_at_admission() {
    let (f, ds) = fleet_in_regions(&["bhs", "bhs"]).await;
    // Room for three on d1 and one on d2.
    ds[0].stub.add("t0", "filler", MACHINE_MB);
    ds[1].stub.add("t1", "filler", 3 * MACHINE_MB);
    assert!(!poll_static_hosts_once(&f.st).await);
    let requirement = vec![consumer(MACHINE_MB)];
    let ask = |i: u32| {
        let f = &f;
        let body = body(&["bhs"], requirement.clone());
        async move { admit(f, &format!("ns{i}"), "req", body).await }
    };
    for i in 0..2 {
        assert_eq!(ask(i).await.1["host"], "d1");
    }
    let (recorded, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *ds[0].stub.answer_gate.lock().unwrap() = Some((recorded.clone(), release.clone()));
    let mut in_flight = Vec::new();
    for i in 0..2 {
        let st = f.st.clone();
        in_flight.push(tokio::spawn(async move {
            let f = Fleet {
                st,
                _dir: tempfile::tempdir().unwrap(),
            };
            create_under(&f, &format!("ns{i}"), "bhs", "req", MACHINE_MB).await
        }));
        recorded.notified().await;
    }
    assert!(!poll_static_hosts_once(&f.st).await);

    for (i, host) in [(2, "d1"), (3, "d2")] {
        let (s, b) = ask(i).await;
        assert_eq!((s, b["host"].as_str()), (StatusCode::OK, Some(host)), "{b}");
    }
    let (s, b) = ask(4).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "both are full: {b}");

    release.notify_waiters();
    for create in in_flight {
        let (s, _, text) = create.await.unwrap();
        assert_eq!(s, StatusCode::CREATED, "{text}");
    }
}

#[tokio::test]
async fn a_gateway_put_carries_a_token() {
    let (f, ds) = fleet_with_daemons(1).await;
    let (s, _, text) = call(
        &f.st,
        "PUT",
        "/v1/namespaces/ns/gateway",
        "api",
        Some(gateway_body()),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{text}");
    assert_eq!(ds[0].stub.counted.lock().unwrap().len(), 1);
}
