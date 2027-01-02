//! The registry's decisions, tested without a network.

use super::*;

fn host(id: &str, cap: u32, used: u32, machines: usize) -> HostRec {
    HostRec {
        memory_policy: None,
        egress_siblings_v1: false,
        named_memory_fork_v1: false,
        volume_lineage_v1: false,
        named_memory_profiles: Vec::new(),
        warm_pool_profiles: Vec::new(),
        runtime_classes: Vec::new(),
        id: id.into(),
        url: format!("http://{id}:7420"),
        ssh: String::new(),
        token: String::new(),
        tls_fingerprint: String::new(),
        region: "fsn".into(),
        provider: "static".into(),
        state: "ready".into(),
        capacity: Capacity {
            memory_mb: cap,
            vcpus: 32,
            cpu_millis: Some(32_000),
        },
        used: Capacity {
            memory_mb: used,
            vcpus: 0,
            cpu_millis: None,
        },
        machines,
        stopped_move_custody: None,
        namespaces: vec![],
        last_seen: Utc::now(),
        retirement_observation: None,
        peer_replies: 0,
        version: "0.1".into(),
        disk_free_mb: None,
        boots_at_once: None,
        boot_queue: None,
        cpu: None,
        just_placed: Default::default(),
        note: String::new(),
        bootstrap_attempts: 0,
        public_tcp_ports: None,
        conditions: vec![],
        started: Default::default(),
        pool_key: PoolKey::default(),
        labels: Default::default(),
        join_token: String::new(),
        unknown: Unknown::new(),
        enrollment: None,
        holds: Vec::new(),
        counted: None,
        counted_at: Default::default(),
        whole_report: None,
        suspect: false,
    }
}

/// None yet is empty; a file that does not parse is an error, never an empty registry;
/// what this fleet does not know is kept and written back, so a rollback loses nothing.
#[test]
fn a_registry_keeps_what_it_does_not_know_and_refuses_what_does_not_parse() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.json");
    assert!(Registry::load(&path).unwrap().hosts.is_empty());
    let mut reg = Registry::default();
    reg.hosts.insert("h1".into(), host("h1", 1000, 0, 0));
    let (key, made) = reg.pool_key("h1").unwrap();
    assert!(made);
    assert_eq!(reg.pool_key("h1").unwrap(), (key.clone(), false));
    assert_eq!(format!("{key:?}"), "PoolKey(..)", "never printed");
    assert!(!format!("{:?}", reg.hosts["h1"]).contains(key.expose()));
    let mut v = serde_json::to_value(&reg).unwrap();
    v["hosts"]["h1"]["later"] = 1.into();
    v["later_too"] = serde_json::json!({"a": [1]});
    std::fs::write(&path, v.to_string()).unwrap();
    let back = Registry::load(&path).unwrap();
    assert_eq!(back.hosts["h1"].pool_key, key);
    let written = serde_json::to_value(&back).unwrap();
    assert_eq!(
        written["hosts"]["h1"]["later"], 1,
        "written back: {written}"
    );
    assert_eq!(written["later_too"], serde_json::json!({"a": [1]}));
    std::fs::write(&path, "{").unwrap();
    let err = Registry::load(&path).unwrap_err();
    assert!(format!("{err:#}").contains("read the registry"), "{err:#}");
}

/// A condition of the host's, true or not.
fn condition(kind: &str, status: bool) -> Condition {
    Condition {
        kind: kind.into(),
        status,
        since: Utc::now(),
        message: "pool 4.0 GB free of 100.0 (4%), under 10%".into(),
        effect: None,
    }
}

#[test]
fn a_host_under_pressure_takes_no_new_namespace() {
    let now = Utc::now();
    let mut reg = Registry::default();
    let mut full = host("a", 100_000, 0, 1);
    full.conditions = vec![
        condition(api::condition::MEMORY_PRESSURE, false),
        condition(api::condition::DISK_PRESSURE, true),
    ];
    reg.heartbeat(full, now);
    reg.heartbeat(host("b", 100_000, 50_000, 5), now);
    let p = Policy::default();
    // The emptiest host is under pressure: the new namespace goes to the other one.
    assert_eq!(placed(&mut reg, "t1", 512, 0).unwrap().0, "b");
    assert_eq!(
        reg.hosts["a"].pressure().as_deref(),
        Some("host a is under disk_pressure: pool 4.0 GB free of 100.0 (4%), under 10%")
    );
    assert_eq!(reg.hosts["b"].pressure(), None);
    // Nor do the capacity signals count its memory as free.
    let (free, largest) = reg.room(&p)["fsn"];
    assert_eq!((free.memory_mb, largest.memory_mb), (49_488, 49_488));
    // The heartbeat that clears it lets it take namespaces again.
    let mut cleared = host("a", 100_000, 0, 1);
    cleared.conditions = vec![condition(api::condition::DISK_PRESSURE, false)];
    reg.heartbeat(cleared, now);
    assert_eq!(reg.place("t2", "", 512, 0, 0, &p).as_deref(), Some("a"));
}

/// A host of `region` with `free` MB of memory and `disk` MB of disk free.
fn roomy(id: &str, region: &str, free: u32, disk: u64) -> HostRec {
    let mut h = host(id, 100_000, 100_000 - free, 1);
    h.region = region.into();
    h.disk_free_mb = Some(disk);
    h
}

#[test]
fn room_counts_the_hosts_that_take_a_new_namespace() {
    let mut reg = Registry::default();
    let mut hosts = vec![
        roomy("a", "gra", 40_000, 500_000),
        roomy("b", "gra", 30_000, 900_000),
        // Its memory is free, it is not placed on: none of it counts.
        roomy("drained", "gra", 90_000, 900_000),
        roomy("down", "gra", 90_000, 900_000),
        roomy("pressed", "gra", 90_000, 900_000),
        roomy("full", "gra", 10_000, 900_000),
        // Reports no disk figure: its memory counts, no disk.
        roomy("v", "vin", 20_000, 0),
        roomy("gone", "sgp", 90_000, 900_000),
    ];
    hosts[2].state = "draining".into();
    hosts[3].state = "down".into();
    hosts[4].conditions = vec![condition(api::condition::DISK_PRESSURE, true)];
    hosts[7].state = "retiring".into();
    for h in hosts {
        reg.hosts.insert(h.id.clone(), h);
    }
    let room = reg.room(&Policy::default());
    let r = |memory_mb, disk_mb| api::Room { memory_mb, disk_mb };
    assert_eq!(room["gra"], (r(70_000, 1_400_000), r(40_000, 900_000)));
    assert_eq!(room["vin"], (r(20_000, 0), r(20_000, 0)));
    assert_eq!(
        room["sgp"],
        (r(0, 0), r(0, 0)),
        "a region whose hosts take nothing is listed, with nothing"
    );
    assert_eq!(room.len(), 3);
}

#[test]
fn a_shortage_names_what_ran_out() {
    let mut reg = Registry::default();
    let mut pressed = roomy("pressed", "gra", 60_000, 900_000);
    pressed.conditions = vec![condition(api::condition::MEMORY_PRESSURE, true)];
    for h in [
        roomy("a", "gra", 40_000, 5_000),
        pressed,
        roomy("v", "vin", 20_000, 0),
    ] {
        reg.hosts.insert(h.id.clone(), h);
    }
    let p = Policy::default();
    let short = |region, mb, disk| reg.shortage(region, mb, disk, 0, &p);
    // No host of gra under its ceiling has 70 GB.
    assert_eq!(short("gra", 70_000, 0), Resource::Memory);
    assert_eq!(short("sgp", 512, 0), Resource::Memory, "no host there");
    // a has the memory, not the disk; pressed has both, under memory pressure: memory.
    assert_eq!(short("gra", 50_000, 10_000), Resource::Memory);
    assert_eq!(short("gra", 30_000, 1_000_000), Resource::Disk);
    // Under disk pressure: disk.
    reg.hosts.get_mut("pressed").unwrap().conditions =
        vec![condition(api::condition::DISK_PRESSURE, true)];
    let short = |region, mb, disk| reg.shortage(region, mb, disk, 0, &p);
    assert_eq!(short("gra", 50_000, 10_000), Resource::Disk);
    // No region asked: every region's hosts, and none has 1 TB.
    assert_eq!(short("", 30_000, 1_000_000), Resource::Disk);
    // What place refuses, shortage names; what it takes, it would not be asked about.
    assert_eq!(reg.place("t1", "gra", 30_000, 10_000, 0, &p), None);
    assert_eq!(
        reg.place("t2", "gra", 30_000, 2_000, 0, &p).as_deref(),
        Some("a")
    );
}

#[test]
fn a_new_namespace_is_placed_in_its_region_and_its_region_is_its_hosts() {
    let now = Utc::now();
    let mut reg = Registry::default();
    let mut gra = host("gra1", 100_000, 50_000, 1);
    gra.region = "gra".into();
    let mut vin = host("vin1", 100_000, 0, 0);
    vin.region = "vin".into();
    reg.heartbeat(gra, now);
    reg.heartbeat(vin.clone(), now);
    let p = Policy::default();
    // vin1 is the emptiest; t1 asks for gra.
    assert_eq!(
        reg.place("t1", "gra", 512, 0, 0, &p).as_deref(),
        Some("gra1")
    );
    assert_eq!(reg.region_of("t1"), Some("gra"));
    assert_eq!(
        reg.place("t2", "", 512, 0, 0, &p).as_deref(),
        Some("vin1"),
        "any"
    );
    assert_eq!(reg.place("t3", "sgp", 512, 0, 0, &p), None, "no host there");
    assert_eq!(
        reg.place("t4", "gra", 60_000, 0, 0, &p),
        None,
        "the region is full, whatever the others have"
    );
    assert_eq!(reg.region_of("t4"), None, "nothing pinned");
    // Pinned, a namespace's machines go to its host whatever is asked: the caller refuses
    // another region.
    assert_eq!(
        reg.place("t1", "vin", 512, 0, 0, &p).as_deref(),
        Some("gra1")
    );
    let h = reg.host_of_namespace("t1").unwrap();
    assert_eq!(h.outside("t1", "gra"), None);
    assert_eq!(h.outside("t1", ""), None, "no region asked");
    assert_eq!(
        h.outside("t1", "vin").as_deref(),
        Some("namespace t1 is in region \"gra\" (host gra1), not \"vin\": a namespace never spans regions")
    );
    // A namespace a heartbeat pins is in its host's region.
    vin.namespaces = vec!["t9".into()];
    reg.heartbeat(vin, now);
    assert_eq!(reg.region_of("t9"), Some("vin"));
}

#[test]
fn a_heartbeat_lands_on_the_record_at_its_address() {
    let now = Utc::now();
    let mut reg = Registry::default();
    let mut added = host("h_srv-9", 0, 0, 0);
    added.url = "http://10.0.0.9:7420".into();
    added.state = "bootstrapped".into();
    added.provider = "manual".into();
    added.token = "t0k".into();
    added.tls_fingerprint = "ab".repeat(32);
    reg.hosts.insert(added.id.clone(), added);
    assert_eq!(
        reg.expecting("http://10.0.0.9:7421/")
            .map(|h| h.id.as_str()),
        Some("h_srv-9"),
        "the address, whatever the port"
    );
    assert_eq!(reg.expecting("http://10.0.0.8:7420").map(|h| &h.id), None);
    // The daemon reports under its own id; the fleet applies it to the record it added.
    let mut hb = host("h_srv-9", 64_000, 0, 0);
    hb.url = "http://10.0.0.9:7420".into();
    hb.token.clear();
    hb.provider.clear();
    reg.heartbeat(hb, now);
    assert_eq!(reg.hosts.len(), 1);
    let h = &reg.hosts["h_srv-9"];
    assert_eq!(
        h.state, "ready",
        "an added host is ready at its first heartbeat"
    );
    assert_eq!(h.provider, "manual", "a heartbeat does not touch it");
    assert_eq!(h.token, "t0k", "nor the token");
    assert_eq!(h.tls_fingerprint, "ab".repeat(32), "nor the pin");
    assert_eq!(h.capacity.memory_mb, 64_000);
    assert_eq!(url_host("http://[::1]:7420/x"), "[::1]");
    assert_eq!(url_host("10.0.0.5"), "10.0.0.5");
}

#[test]
fn a_heartbeat_must_report_the_pinned_certificate() {
    let (a, b) = ("aa".repeat(32), "bb".repeat(32));
    let https = "https://10.0.0.9:7420";
    let http = "http://10.0.0.9:7420";
    assert_eq!(tls_matches(&a, &a, https), Ok(()));
    assert_eq!(tls_matches("", "", http), Ok(()), "a host on plain HTTP");
    let err = tls_matches(&a, &b, https).unwrap_err();
    assert!(
        err.starts_with(&format!("certificate {b} is not the one pinned ({a})")),
        "{err}"
    );
    // No trust on first use: TLS with nothing pinned is refused.
    let err = tls_matches("", &b, https).unwrap_err();
    assert!(err.contains("no fingerprint is pinned"), "{err}");
    let err = tls_matches(&a, "", http).unwrap_err();
    assert!(err.contains("serves plain HTTP"), "{err}");
    // The URL the fleet dials follows the pin.
    assert!(tls_matches(&a, &a, http)
        .unwrap_err()
        .contains("must advertise https://"));
    assert!(tls_matches("", "", https)
        .unwrap_err()
        .contains("must advertise http://"));
}

#[test]
fn a_heartbeat_drops_pins_the_host_no_longer_has() {
    let now = Utc::now();
    let mut reg = Registry::default();
    let mut a = host("a", 1000, 0, 1);
    a.namespaces = vec!["t1".into(), "t2".into()];
    reg.heartbeat(a, now);
    reg.heartbeat(host("b", 1000, 500, 0), now);
    reg.namespaces.insert("tb".into(), "b".into());
    // A placement just pinned t3 to a (the emptier host); a does not list it yet: the pin stays.
    assert_eq!(
        reg.place("t3", "", 10, 0, 0, &Policy::default()).as_deref(),
        Some("a")
    );
    let mut a = host("a", 1000, 0, 1);
    a.namespaces = vec!["t2".into()];
    reg.heartbeat(a.clone(), now);
    assert_eq!(reg.namespaces.get("t1"), None, "t1 left host a");
    assert_eq!(
        reg.namespaces.get("t3").map(String::as_str),
        Some("a"),
        "a fresh pin stays"
    );
    reg.pinned_at
        .insert("t3".into(), now - Duration::minutes(11));
    reg.heartbeat(a, now);
    assert_eq!(
        reg.namespaces.get("t3"),
        None,
        "an old pin the host never confirmed goes"
    );
    assert_eq!(reg.namespaces.get("t2").map(String::as_str), Some("a"));
    assert_eq!(
        reg.namespaces.get("tb").map(String::as_str),
        Some("b"),
        "another host's pin stays"
    );
}

#[test]
fn retire_waits_for_the_host_to_empty() {
    let now = Utc::now();
    let mut reg = Registry::default();
    let mut busy = host("a", 1000, 100, 1);
    busy.namespaces = vec!["t".into()];
    reg.heartbeat(busy, now);
    reg.hosts.get_mut("a").unwrap().state = "retiring".into();
    assert!(reg.retirable().is_empty());
    let mut empty = host("a", 1000, 0, 0);
    empty.namespaces.clear();
    reg.heartbeat(empty, now);
    reg.namespaces.clear();
    assert_eq!(
        reg.hosts["a"].state, "retiring",
        "a heartbeat keeps a retire"
    );
    assert_eq!(reg.retirable().len(), 1);
    // A drained host stays drained, empty or not: only a retire forgets.
    let mut fixed = host("s", 1000, 0, 0);
    fixed.namespaces.clear();
    reg.heartbeat(fixed, now);
    reg.hosts.get_mut("s").unwrap().state = "draining".into();
    assert_eq!(
        reg.retirable()
            .iter()
            .map(|h| h.id.as_str())
            .collect::<Vec<_>>(),
        ["a"]
    );
    assert_eq!(
        reg.place("t2", "", 10, 0, 0, &Policy::default()),
        None,
        "no placement on a retiring host"
    );
    // A drain, an upgrade: kept by a heartbeat, never forgotten, nothing placed.
    for state in ["draining", "upgrading"] {
        reg.hosts.get_mut("a").unwrap().state = state.into();
        reg.heartbeat(host("a", 1000, 0, 0), now);
        assert_eq!(reg.hosts["a"].state, state);
        assert!(reg.retirable().is_empty(), "{state}");
        assert_eq!(
            reg.place("t2", "", 10, 0, 0, &Policy::default()),
            None,
            "{state}"
        );
        assert!(
            reg.listed().iter().any(|h| h.id == "a"),
            "a listing asks a host {state}"
        );
    }
}

#[test]
fn placement_pins_namespaces_and_picks_the_emptiest_host() {
    let now = Utc::now();
    let mut reg = Registry::default();
    reg.heartbeat(host("a", 100_000, 90_000, 10), now);
    reg.heartbeat(host("b", 100_000, 20_000, 2), now);
    reg.heartbeat(host("c", 100_000, 50_000, 5), now);
    let p = Policy::default();
    assert_eq!(reg.place("t1", "", 512, 0, 0, &p).as_deref(), Some("b"));
    assert_eq!(
        reg.place("t1", "", 512, 0, 0, &p).as_deref(),
        Some("b"),
        "a namespace stays where it is"
    );
    // c is next; a is over the ceiling.
    reg.hosts.get_mut("b").unwrap().used.memory_mb = 99_000;
    assert_eq!(reg.place("t2", "", 512, 0, 0, &p).as_deref(), Some("c"));
    assert_eq!(
        reg.place("t3", "", 60_000, 0, 0, &p),
        None,
        "nothing has room"
    );
    reg.hosts.get_mut("c").unwrap().disk_free_mb = Some(1000);
    assert_eq!(
        reg.place("t4", "", 512, 5000, 0, &p),
        None,
        "c has memory but no disk"
    );
    assert_eq!(reg.place("t5", "", 512, 500, 0, &p).as_deref(), Some("c"));
}

/// `place` and `hold`, as a create does them.
fn placed(reg: &mut Registry, namespace: &str, mb: u32, disk: u64) -> Option<(String, u64)> {
    let host = reg.place(namespace, "", mb, disk, 0, &Policy::default())?;
    let hold = reg.hold(&host, mb, disk, 0);
    Some((host, hold))
}

#[test]
fn a_hold_counts_until_a_report_after_the_create_or_its_failure() {
    let t0 = Utc::now();
    let mut reg = Registry::default();
    reg.heartbeat(host("a", 100_000, 0, 0), t0);
    reg.heartbeat(host("b", 100_000, 10_000, 1), t0);
    let p = Policy::default();
    // A burst: the second namespace sees the first one's memory taken on a.
    let (a, t1) = placed(&mut reg, "t1", 60_000, 3000).unwrap();
    assert_eq!(a, "a");
    assert_eq!(reg.hosts["a"].used.memory_mb, 60_000);
    assert_eq!(placed(&mut reg, "t2", 50_000, 0).unwrap().0, "b");
    // A pinned namespace's machine holds too, memory and disk.
    reg.hosts.get_mut("a").unwrap().disk_free_mb = Some(10_000);
    let (_, t1b) = placed(&mut reg, "t1", 10_000, 4000).unwrap();
    assert_eq!(reg.hosts["a"].used.memory_mb, 70_000);
    assert_eq!(reg.hosts["a"].disk_free_mb, Some(6000));
    let (free, largest) = reg.room(&p)["fsn"];
    assert_eq!(
        (free.memory_mb, largest.memory_mb),
        (70_000, 40_000),
        "the capacity signals see the holds too"
    );
    assert_eq!(reg.hold("nobody", 5000, 0, 0), 0, "no host, nothing held");
    // A report while both creates are under way: they still count, on its figures.
    let t2 = t0 + Duration::seconds(15);
    let mut report = host("a", 100_000, 1000, 0);
    report.disk_free_mb = Some(20_000);
    reg.heartbeat(report, t2);
    assert_eq!(reg.hosts["a"].used.memory_mb, 71_000);
    assert_eq!(reg.hosts["a"].disk_free_mb, Some(13_000));
    // The first failed: what it held is back at once, not at the next report.
    reg.release("a", t1);
    reg.release("a", t1);
    assert_eq!(reg.hosts["a"].used.memory_mb, 11_000, "released once");
    assert_eq!(reg.hosts["a"].disk_free_mb, Some(16_000));
    // The second was made: counted until a report received after it, then the host's.
    reg.made("a", t1b, t2 + Duration::seconds(1));
    let mut report = host("a", 100_000, 1000, 0);
    report.disk_free_mb = Some(20_000);
    reg.heartbeat(report.clone(), t2 + Duration::milliseconds(500));
    assert_eq!(
        reg.hosts["a"].used.memory_mb, 11_000,
        "a report from before"
    );
    report.used.memory_mb = 11_000;
    report.disk_free_mb = Some(16_000);
    reg.heartbeat(report, t2 + Duration::seconds(2));
    assert_eq!(
        reg.hosts["a"].used.memory_mb, 11_000,
        "the host's figure, once"
    );
    assert_eq!(reg.hosts["a"].disk_free_mb, Some(16_000));
    assert!(reg.hosts["a"].holds.is_empty());
    // A hold never takes disk a host does not report, nor gives back more than it took.
    let t3 = reg.hold("b", 1000, 50_000, 0);
    assert_eq!(
        reg.hosts["b"].disk_free_mb, None,
        "b reports no disk figure"
    );
    reg.release("b", t3);
    assert_eq!(reg.hosts["b"].disk_free_mb, None);
}

/// A host whose pool is fully reserved by holds, or that reports 0 free, takes no new
/// namespace that needs disk; one that reports no figure is not held to it.
#[test]
fn a_full_disk_is_not_an_unreported_one() {
    let now = Utc::now();
    let p = Policy::default();
    let mut reg = Registry::default();
    reg.heartbeat(roomy("held", "fsn", 50_000, 5000), now);
    let (h, _) = placed(&mut reg, "t1", 512, 5000).unwrap();
    assert_eq!(h, "held");
    assert_eq!(reg.hosts["held"].disk_free_mb, Some(0), "fully reserved");
    assert_eq!(reg.place("t2", "", 512, 1, 0, &p), None);
    assert_eq!(
        reg.shortage("", 512, 1, 0, &p),
        Resource::Disk,
        "disk ran out"
    );
    assert_eq!(reg.host_shortage("held", 512, 1, 0), Some(Resource::Disk));
    let (free, largest) = reg.room(&p)["fsn"];
    assert_eq!((free.disk_mb, largest.disk_mb), (0, 0));

    // The same for a host that reports a full pool; its report gives room back.
    reg.heartbeat(roomy("zero", "fsn", 90_000, 0), now);
    assert_eq!(reg.hosts["zero"].disk_free_mb, Some(0));
    assert_eq!(reg.place("t3", "", 512, 1, 0, &p), None, "0 free refuses");
    reg.heartbeat(roomy("zero", "fsn", 90_000, 100), now);
    assert_eq!(reg.place("t3", "", 512, 1, 0, &p).as_deref(), Some("zero"));

    // A host with no figure is not held to disk, and a hold neither takes nor returns any.
    reg.heartbeat(host("none", 100_000, 0, 0), now);
    assert_eq!(reg.hosts["none"].disk_free_mb, None);
    reg.hosts.get_mut("zero").unwrap().disk_free_mb = Some(0);
    assert_eq!(
        reg.place("t4", "", 512, 1_000_000, 0, &p).as_deref(),
        Some("none")
    );
    let hold = reg.hold("none", 512, 1_000_000, 0);
    assert_eq!(reg.hosts["none"].disk_free_mb, None);
    reg.release("none", hold);
    assert_eq!(reg.hosts["none"].disk_free_mb, None);
}

/// A registry saved before `disk_free_mb` could tell a full pool from no figure kept 0 for
/// both, and the number only when there was one: it loads, the 0 as no figure.
#[test]
fn a_registry_saved_by_the_previous_fleet_still_loads() {
    let mut reg = Registry::default();
    reg.heartbeat(roomy("figure", "fsn", 1000, 7000), Utc::now());
    reg.heartbeat(host("zero", 1000, 0, 0), Utc::now());
    let mut saved = serde_json::to_value(&reg).unwrap();
    assert_eq!(saved["hosts"]["figure"]["disk_free_mb"], 7000);
    assert!(
        saved["hosts"]["zero"].get("disk_free_mb").is_none(),
        "no figure is not written"
    );
    // The previous fleet always wrote the field, `0` for no figure.
    saved["hosts"]["zero"]["disk_free_mb"] = 0.into();
    let path = std::env::temp_dir().join(format!("briqyard-registry-{}.json", std::process::id()));
    std::fs::write(&path, serde_json::to_vec(&saved).unwrap()).unwrap();
    let loaded = Registry::load(&path);
    std::fs::remove_file(&path).unwrap();
    let loaded = loaded.unwrap();
    assert_eq!(loaded.hosts["figure"].disk_free_mb, Some(7000));
    assert_eq!(loaded.hosts["zero"].disk_free_mb, None);
    // A record written without the field at all (older still) loads the same.
    saved["hosts"]["zero"]
        .as_object_mut()
        .unwrap()
        .remove("disk_free_mb");
    let loaded: Registry = serde_json::from_value(saved).unwrap();
    assert_eq!(loaded.hosts["zero"].disk_free_mb, None);
}

#[test]
fn unpin_releases_a_namespace_for_a_new_placement() {
    let now = Utc::now();
    let mut reg = Registry::default();
    reg.heartbeat(host("a", 100_000, 0, 0), now);
    reg.heartbeat(host("b", 100_000, 0, 0), now);
    let first = placed(&mut reg, "t1", 60_000, 0).unwrap().0;
    assert!(reg.pinned_at.contains_key("t1"));
    reg.unpin("t1");
    assert_eq!(reg.namespaces.get("t1"), None);
    assert!(!reg.pinned_at.contains_key("t1"));
    assert_ne!(
        placed(&mut reg, "t1", 10_000, 0).unwrap().0,
        first,
        "placed afresh, on the host with the most room"
    );
    reg.unpin("never-pinned");
}

#[test]
fn forget_drops_the_host_and_its_index() {
    let now = Utc::now();
    let mut reg = Registry::default();
    let mut a = host("a", 1000, 0, 1);
    a.namespaces = vec!["t1".into()];
    reg.heartbeat(a, now);
    reg.heartbeat(host("b", 1000, 0, 0), now);
    reg.machines.insert("m1".into(), "a".into());
    reg.machines.insert("m2".into(), "b".into());
    reg.endpoints.insert("e1".into(), "a".into());
    reg.namespaces.insert("t2".into(), "b".into());
    reg.forget("a");
    assert!(!reg.hosts.contains_key("a"));
    assert_eq!(reg.namespaces.get("t1"), None);
    assert_eq!(reg.namespaces.get("t2").map(String::as_str), Some("b"));
    assert_eq!(reg.machines.get("m1"), None);
    assert_eq!(reg.machines.get("m2").map(String::as_str), Some("b"));
    assert_eq!(reg.endpoints.get("e1"), None);
    assert_eq!(reg.listed().len(), 1);
    reg.forget("a");
    assert!(
        reg.retired_keys.is_empty(),
        "a host with no key leaves none"
    );
}

/// A forgotten host's pool key stays, found by its id beside the live hosts' (ADR 0035).
#[test]
fn a_forgotten_hosts_key_is_kept_for_its_backups() {
    let now = Utc::now();
    let mut reg = Registry::default();
    reg.heartbeat(host("a", 1000, 0, 0), now);
    reg.heartbeat(host("b", 1000, 0, 0), now);
    let (ka, _) = reg.pool_key("a").unwrap();
    let (kb, _) = reg.pool_key("b").unwrap();
    let id = |k: &PoolKey| briqyard_api::poolkey::id(k.expose()).unwrap();
    assert_eq!(reg.key_by_id(&id(&kb)), Some(("b".into(), kb.clone())));
    reg.forget("a");
    assert_eq!(reg.key_by_id(&id(&ka)), Some(("a".into(), ka.clone())));
    assert_eq!(reg.key_by_id(&"0".repeat(32)), None);
    let back: Registry = serde_json::from_slice(&serde_json::to_vec(&reg).unwrap()).unwrap();
    assert_eq!(back.key_by_id(&id(&ka)), Some(("a".into(), ka)));
}

#[test]
fn silent_hosts_go_down_and_come_back() {
    let now = Utc::now();
    let mut reg = Registry::default();
    reg.heartbeat(host("a", 1000, 0, 0), now - Duration::seconds(120));
    reg.sweep(&Policy::default(), now);
    assert_eq!(reg.hosts["a"].state, "down");
    reg.heartbeat(host("a", 1000, 0, 0), now);
    assert_eq!(reg.hosts["a"].state, "ready");
}
#[test]
fn cpu_holds_reserve_fractional_slots_and_cpu_full_hosts_are_not_placed() {
    let mut reg = Registry::default();
    let mut h = host("fraction", 4096, 0, 0);
    h.capacity.cpu_millis = Some(1000);
    reg.hosts.insert(h.id.clone(), h);
    let policy = Policy::default();
    let mut holds = Vec::new();
    for i in 0..4 {
        let namespace = format!("n{i}");
        assert_eq!(
            reg.place(&namespace, "", 128, 0, 250, &policy).as_deref(),
            Some("fraction")
        );
        holds.push(reg.hold("fraction", 128, 0, 250));
    }
    assert_eq!(reg.hosts["fraction"].used.cpu_millis(), 1000);
    assert!(reg.place("full", "", 128, 0, 250, &policy).is_none());
    assert_eq!(reg.shortage("", 128, 0, 250, &policy), Resource::Cpu);
    reg.release("fraction", holds[0]);
    assert_eq!(
        reg.place("freed", "", 128, 0, 250, &policy).as_deref(),
        Some("fraction")
    );
    reg.hosts.get_mut("fraction").unwrap().capacity.cpu_millis = None;
    assert!(reg.place("legacy", "", 128, 0, 250, &policy).is_none());
}

#[test]
fn placement_converts_guest_memory_per_candidate_not_per_fleet() {
    let mut reg = Registry::default();
    let mut protected = host("protected", 300, 0, 0);
    protected.memory_policy = Some(api::MemoryPolicy::CURRENT);
    reg.hosts.insert(protected.id.clone(), protected);
    reg.hosts.insert("legacy".into(), host("legacy", 200, 0, 0));
    assert_eq!(
        reg.place("n1", "", 128, 0, 1000, &Policy::default())
            .as_deref(),
        Some("legacy")
    );
    reg.hosts.remove("legacy");
    assert!(reg
        .place("n2", "", 128, 0, 1000, &Policy::default())
        .is_none());
    reg.hosts.get_mut("protected").unwrap().capacity.memory_mb = 384;
    assert_eq!(
        reg.place("n3", "", 128, 0, 1000, &Policy::default())
            .as_deref(),
        Some("protected")
    );
    assert_eq!(reg.hosts["protected"].reservation_mb(128), Some(384));
    assert_eq!(reg.hosts["protected"].reservation_mb(u32::MAX), None);
    assert_eq!(reg.hosts["protected"].reservation_mb(0), Some(0));
}

#[test]
fn physical_holds_reconcile_once_and_release_the_selected_charge() {
    let mut reg = Registry::default();
    let mut h = host("h", 4096, 512, 1);
    h.memory_policy = Some(api::MemoryPolicy::CURRENT);
    reg.hosts.insert("h".into(), h.clone());
    let physical = h.reservation_mb(256).unwrap();
    let id = reg.hold("h", physical, 0, 1000);
    assert_eq!(reg.hosts["h"].used.memory_mb, 1024);
    let now = Utc::now();
    reg.heartbeat(h.clone(), now);
    assert_eq!(
        reg.hosts["h"].used.memory_mb, 1024,
        "pending hold is physical already"
    );
    reg.release("h", id);
    assert_eq!(reg.hosts["h"].used.memory_mb, 512);
    let id = reg.hold("h", physical, 0, 1000);
    reg.made("h", id, now);
    h.used.memory_mb = 1024;
    reg.heartbeat(h, now + Duration::seconds(1));
    assert_eq!(
        reg.hosts["h"].used.memory_mb, 1024,
        "reported usage includes overhead already"
    );
    reg.release("h", id);
    assert_eq!(
        reg.hosts["h"].used.memory_mb, 1024,
        "a reflected hold must not be subtracted twice"
    );
}

#[test]
fn policy_change_with_outstanding_holds_and_unknown_policies_fail_closed() {
    let mut reg = Registry::default();
    let h = host("h", 4096, 0, 0);
    reg.hosts.insert("h".into(), h.clone());
    let held = reg.hold("h", 256, 0, 1000);
    let mut next = h;
    next.memory_policy = Some(api::MemoryPolicy::CURRENT);
    reg.heartbeat(next, Utc::now());
    assert!(reg.hosts["h"].pressure().is_some());
    assert!(reg
        .place("n", "", 256, 0, 1000, &Policy::default())
        .is_none());
    reg.release("h", held);
    assert!(reg.hosts["h"].pressure().is_none());
    assert_eq!(
        reg.place("n", "", 256, 0, 1000, &Policy::default())
            .as_deref(),
        Some("h")
    );
    reg.hosts.get_mut("h").unwrap().memory_policy = Some(api::MemoryPolicy {
        version: 2,
        vmm_overhead_mb: 256,
    });
    assert!(reg.hosts["h"].pressure().is_some());
    assert_eq!(reg.hosts["h"].reservation_mb(256), None);
}

#[test]
fn memory_policy_is_additive_in_legacy_records_and_retains_unknown_versions() {
    let h = host("h", 1024, 0, 0);
    let legacy = serde_json::to_value(&h).unwrap();
    assert!(legacy.get("memory_policy").is_none());
    let mut decoded: HostRec = serde_json::from_value(legacy).unwrap();
    assert_eq!(decoded.memory_policy, None);
    decoded.memory_policy = Some(api::MemoryPolicy {
        version: 99,
        vmm_overhead_mb: 1024,
    });
    let roundtrip: HostRec =
        serde_json::from_value(serde_json::to_value(decoded).unwrap()).unwrap();
    assert_eq!(roundtrip.memory_policy.unwrap().version, 99);
    assert!(roundtrip.pressure().is_some());
}

#[test]
fn a_class_is_placed_on_a_host_that_serves_it_and_default_avoids_nested() {
    let now = Utc::now();
    let mut reg = Registry::default();
    let mut with = host("with", 100_000, 50_000, 1);
    with.runtime_classes = vec![api::RuntimeClassInfo {
        name: "nested".into(),
        nested: true,
        ..Default::default()
    }];
    reg.heartbeat(with, now);
    reg.heartbeat(host("without", 100_000, 80_000, 1), now);
    let with_class = |class: &str| Policy {
        runtime_class: class.into(),
        ..Policy::default()
    };
    // `with` has the most room, and the only one that serves nested.
    assert_eq!(
        reg.place("t1", "", 512, 0, 0, &with_class("nested"))
            .as_deref(),
        Some("with")
    );
    assert_eq!(reg.place("t2", "", 512, 0, 0, &with_class("gvisor")), None);
    // A default namespace goes to `without` while it has room, whatever the memory says.
    assert_eq!(
        reg.place("t3", "", 512, 0, 0, &with_class("")).as_deref(),
        Some("without")
    );
    assert_eq!(
        reg.place("t4", "", 512, 0, 0, &with_class("default"))
            .as_deref(),
        Some("without")
    );
    // And to `with` when `without` has none.
    assert_eq!(
        reg.place("t5", "", 30_000, 0, 0, &with_class(""))
            .as_deref(),
        Some("with")
    );
    let h = &reg.hosts["without"];
    assert_eq!(h.without_class("t3", ""), None);
    assert_eq!(h.without_class("t3", "default"), None);
    assert_eq!(
        h.without_class("t3", "nested").as_deref(),
        Some("namespace t3 is on host without, which does not serve runtime class nested")
    );
    assert_eq!(reg.hosts["with"].without_class("t1", "nested"), None);
}

/// A heartbeat carries the boot gate's size and queue (ADR 0130); one from a daemon that sends
/// neither leaves no figure, so the host is never read as queueing.
#[test]
fn a_heartbeat_carries_the_boot_queue_and_an_old_daemon_sends_none() {
    let mut reg = Registry::default();
    let mut report = host("a", 100_000, 0, 0);
    report.boots_at_once = Some(36);
    report.boot_queue = Some(70);
    reg.heartbeat(report, Utc::now());
    assert_eq!(reg.hosts["a"].boots_at_once, Some(36));
    assert_eq!(reg.hosts["a"].boot_queue, Some(70));
    assert_eq!(
        reg.hosts["a"].to_api().boot_queue,
        Some(70),
        "the host view"
    );
    reg.heartbeat(host("a", 100_000, 0, 0), Utc::now());
    assert_eq!(reg.hosts["a"].boots_at_once, None);
    assert_eq!(reg.hosts["a"].boot_queue, None);
}

/// A heartbeat body from a daemon older than ADR 0130 parses, and a registry saved before it
/// loads with no figures.
#[test]
fn a_body_and_a_record_without_the_boot_figures_parse() {
    let req: api::RegisterHostRequest = serde_json::from_value(serde_json::json!({
        "id": "h1", "url": "http://h1:7420",
        "capacity": {"memory_mb": 1000, "vcpus": 4}, "used": {"memory_mb": 0, "vcpus": 0},
        "machines": 0
    }))
    .unwrap();
    assert_eq!((req.boots_at_once, req.boot_queue), (None, None));
    let mut value = serde_json::to_value(host("h1", 1000, 0, 0)).unwrap();
    assert!(
        value.get("boot_queue").is_none(),
        "absent figures are not written"
    );
    value.as_object_mut().unwrap().remove("boots_at_once");
    let rec: HostRec = serde_json::from_value(value).unwrap();
    assert_eq!((rec.boots_at_once, rec.boot_queue), (None, None));
}

#[test]
fn a_new_namespace_goes_to_the_lowest_share_of_memory_used() {
    let now = Utc::now();
    let mut reg = Registry::default();
    // The big host has the most free memory but carries 30 %; the small one is empty.
    reg.heartbeat(host("big", 120_000, 36_000, 3), now);
    reg.heartbeat(host("small", 55_000, 0, 0), now);
    let p = Policy::default();
    assert_eq!(reg.place("t1", "", 512, 0, 0, &p).as_deref(), Some("small"));
}

#[test]
fn equal_shares_go_to_the_most_free_memory_then_the_lowest_id() {
    let now = Utc::now();
    let mut reg = Registry::default();
    reg.heartbeat(host("b", 50_000, 25_000, 1), now);
    reg.heartbeat(host("a", 100_000, 50_000, 1), now);
    let p = Policy::default();
    assert_eq!(reg.place("t1", "", 512, 0, 0, &p).as_deref(), Some("a"));
    let mut reg = Registry::default();
    reg.heartbeat(host("b", 100_000, 50_000, 1), now);
    reg.heartbeat(host("a", 100_000, 50_000, 1), now);
    assert_eq!(reg.place("t1", "", 512, 0, 0, &p).as_deref(), Some("a"));
}

#[test]
fn a_burst_of_holds_spreads_across_hosts_by_share() {
    let now = Utc::now();
    let mut reg = Registry::default();
    reg.heartbeat(host("big", 100_000, 0, 0), now);
    reg.heartbeat(host("small", 50_000, 0, 0), now);
    let mut counts = std::collections::BTreeMap::new();
    for i in 0..9 {
        let (h, _) = placed(&mut reg, &format!("t{i}"), 10_000, 0).unwrap();
        *counts.entry(h).or_insert(0) += 1;
    }
    // Shares stay within one machine of each other: 6 on the big host, 3 on the small one.
    assert_eq!(counts["big"], 6);
    assert_eq!(counts["small"], 3);
}

#[test]
fn nested_preference_still_comes_before_the_share() {
    let now = Utc::now();
    let mut reg = Registry::default();
    let mut with = host("with", 100_000, 0, 0);
    with.runtime_classes = vec![api::RuntimeClassInfo {
        name: "nested".into(),
        nested: true,
        ..Default::default()
    }];
    reg.heartbeat(with, now);
    reg.heartbeat(host("without", 100_000, 60_000, 1), now);
    assert_eq!(
        reg.place("t1", "", 512, 0, 0, &Policy::default())
            .as_deref(),
        Some("without")
    );
}

#[test]
fn a_host_without_capacity_never_divides_by_zero_and_loses() {
    use std::cmp::Ordering;
    let zero = host("z", 0, 0, 0);
    let full = host("f", 100, 100, 0);
    let some = host("s", 100, 99, 0);
    assert_eq!(zero.load_order(&some, &[]), Ordering::Less);
    assert_eq!(some.load_order(&zero, &[]), Ordering::Greater);
    // Equal share (full, 1/1): free memory ties at 0, the lower id wins.
    assert_eq!(zero.load_order(&full, &[]), Ordering::Less);
    assert_eq!(full.load_order(&zero, &[]), Ordering::Greater);
    // Very large figures do not overflow: a is at (N-1)/N, b at (N-2)/(N-1), so b is emptier.
    let a = host("a", u32::MAX, u32::MAX - 1, 0);
    let b = host("b", u32::MAX - 1, u32::MAX - 2, 0);
    assert_eq!(a.load_order(&b, &[]), Ordering::Less);
    // The order is antisymmetric.
    for (x, y) in [
        (&zero, &some),
        (&zero, &full),
        (&a, &b),
        (&some, &full),
        (&a, &a),
    ] {
        assert_eq!(x.load_order(y, &[]), y.load_order(x, &[]).reverse());
    }
}

#[test]
fn an_empty_draining_host_loses_to_a_loaded_ready_one() {
    let now = Utc::now();
    let mut reg = Registry::default();
    reg.heartbeat(host("empty", 100_000, 0, 0), now);
    reg.heartbeat(host("loaded", 100_000, 80_000, 1), now);
    reg.hosts.get_mut("empty").unwrap().state = "draining".into();
    assert_eq!(
        reg.place("t1", "", 512, 0, 0, &Policy::default())
            .as_deref(),
        Some("loaded")
    );
}

/// A true `avoid` condition, as a probe of the daemon reports it.
fn avoid(status: bool) -> Condition {
    Condition {
        effect: Some(api::ConditionEffect::Avoid),
        message: "GET http://127.0.0.1:9/health: connection refused, 3 misses".into(),
        ..condition("registry", status)
    }
}

/// A second choice is taken only once no other host can take the namespace (ADR 0184): a
/// preference, so a suspect or avoided host still ranks below it, and it is never refused.
#[test]
fn a_new_namespace_takes_a_second_choice_host_only_when_the_others_cannot() {
    let now = Utc::now();
    let mut reg = Registry::default();
    reg.heartbeat(host("a", 100_000, 0, 0), now);
    reg.heartbeat(host("b", 100_000, 60_000, 6), now);
    let policy = |ids: &[&str]| Policy {
        second_choice_hosts: ids.iter().map(|id| id.to_string()).collect(),
        ..Policy::default()
    };
    let placed = |reg: &mut Registry, namespace: &str, p: &Policy| {
        reg.place(namespace, "", 512, 0, 0, p).unwrap()
    };
    // Nothing listed, every host listed or an id no host has: the lowest share.
    for (namespace, ids) in [("t1", &[][..]), ("t2", &["a", "b"]), ("t3", &["gone"])] {
        assert_eq!(placed(&mut reg, namespace, &policy(ids)), "a", "{ids:?}");
    }
    let p = policy(&["a"]);
    assert_eq!(placed(&mut reg, "t4", &p), "b");
    // At the ceiling, b takes nothing new: the second choice does.
    reg.hosts.get_mut("b").unwrap().used.memory_mb = 85_000;
    assert_eq!(placed(&mut reg, "t5", &p), "a");
    // Under the ceiling without the room asked for: the same.
    reg.hosts.get_mut("b").unwrap().used.memory_mb = 84_000;
    assert_eq!(reg.place("t6", "", 20_000, 0, 0, &p).as_deref(), Some("a"));
    // An avoided host and a suspect one lose to a second choice.
    reg.hosts.get_mut("b").unwrap().conditions = vec![avoid(true)];
    assert_eq!(placed(&mut reg, "t7", &p), "a");
    reg.hosts.get_mut("b").unwrap().conditions.clear();
    reg.hosts.get_mut("b").unwrap().suspect = true;
    assert_eq!(placed(&mut reg, "t8", &p), "a");
    // A namespace stays where it is, listed or not.
    assert_eq!(placed(&mut reg, "t4", &policy(&["b"])), "b");
}

#[test]
fn a_new_namespace_prefers_a_host_that_is_not_avoided_but_still_lands_on_one() {
    let now = Utc::now();
    let mut reg = Registry::default();
    let mut emptier = host("a", 100_000, 10_000, 1);
    emptier.conditions = vec![avoid(true)];
    reg.heartbeat(emptier, now);
    reg.heartbeat(host("b", 100_000, 60_000, 6), now);
    let p = Policy::default();
    assert!(reg.hosts["a"].avoided());
    assert!(reg.hosts["a"].pressure().is_none(), "not a pressure");
    assert!(reg.hosts["a"].takes_new_namespaces(&p));
    assert_eq!(reg.place("t1", "", 512, 0, 0, &p).as_deref(), Some("b"));
    // Every host avoided: the share decides again.
    reg.hosts.get_mut("b").unwrap().conditions = vec![avoid(true)];
    assert_eq!(reg.place("t2", "", 512, 0, 0, &p).as_deref(), Some("a"));
    // A host whose probe recovered counts as before.
    reg.hosts.get_mut("b").unwrap().conditions = vec![avoid(false)];
    assert_eq!(reg.place("t3", "", 512, 0, 0, &p).as_deref(), Some("b"));
}

#[test]
fn a_new_namespace_prefers_a_host_that_is_not_suspect_but_still_lands_on_one() {
    let now = Utc::now();
    let mut reg = Registry::default();
    reg.heartbeat(host("a", 100_000, 10_000, 1), now);
    reg.heartbeat(host("b", 100_000, 60_000, 6), now);
    let p = Policy::default();
    reg.mark_suspect("a", "read");
    assert!(
        reg.hosts["a"].takes_new_namespaces(&p),
        "a suspect is not a refusal"
    );
    assert_eq!(reg.place("t1", "", 512, 0, 0, &p).as_deref(), Some("b"));
    // Every host suspect: the share decides again.
    reg.mark_suspect("b", "read");
    assert_eq!(reg.place("t2", "", 512, 0, 0, &p).as_deref(), Some("a"));
}

#[test]
fn a_suspect_ranks_below_an_avoided_host_that_is_reachable() {
    let now = Utc::now();
    let mut reg = Registry::default();
    let mut avoided = host("a", 100_000, 60_000, 6);
    avoided.conditions = vec![avoid(true)];
    reg.heartbeat(avoided, now);
    reg.heartbeat(host("b", 100_000, 10_000, 1), now);
    reg.mark_suspect("b", "read");
    assert_eq!(
        reg.place("t1", "", 512, 0, 0, &Policy::default())
            .as_deref(),
        Some("a")
    );
}

#[test]
fn a_heartbeat_or_an_answer_clears_a_suspect() {
    let now = Utc::now();
    let mut reg = Registry::default();
    reg.heartbeat(host("a", 100_000, 10_000, 1), now);
    reg.mark_suspect("a", "read");
    assert!(reg.hosts["a"].suspect);
    reg.heartbeat(host("a", 100_000, 10_000, 1), now);
    assert!(!reg.hosts["a"].suspect);
    reg.mark_suspect("a", "read");
    reg.mark_heard("a", "read");
    assert!(!reg.hosts["a"].suspect);
    // Nothing about a host the fleet does not know.
    reg.mark_suspect("nobody", "read");
}

#[test]
fn a_namespace_pinned_to_a_suspect_host_stays() {
    let now = Utc::now();
    let mut reg = Registry::default();
    reg.heartbeat(host("a", 100_000, 10_000, 1), now);
    reg.heartbeat(host("b", 100_000, 1_000, 0), now);
    reg.pin("t1", "a");
    reg.mark_suspect("a", "read");
    assert_eq!(
        reg.place("t1", "", 512, 0, 0, &Policy::default())
            .as_deref(),
        Some("a")
    );
}

#[test]
fn a_namespace_pinned_to_an_avoided_host_stays_and_may_create() {
    let now = Utc::now();
    let mut reg = Registry::default();
    reg.heartbeat(host("a", 100_000, 10_000, 1), now);
    reg.heartbeat(host("b", 100_000, 60_000, 6), now);
    let p = Policy::default();
    assert_eq!(reg.place("t1", "", 512, 0, 0, &p).as_deref(), Some("a"));
    reg.hosts.get_mut("a").unwrap().conditions = vec![avoid(true)];
    assert_eq!(reg.place("t1", "", 512, 0, 0, &p).as_deref(), Some("a"));
    assert!(
        reg.hosts["a"].pressure().is_none(),
        "creates are not refused"
    );
    // A pressure still refuses.
    reg.hosts.get_mut("a").unwrap().conditions =
        vec![avoid(true), condition(api::condition::DISK_PRESSURE, true)];
    assert!(reg.hosts["a"].pressure().is_some());
}

#[test]
fn a_condition_without_an_effect_is_a_pressure() {
    let old =
        r#"{"type":"disk_pressure","status":true,"since":"2026-11-01T00:00:00Z","message":"m"}"#;
    let c: Condition = serde_json::from_str(old).unwrap();
    assert_eq!(c.effect, None);
    assert!(api::under_pressure(std::slice::from_ref(&c)).is_some());
    assert!(!api::avoided(std::slice::from_ref(&c)));
    assert!(!serde_json::to_string(&c).unwrap().contains("effect"));
    let new = r#"{"type":"registry","status":true,"since":"2026-11-01T00:00:00Z","message":"m","effect":"avoid"}"#;
    let c: Condition = serde_json::from_str(new).unwrap();
    assert!(api::under_pressure(std::slice::from_ref(&c)).is_none());
    assert!(api::avoided(&[c]));
}
