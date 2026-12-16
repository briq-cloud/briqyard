use super::*;
use std::cell::Cell;

fn setup() -> (tempfile::TempDir, Store, Protection) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let protection = Protection::load(&store).unwrap();
    (dir, store, protection)
}

fn target(machine: &str) -> Target {
    Target {
        host: "h_test".into(),
        machine: machine.into(),
        namespace: "n_test".into(),
        run: "r_test".into(),
        placement: "p_test".into(),
    }
}

fn alive(live: &[&str]) -> Option<HashSet<String>> {
    Some(live.iter().map(|name| (*name).into()).collect())
}

fn put(protection: &mut Protection, store: &Store, id: &str, expiry: u64, machines: &[&str]) {
    let targets: Vec<_> = machines.iter().map(|name| target(name)).collect();
    protection
        .accept(store, id, &targets, expiry, EARLY_TEST_CLOCK)
        .unwrap();
}

fn keys(protection: &Protection) -> Vec<&str> {
    protection.receipts.keys().map(String::as_str).collect()
}

#[tokio::test]
async fn pending_installation_shared_grants_and_continuations_survive_elapsed_lifetimes() {
    let h = crate::machine::tests::harness("10.64.0.0/22", 4096).await;
    let store = &h.m.inner.store;
    let state = &h.m.inner.idle_protection;
    let installer = {
        let mut idle = state.lock().unwrap();
        for id in ["a_schema", "initial", "next", "later", "installing"] {
            put(&mut idle, store, id, 10_000, &["gone"]);
        }
        idle.settle_drained();
        idle.pins.hold("installing")
    };
    let first = h.m.pin_execution_receipt("op1", "initial").unwrap();
    let second = h.m.pin_execution_receipt("op2", "initial").unwrap();
    for id in ["next", "later"] {
        h.m.pin_continuation_receipt("op1", id).unwrap();
    }
    let sweep = || {
        let mut idle = state.lock().unwrap();
        idle.retire(
            store,
            Retirement::new(95_000, &|| alive(&[])),
            Instant::now(),
        )
        .unwrap();
        idle.receipts.keys().cloned().collect::<Vec<_>>()
    };
    assert_eq!(
        sweep(),
        ["a_schema", "initial", "installing", "later", "next"]
    );
    drop(installer);
    drop(second);
    assert_eq!(sweep(), ["a_schema", "initial", "later", "next"]);
    assert!(state
        .lock()
        .unwrap()
        .accept(
            store,
            "initial",
            &[target("gone")],
            100_000,
            EARLY_TEST_CLOCK
        )
        .is_err());
    drop(first);
    assert_eq!(sweep(), ["a_schema"]);
    assert!(h.m.pin_continuation_receipt("op1", "a_schema").is_err());
}

#[test]
fn tied_multi_target_maxima_and_strongest_schema_survive_marker_loss() {
    let (dir, store, mut protection) = setup();
    put(&mut protection, &store, "a_schema", 10_000, &["m_gone"]);
    protection.require_renewable(&store, "a_schema").unwrap();
    for id in ["b_first", "c_tied"] {
        put(&mut protection, &store, id, 30_000, &["m_disk", "m_memory"]);
    }
    put(&mut protection, &store, "d_memory", 35_000, &["m_memory"]);
    put(&mut protection, &store, "e_gone", 36_000, &["m_other_gone"]);
    std::fs::write(store.dir(MACHINES).join("m_disk.json"), b"{}").unwrap();
    std::fs::remove_file(dir.path().join("meta/required-assignment-protocol.json")).unwrap();

    protection.settle_drained();
    protection
        .retire(
            &store,
            Retirement::new(50_000, &|| alive(&["m_memory"])),
            Instant::now(),
        )
        .unwrap();

    let reopened = Protection::load(&store).unwrap();
    assert_eq!(keys(&reopened), ["a_schema", "b_first", "d_memory"]);
    assert_eq!(reopened.ends["m_disk"], 30_000);
    assert_eq!(reopened.ends["m_memory"], 35_000);
    assert!(!reopened.ends.contains_key("m_other_gone"));
    assert_eq!(reopened.recovery_millis(), 80_000);
    assert_eq!(protection.ends, reopened.ends);
    assert_eq!(protection.bytes, reopened.bytes);
    assert!(protection.monotonic_ends().is_some());
    assert_eq!(
        crate::assignment_compatibility::requirement(dir.path()).unwrap(),
        crate::assignment_compatibility::Requirement::RenewableExecution
    );
}

#[test]
fn missing_monotonic_end_and_pending_renewable_envelope_retain_receipts() {
    let (_dir, store, mut protection) = setup();
    let begin = Instant::now();
    for (id, expiry) in [
        ("a_schema", 10_000),
        ("b_edge", 50_000),
        ("c_unknown", 40_000),
        ("d_pending", 40_000),
    ] {
        put(&mut protection, &store, id, expiry, &["m_gone"]);
    }
    protection.require_renewable(&store, "a_schema").unwrap();
    protection.note_end("b_edge", begin);
    protection.note_end("d_pending", begin + Duration::from_secs(60));
    protection
        .renew_until(&store, "d_pending", begin + Duration::from_secs(80))
        .unwrap();
    protection
        .retire(
            &store,
            Retirement::new(55_000, &|| alive(&[])),
            begin + Duration::from_secs(70),
        )
        .unwrap();
    assert_eq!(
        keys(&protection),
        ["a_schema", "b_edge", "c_unknown", "d_pending"]
    );
    protection
        .retire(
            &store,
            Retirement::new(55_001, &|| alive(&[])),
            begin + Duration::from_secs(80),
        )
        .unwrap();
    assert_eq!(keys(&protection), ["a_schema", "c_unknown", "d_pending"]);
    protection
        .retire(
            &store,
            Retirement::new(55_001, &|| alive(&[])),
            begin + Duration::from_secs(86),
        )
        .unwrap();
    assert_eq!(keys(&protection), ["a_schema", "c_unknown"]);
}

#[test]
fn missing_qualified_clock_cannot_commit_a_retirement_bound() {
    let (_dir, store, mut protection) = setup();
    put(&mut protection, &store, "a_anchor", 10_000, &["m_live"]);
    put(&mut protection, &store, "b_redundant", 10_000, &["m_live"]);
    protection.settle_drained();
    protection.accepted_since_sweep = SWEEP_EVERY;
    let mut fence = ExecutionFence::load(&store).unwrap();
    let snapshot = fence.snapshot(&store, &["n_test".into()], 10_000).unwrap();
    let error = commit_namespace_protection(
        &mut fence,
        &store,
        &snapshot,
        20_000,
        Err(anyhow!("qualified execution clock unavailable")),
    )
    .unwrap_err();
    assert!(error
        .to_string()
        .contains("qualified execution clock unavailable"));
    assert!(!ExecutionFence::load(&store).unwrap().has_protection());
    assert_eq!(
        keys(&Protection::load(&store).unwrap()),
        ["a_anchor", "b_redundant"]
    );
}

#[test]
fn byte_pressure_sweeps_without_waiting_for_the_batch() {
    let (_dir, store, mut protection) = setup();
    put(&mut protection, &store, "a_anchor", 10_000, &["m_live"]);
    put(&mut protection, &store, "b_redundant", 10_000, &["m_live"]);
    protection.settle_drained();
    assert!(protection.accepted_since_sweep < SWEEP_EVERY);
    protection.bytes = MAX_TOTAL_BYTES;

    protection
        .accept(
            &store,
            "c_new",
            &[target("m_live")],
            20_000,
            Retirement::new(16_000, &|| alive(&["m_live"])),
        )
        .unwrap();

    let reopened = Protection::load(&store).unwrap();
    assert_eq!(keys(&reopened), ["a_anchor", "c_new"]);
    assert_eq!(protection.bytes, reopened.bytes);
    assert_eq!(protection.accepted_since_sweep, 1);
}

#[test]
fn reopened_subcap_store_sweeps_on_the_first_qualified_grant() {
    let (_dir, store, _) = setup();
    for n in 0..SWEEP_EVERY {
        let admission = format!("legacy_{n:04}");
        let path = store.dir(KIND).join(format!("{admission}.json"));
        std::fs::write(
            path,
            serde_json::to_vec(&Receipt {
                admission,
                targets: vec![target("m_live")],
                expires_at_ms: 10_000,
                operation_envelope_ms: None,
            })
            .unwrap(),
        )
        .unwrap();
    }
    let mut protection = Protection::load(&store).unwrap();
    protection.settle_drained();
    protection
        .accept(
            &store,
            "new",
            &[target("m_live")],
            20_000,
            Retirement::new(16_000, &|| alive(&["m_live"])),
        )
        .unwrap();
    assert_eq!(
        keys(&Protection::load(&store).unwrap()),
        ["legacy_0000", "new"]
    );
}

#[test]
fn batch_sweeps_bound_steady_state_with_dead_machine_churn() {
    let (_dir, store, mut protection) = setup();
    let scans = Cell::new(0);
    let live = || {
        scans.set(scans.get() + 1);
        alive(&["m_live"])
    };
    let past = Instant::now() - Duration::from_secs(6);
    for n in 0..=SWEEP_EVERY * 3 {
        let id = format!("grant_{n:04}");
        let expiry = 20_000 + n as u64 * 10_000;
        protection
            .accept(
                &store,
                &id,
                &[target("m_live"), target(&format!("m_dead_{n:04}"))],
                expiry,
                Retirement::new(expiry - 1_000, &live),
            )
            .unwrap();
        protection.note_end(&id, past);
        assert!(protection.receipts.len() <= SWEEP_EVERY + 2);
    }
    assert_eq!(scans.get(), 3);
    let reopened = Protection::load(&store).unwrap();
    assert_eq!(reopened.receipts.len(), 3);
    assert_eq!(
        reopened.ends["m_live"],
        20_000 + SWEEP_EVERY as u64 * 30_000
    );
    assert!(!reopened.ends.contains_key("m_dead_0001"));
    assert!(protection.monotonic_ends().is_some());
}

#[test]
fn absent_machine_coverage_needs_a_snapshot_and_sync_before_unlink() {
    let (_dir, store, mut protection) = setup();
    put(&mut protection, &store, "a_anchor", 10_000, &["m_live"]);
    put(&mut protection, &store, "b_removed", 20_000, &["m_removed"]);
    let machine = store.dir(MACHINES).join("m_removed.json");
    std::fs::write(&machine, b"{}").unwrap();
    store.sync_dir(MACHINES).unwrap();
    std::fs::remove_file(machine).unwrap();
    protection.settle_drained();
    protection
        .retire(&store, Retirement::new(39_000, &|| None), Instant::now())
        .unwrap();
    assert_eq!(keys(&protection), ["a_anchor", "b_removed"]);

    store.fail_sync_after.store(1, Relaxed);
    store.fail_next_sync.store(true, Relaxed);
    protection.accepted_since_sweep = SWEEP_EVERY;
    assert!(protection
        .accept(
            &store,
            "new",
            &[target("m_live")],
            50_000,
            Retirement::new(39_000, &|| alive(&["m_live"])),
        )
        .is_err());
    assert!(!protection.handover_ready());
    assert_eq!(
        keys(&Protection::load(&store).unwrap()),
        ["a_anchor", "b_removed"]
    );
}

#[test]
fn interrupted_unlink_or_directory_sync_poison_without_losing_coverage_on_reload() {
    for fail_unlink in [true, false] {
        let (_dir, store, mut protection) = setup();
        for (id, expiry) in [
            ("a_schema", 10_000),
            ("b_older", 20_000),
            ("c_old", 22_000),
            ("z_max", 25_000),
        ] {
            put(&mut protection, &store, id, expiry, &["m_live"]);
        }
        protection.require_renewable(&store, "a_schema").unwrap();
        protection.settle_drained();
        let receipt = store.dir(KIND).join("c_old.json");
        let saved = store.dir(KIND).join("c_old.saved");
        if fail_unlink {
            std::fs::rename(&receipt, &saved).unwrap();
        } else {
            store.fail_sync_after.store(1, Relaxed);
            store.fail_next_sync.store(true, Relaxed);
        }
        protection.accepted_since_sweep = SWEEP_EVERY;
        assert!(protection
            .accept(
                &store,
                "new",
                &[target("m_live")],
                50_000,
                Retirement::new(39_000, &|| alive(&["m_live"])),
            )
            .is_err());
        assert!(!protection.handover_ready());
        assert_eq!(keys(&protection), ["a_schema", "b_older", "c_old", "z_max"]);
        assert!(protection.monotonic_ends().is_some());
        assert!(protection
            .accept(
                &store,
                "next",
                &[target("m_live")],
                60_000,
                EARLY_TEST_CLOCK
            )
            .is_err());
        if fail_unlink {
            std::fs::rename(saved, receipt).unwrap();
        }
        let reopened = Protection::load(&store).unwrap();
        assert_eq!(reopened.ends["m_live"], 25_000);
        assert_eq!(reopened.recovery_millis(), 80_000);
        assert_eq!(reopened.receipts.contains_key("c_old"), fail_unlink);
        assert!(!reopened.receipts.contains_key("b_older"));
        assert!(!reopened.receipts.contains_key("new"));
    }
}

#[test]
fn retired_id_accepts_fresh_expiry_but_reopened_fence_rejects_old_request() {
    let (_dir, store, mut protection) = setup();
    let mut fence = ExecutionFence::load(&store).unwrap();
    let snapshot = fence.snapshot(&store, &["n_test".into()], 10_000).unwrap();
    let old_expiry = 30_000;
    let targets = [target("m_live")];
    fence
        .protect(&store, &snapshot, old_expiry, 10_000)
        .unwrap();
    put(&mut protection, &store, "a_schema", 20_000, &["m_live"]);
    put(&mut protection, &store, "reuse", old_expiry, &["m_live"]);
    fence.protect(&store, &snapshot, 40_000, 10_000).unwrap();
    put(&mut protection, &store, "z_cover", 40_000, &["m_live"]);
    assert!(protection
        .accept(&store, "reuse", &targets, 50_000, EARLY_TEST_CLOCK)
        .is_err());

    let committed_lower = old_expiry + CLOCK_UNCERTAINTY_MS + 1;
    let new_end = fence
        .protect(&store, &snapshot, 45_000, committed_lower)
        .unwrap();
    protection.settle_drained();
    protection.accepted_since_sweep = SWEEP_EVERY;
    protection
        .accept(
            &store,
            "trigger",
            &targets,
            45_000,
            Retirement::new(committed_lower, &|| alive(&["m_live"])),
        )
        .unwrap();
    protection.note_end("trigger", new_end);
    assert!(!protection.receipts.contains_key("reuse"));

    drop(fence);
    let mut fence = ExecutionFence::load(&store).unwrap();
    let mut reopened = Protection::load(&store).unwrap();
    assert!(!reopened.receipts.contains_key("reuse"));
    let clock_boundary = committed_lower - CLOCK_UNCERTAINTY_MS;
    assert_eq!(
        fence
            .protect(&store, &snapshot, old_expiry, clock_boundary)
            .unwrap_err()
            .to_string(),
        "invalid namespace protection deadline"
    );
    assert_eq!(
        fence
            .protect(&store, &snapshot, old_expiry, clock_boundary - 1)
            .unwrap_err()
            .to_string(),
        "namespace fence clock rollback"
    );
    let fresh_end = fence
        .protect(&store, &snapshot, 50_000, clock_boundary)
        .unwrap();
    reopened
        .accept(
            &store,
            "reuse",
            &targets,
            50_000,
            Retirement::new(clock_boundary, &|| alive(&["m_live"])),
        )
        .unwrap();
    reopened.note_end("reuse", fresh_end);
    assert_eq!(
        Protection::load(&store).unwrap().receipts["reuse"].expires_at_ms,
        50_000
    );
}
