//! ADR 0168. The fixture's anchors: permit, prepared and lease expire at 1,040 s, the
//! operation's protection at 1,050 s, its deadline at 1,090 s, the delegation at 1,050 s and
//! the allocations at 1,060 s. With one second of uncertainty, a record anchored at `A`
//! seconds goes at the first action whose clock is `A + 3,601`.
use super::active_tests::{active, continuation, extended, later, setup, setup_as, verify};
use super::*;
use crate::execution::admission::host_retirement::retire;

const ALL_ANCHORS_PAST: u64 = 4_691;

fn at(now: u64) -> Clock {
    Clock {
        now,
        uncertainty: 1,
    }
}

/// A later qualified action that only moves the floor, as every host action does.
fn advance(j: &mut Journal, now: u64) {
    let mut next = State::clone(&j.state);
    next.clock_floor = now;
    j.commit(next, Some(at(now))).unwrap();
}

fn units(j: &Journal) -> (usize, usize, usize) {
    (
        j.state.admissions.len(),
        j.state.prepared.len(),
        j.state.active_operations.len(),
    )
}

fn host_path(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path().join("host")
}

fn admission(f: &Fixture, id: &str, exp: u64) -> Admission {
    let mut permit = f.permit.clone();
    permit.admission = id.into();
    permit.exp = exp;
    Admission {
        permit,
        status: Status::Finished,
    }
}

fn bulk(j: &mut Journal, f: &Fixture, count: usize, exp: u64) {
    let mut next = State::clone(&j.state);
    for index in 0..count {
        next.admissions.insert(
            format!("old-{index:08}"),
            admission(f, &format!("old-{index:08}"), exp),
        );
    }
    j.persist(next).unwrap();
}

#[test]
fn a_finished_exec_leaves_once_every_anchor_and_the_margin_passed() {
    let dir = tempfile::tempdir().unwrap();
    let (mut j, f, b, p) = setup(&host_path(&dir));
    active(&mut j, &f, &b, &p);
    j.finish(&f.permit, later()).unwrap();
    assert_eq!(units(&j), (1, 1, 1));
    advance(&mut j, ALL_ANCHORS_PAST - 1);
    assert_eq!(
        units(&j),
        (1, 1, 1),
        "the deadline plus the margin is not past yet"
    );
    advance(&mut j, ALL_ANCHORS_PAST);
    assert_eq!(units(&j), (0, 0, 0));
    assert_eq!(j.status(&b.admission).unwrap(), None);
    assert!(j.active_operation(&b.admission).unwrap().is_none());
}

#[test]
fn a_retired_permit_stays_refused_by_expiry_the_floor_and_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = host_path(&dir);
    let (mut j, f, b, p) = setup(&path);
    active(&mut j, &f, &b, &p);
    advance(&mut j, 5_000);
    assert_eq!(units(&j), (0, 0, 0));
    assert!(matches!(
        j.consume(&f.bundle(), at(5_000)),
        Err(Error::Binding)
    ));
    assert!(
        matches!(j.consume(&f.bundle(), later()), Err(Error::Binding)),
        "a clock that went back cannot revive it"
    );
    assert!(matches!(
        j.finish(&f.permit, at(5_000)),
        Err(Error::Binding)
    ));
    assert!(j
        .acknowledge_active_operation(&b.admission, at(5_000))
        .is_err());
    let instance = j.instance().to_owned();
    drop(j);
    let mut j = Journal::open(&path, Role::Host("host-1".into())).unwrap();
    let reopened = j.instance().to_owned();
    assert_ne!(reopened, instance);
    assert!(
        matches!(
            j.fence(
                &f.permit.authority,
                &f.permit.authority_epoch,
                &reopened,
                at(5_001)
            ),
            Err(Error::Binding)
        ),
        "the epoch of the retired permit stays retired"
    );
}

#[test]
fn a_late_continuation_of_a_retired_operation_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (mut j, f, b, p) = setup(&host_path(&dir));
    active(&mut j, &f, &b, &p);
    let p2 = extended(&mut j, &p);
    let verified = verify(&f, &continuation(&b, &p2), &b).unwrap();
    advance(&mut j, 5_000);
    assert!(j.continue_operation(&verified, at(5_000)).is_err());
}

#[test]
fn one_live_anchor_keeps_the_whole_unit() {
    for anchor in [
        "permit",
        "prepared",
        "lease",
        "deadline",
        "protection",
        "forever",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (mut j, f, b, p) = setup(&host_path(&dir));
        active(&mut j, &f, &b, &p);
        let mut next = State::clone(&j.state);
        let id = b.admission.clone();
        next.admissions.get_mut(&id).unwrap().permit.exp = 0;
        next.prepared.get_mut(&id).unwrap().expires_at = 0;
        let op = next.active_operations.get_mut(&id).unwrap();
        op.lease_expires_at = 0;
        op.binding.operation_deadline_ms = 0;
        op.protection.expires_at_ms = 0;
        match anchor {
            "permit" => next.admissions.get_mut(&id).unwrap().permit.exp = 2_000,
            "prepared" => next.prepared.get_mut(&id).unwrap().expires_at = 2_000,
            "lease" => op.lease_expires_at = 2_000,
            "deadline" => op.binding.operation_deadline_ms = 2_000_000,
            "protection" => op.protection.expires_at_ms = 2_000_000,
            _ => next.admissions.get_mut(&id).unwrap().permit.exp = u64::MAX,
        }
        j.commit(next, None).unwrap();
        advance(&mut j, 5_600);
        assert_eq!(units(&j), (1, 1, 1), "{anchor}");
        advance(&mut j, 5_602);
        assert_eq!(
            units(&j),
            if anchor == "forever" {
                (1, 1, 1)
            } else {
                (0, 0, 0)
            },
            "{anchor}"
        );
    }
}

#[test]
fn units_missing_a_record_retire_by_the_anchors_they_have() {
    // Prepared, never consumed.
    let dir = tempfile::tempdir().unwrap();
    let (mut j, ..) = setup(&host_path(&dir));
    assert_eq!(units(&j), (0, 1, 0));
    advance(&mut j, 4_640);
    assert_eq!(units(&j), (0, 1, 0));
    advance(&mut j, 4_641);
    assert_eq!(units(&j), (0, 0, 0));

    // A registration cleared `prepared`; a non-renewable exec has no active operation.
    for keep in ["admission and operation", "admission only"] {
        let dir = tempfile::tempdir().unwrap();
        let (mut j, f, b, p) = setup(&host_path(&dir));
        active(&mut j, &f, &b, &p);
        let mut next = State::clone(&j.state);
        next.prepared.clear();
        if keep == "admission only" {
            next.active_operations.clear();
        }
        j.commit(next, None).unwrap();
        advance(&mut j, 4_600);
        assert_eq!(units(&j).0, 1, "{keep}");
        advance(&mut j, ALL_ANCHORS_PAST);
        assert_eq!(units(&j), (0, 0, 0), "{keep}");
    }
}

#[test]
fn a_protection_is_kept_while_an_operation_holds_it() {
    let dir = tempfile::tempdir().unwrap();
    let (mut j, f, b, p) = setup(&host_path(&dir));
    active(&mut j, &f, &b, &p);
    let p2 = extended(&mut j, &p);
    advance(&mut j, 4_660);
    assert!(j.protection(&p.admission).unwrap().is_some(), "held");
    assert!(j.protection(&p2.admission).unwrap().is_some(), "live");
    advance(&mut j, ALL_ANCHORS_PAST);
    assert!(j.state.protections.is_empty());
    let again = InstalledProtection {
        expires_at_ms: 6_000_000,
        ..p
    };
    j.record_protection(again.clone(), at(5_000)).unwrap();
    assert_eq!(j.protection(&again.admission).unwrap(), Some(&again));
}

#[test]
fn an_allocation_leaves_at_its_own_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let (mut j, ..) = setup(&host_path(&dir));
    assert_eq!(j.state.allocations.len(), 2);
    advance(&mut j, 4_660);
    assert_eq!(j.state.allocations.len(), 2);
    advance(&mut j, 4_661);
    assert!(j.state.allocations.is_empty());
}

fn delegation(j: &Journal, version: u64, expires_at: u64) -> HostDelegation {
    HostDelegation {
        version,
        grant_digest: format!("digest-{version}"),
        expires_at,
        ..j.delegation("delegation").unwrap().unwrap().clone()
    }
}

#[test]
fn old_delegation_versions_and_their_policies_leave_but_the_newest_stays() {
    let dir = tempfile::tempdir().unwrap();
    let (mut j, ..) = setup(&host_path(&dir));
    for (version, expires) in [(2, 2_000), (3, 3_000)] {
        let record = delegation(&j, version, expires);
        j.install_delegation(record, later()).unwrap();
    }
    let policy = j.state.operation_policies.values().next().unwrap().clone();
    j.install_operation_policy(
        HostOperationPolicy {
            delegation_version: 3,
            grant_digest: "digest-3".into(),
            ..policy
        },
        later(),
    )
    .unwrap();
    assert_eq!(j.state.delegation_versions["delegation"].len(), 3);
    assert_eq!(j.state.operation_policies.len(), 2);

    advance(&mut j, 5_000);
    let versions: Vec<u64> = j.state.delegation_versions["delegation"]
        .iter()
        .map(|d| d.version)
        .collect();
    assert_eq!(versions, [2, 3], "version 1 expired at 1,050 s");
    assert_eq!(
        j.state.operation_policies.keys().collect::<Vec<_>>(),
        ["digest-3"]
    );

    advance(&mut j, 100_000);
    let versions: Vec<u64> = j.state.delegation_versions["delegation"]
        .iter()
        .map(|d| d.version)
        .collect();
    assert_eq!(versions, [3], "the newest stays, whatever its expiry");
    let stale = HostDelegation {
        expires_at: 200_000,
        ..delegation(&j, 2, 0)
    };
    assert!(matches!(
        j.install_delegation(stale, at(100_001)),
        Err(Error::Binding)
    ));
    let next = HostDelegation {
        expires_at: 200_000,
        ..delegation(&j, 4, 0)
    };
    j.install_delegation(next, at(100_001)).unwrap();
}

#[test]
fn a_live_operation_keeps_the_policy_of_its_grant() {
    let dir = tempfile::tempdir().unwrap();
    let (mut j, f, b, p) = setup(&host_path(&dir));
    active(&mut j, &f, &b, &p);
    let record = delegation(&j, 2, 2_000);
    j.install_delegation(record, later()).unwrap();
    advance(&mut j, 4_660);
    assert!(j.state.operation_policies.contains_key(&b.grant_digest));
    assert_eq!(j.state.delegation_versions["delegation"].len(), 1);
    advance(&mut j, ALL_ANCHORS_PAST);
    assert!(!j.state.operation_policies.contains_key(&b.grant_digest));
}

#[test]
fn fences_highwaters_and_tombstones_are_never_swept() {
    let dir = tempfile::tempdir().unwrap();
    let (mut j, ..) = setup(&host_path(&dir));
    let owner = j.installed_ownership("owner").unwrap().unwrap().clone();
    j.invalidate_ownership("owner", 1, later()).unwrap();
    j.revoke_delegation("delegation", 1, later()).unwrap();
    let kept = |j: &Journal| {
        serde_json::json!([
            j.state.registration,
            j.state.registration_highwater,
            j.state.ownership_highwater,
            j.state.delegation_tombstones,
            j.state.fences,
            j.state.retired,
            j.state.clock_floor
        ])
    };
    let before = kept(&j);
    advance(&mut j, 100_000);
    let mut after = kept(&j);
    after[6] = before[6].clone();
    assert_eq!(after, before);
    assert!(matches!(
        j.install_ownership(owner, at(100_001)),
        Err(Error::Binding)
    ));
}

#[test]
fn the_sweep_bound_never_passes_the_persisted_floor() {
    let dir = tempfile::tempdir().unwrap();
    let (mut j, f, b, p) = setup(&host_path(&dir));
    active(&mut j, &f, &b, &p);
    let mut state = State::clone(&j.state);
    retire(&mut state, at(1_000_000));
    assert_eq!(state.admissions.len(), 1);
    assert_eq!(state.allocations.len(), 2);
    state.clock_floor = 1_000_000;
    retire(&mut state, at(1_000_000));
    assert!(state.admissions.is_empty() && state.allocations.is_empty());
    let mut state = State::clone(&j.state);
    state.clock_floor = 1_000_000;
    retire(
        &mut state,
        Clock {
            now: 1_000_000,
            uncertainty: u64::MAX,
        },
    );
    assert_eq!(state.admissions.len(), 1, "no lower bound, nothing retires");
}

#[test]
fn a_journal_at_the_record_cap_admits_an_exec_after_the_sweep() {
    let dir = tempfile::tempdir().unwrap();
    let (mut j, f, ..) = setup(&host_path(&dir));
    bulk(&mut j, &f, MAX_RECORDS, 0);
    assert_eq!(j.state.admissions.len(), MAX_RECORDS);
    let mut over = State::clone(&j.state);
    over.admissions
        .insert("one-more".into(), admission(&f, "one-more", 0));
    assert!(over_capacity(&over), "one more record would be Full");
    j.consume(&f.bundle(), clock()).unwrap();
    assert_eq!(j.state.admissions.len(), 1);
    assert_eq!(
        j.status(&f.permit.admission).unwrap(),
        Some(Status::Consumed)
    );
}

#[test]
fn a_restart_at_the_byte_cap_starts_and_its_first_action_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let path = host_path(&dir);
    let (mut j, f, ..) = setup(&path);
    bulk(&mut j, &f, MAX_RECORDS, 0);
    let mut padded = State::clone(&j.state);
    let size = serde_json::to_vec(&padded).unwrap().len();
    let pad = MAX_BYTES as usize - 400 - size;
    padded.retired.insert("pad".into(), vec!["x".repeat(pad)]);
    j.persist(padded).unwrap();
    let size = serde_json::to_vec(&*j.state).unwrap().len();
    assert!(
        size as u64 <= MAX_BYTES && size as u64 + 400 > MAX_BYTES,
        "{size}"
    );
    drop(j);

    let mut j = Journal::open(&path, Role::Host("host-1".into())).unwrap();
    assert_eq!(j.state.admissions.len(), MAX_RECORDS, "open sweeps nothing");
    let next = Fixture::new("epoch-2");
    let instance = j.instance().to_owned();
    j.fence(
        "authority-1",
        &next.permit.authority_epoch,
        &instance,
        clock(),
    )
    .unwrap();
    assert!(j.state.admissions.is_empty());
    j.install(&next.bundle(), &instance, clock()).unwrap();
    j.consume(&next.bundle(), clock()).unwrap();
    drop(j);
    Journal::open(&path, Role::Host("host-1".into())).unwrap();
}

#[test]
fn a_journal_full_of_live_records_still_refuses_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (mut j, f, ..) = setup(&host_path(&dir));
    bulk(&mut j, &f, MAX_RECORDS, 2_000);
    assert!(matches!(j.consume(&f.bundle(), clock()), Err(Error::Full)));
    assert_eq!(j.state.admissions.len(), MAX_RECORDS);
    assert_eq!(j.status(&f.permit.admission).unwrap(), None);
}

/// The journal file of a host exec that finishes and retires, with its instance masked, and
/// the commits it took. The path is chosen before the first commit.
fn host_file(path: CommitPath) -> (String, u64) {
    let dir = tempfile::tempdir().unwrap();
    let directory = host_path(&dir);
    let (mut j, f, b, p) = setup_as(&directory, path);
    active(&mut j, &f, &b, &p);
    j.finish(&f.permit, later()).unwrap();
    let live = std::fs::metadata(directory.join("journal.json"))
        .unwrap()
        .len();
    assert_eq!(units(&j), (1, 1, 1));
    advance(&mut j, ALL_ANCHORS_PAST);
    assert_eq!(units(&j), (0, 0, 0), "nothing retired");
    let file = String::from_utf8(std::fs::read(directory.join("journal.json")).unwrap()).unwrap();
    assert!(
        (file.len() as u64) < live,
        "retirement did not shrink the file"
    );
    (
        file.replace(j.instance(), "INSTANCE"),
        j.commit_stats().count,
    )
}

#[test]
fn both_commit_paths_write_the_same_host_journal() {
    let (lean, lean_commits) = host_file(CommitPath::Lean);
    let (legacy, legacy_commits) = host_file(CommitPath::Legacy);
    assert_eq!(lean_commits, legacy_commits);
    assert!(lean == legacy, "the host journal differs");
}

#[test]
fn a_full_host_journal_refuses_alike_on_both_commit_paths() {
    for path in [CommitPath::Lean, CommitPath::Legacy] {
        let dir = tempfile::tempdir().unwrap();
        let directory = host_path(&dir);
        let (mut j, f, ..) = setup_as(&directory, path);
        bulk(&mut j, &f, MAX_RECORDS, 2_000);
        let file = std::fs::read(directory.join("journal.json")).unwrap();
        assert!(matches!(j.consume(&f.bundle(), clock()), Err(Error::Full)));
        assert_eq!(j.state.admissions.len(), MAX_RECORDS);
        assert_eq!(std::fs::read(directory.join("journal.json")).unwrap(), file);
        assert!(j.owned().is_ok());
    }
}
