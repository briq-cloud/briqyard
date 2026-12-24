//! The journal log (ADR 0175): one fixture per recovery row, the writer's equivalence with
//! the file it replaces, failure injection at every durable step, and `close`.
use super::*;
use crate::execution::admission::log::{self, Layout, Owner, Tail};
use crate::execution::admission::log_writer::{FIXED_INSTANCE, NEXT_OPEN_FAILS};

pub(super) fn authority() -> Role {
    Role::Authority("authority".into())
}

pub(super) fn private_directory(parent: &Path, name: &str) -> PathBuf {
    let path = parent.join(name);
    std::fs::create_dir(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    path
}

pub(super) fn add(journal: &mut Journal, id: &str) {
    journal
        .refuse_installation_readiness("authority", id)
        .unwrap();
}

pub(super) fn marks(journal: &Journal) -> Vec<String> {
    journal
        .state
        .uncertain_installations
        .iter()
        .cloned()
        .collect()
}

pub(super) fn expected(ids: &[&str]) -> Vec<String> {
    let mut marks: Vec<String> = ids.iter().map(|id| format!("authority:{id}")).collect();
    marks.sort();
    marks
}

fn refusal(path: &Path) -> LogRefusal {
    match Journal::open(path, authority()) {
        Err(Error::Log(refusal)) => refusal,
        Err(other) => panic!("not a log refusal: {other}"),
        Ok(_) => panic!("opened"),
    }
}

fn read(path: &Path, name: &str) -> Vec<u8> {
    std::fs::read(path.join(name)).unwrap()
}

fn write(path: &Path, name: &str, bytes: &[u8]) {
    std::fs::write(path.join(name), bytes).unwrap();
    std::fs::set_permissions(path.join(name), std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// A log writer that committed `a`, `b` and `c` and stopped as a hand-over stops it: the
/// snapshot is v2 at seq 0 and the log holds three frames.
fn three_commits(parent: &Path) -> PathBuf {
    let path = parent.join("journal");
    let mut journal = Journal::open_logged(&path, authority()).unwrap();
    for id in ["a", "b", "c"] {
        add(&mut journal, id);
    }
    path
}

fn lines(log: &[u8]) -> Vec<Vec<u8>> {
    log.split_inclusive(|byte| *byte == b'\n')
        .map(<[u8]>::to_vec)
        .collect()
}

/// A frame line with its payload changed by `edit`, sealed with a fresh digest.
fn reseal(line: &[u8], edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut payload: Value = serde_json::from_slice(&line[65..line.len() - 1]).unwrap();
    edit(&mut payload);
    let payload = serde_json::to_vec(&payload).unwrap();
    let digest = ring::digest::digest(&ring::digest::SHA256, &payload);
    let mut out = hex::encode(digest).into_bytes();
    out.push(b' ');
    out.extend(payload);
    out.push(b'\n');
    out
}

#[test]
fn row_1_v1_with_no_log_or_an_empty_one_opens_as_today() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    drop(Journal::open(&path, authority()).unwrap());
    assert_eq!(read(&path, "journal.json")[..8], *b"{\"v\":1,\"");
    drop(Journal::open(&path, authority()).unwrap());
    write(&path, "journal.log", b"");
    let journal = Journal::open(&path, authority()).unwrap();
    assert!(!journal.writes_log());
    assert_eq!(read(&path, "journal.json")[..8], *b"{\"v\":1,\"");
}

#[test]
fn row_2_v1_with_frames_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    drop(Journal::open(&path, authority()).unwrap());
    write(&path, "journal.log", b"x");
    assert_eq!(refusal(&path), LogRefusal::V1WithLog);
    assert_eq!(read(&path, "journal.log"), b"x");
}

#[test]
fn row_3_v2_without_its_log_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let path = three_commits(dir.path());
    std::fs::remove_file(path.join("journal.log")).unwrap();
    assert_eq!(refusal(&path), LogRefusal::V2WithoutLog);
}

#[test]
fn row_4_v2_with_an_empty_log_or_only_history_opens() {
    let dir = tempfile::tempdir().unwrap();
    let path = three_commits(dir.path());
    let history = read(&path, "journal.log");
    write(&path, "journal.log", b"");
    let journal = Journal::open(&path, authority()).unwrap();
    assert!(marks(&journal).is_empty());
    drop(journal);
    // The snapshot a crash left before its truncate: frames at or below it, of the
    // previous instance.
    let path = three_commits(&private_directory(dir.path(), "second"));
    NEXT_OPEN_FAILS.with(|n| n.set(Some(("truncate", 0))));
    assert!(matches!(
        Journal::open_logged(&path, authority()),
        Err(Error::Persistence)
    ));
    let snapshot = read(&path, "journal.json");
    assert!(snapshot.starts_with(b"{\"v\":2,\"format\":1,\"seq\":3,"));
    assert!(!read(&path, "journal.log").is_empty());
    let journal = Journal::open(&path, authority()).unwrap();
    assert_eq!(marks(&journal), expected(&["a", "b", "c"]));
    assert!(!history.is_empty());
}

#[test]
fn row_5_v2_with_frames_replays_and_a_runtime_that_writes_no_log_folds_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = three_commits(dir.path());
    let journal = Journal::open(&path, authority()).unwrap();
    assert_eq!(marks(&journal), expected(&["a", "b", "c"]));
    assert!(!journal.writes_log());
    assert!(!path.join("journal.log").exists());
    let file = read(&path, "journal.json");
    assert!(file.starts_with(b"{\"v\":1,"));
    assert_eq!(file, serde_json::to_vec(&*journal.state).unwrap());
    drop(journal);
    // A log writer replays and keeps writing: a snapshot at the last seq and an empty log.
    let path = three_commits(&private_directory(dir.path(), "again"));
    let journal = Journal::open_logged(&path, authority()).unwrap();
    assert_eq!(marks(&journal), expected(&["a", "b", "c"]));
    assert!(read(&path, "journal.json").starts_with(b"{\"v\":2,\"format\":1,\"seq\":3,"));
    assert!(read(&path, "journal.log").is_empty());
}

#[test]
fn row_6_history_followed_by_new_frames_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let path = three_commits(dir.path());
    NEXT_OPEN_FAILS.with(|n| n.set(Some(("truncate", 0))));
    assert!(Journal::open_logged(&path, authority()).is_err());
    let recovered = log::recover(&path, Owner::Caller).unwrap();
    let instance = recovered.state.unwrap().instance;
    let mut log = read(&path, "journal.log");
    let frame = log::Payload::new(4, &instance, log::Delta::default())
        .encode()
        .unwrap();
    log.extend(frame);
    write(&path, "journal.log", &log);
    assert_eq!(refusal(&path), LogRefusal::HistoryThenNew);
}

#[test]
fn row_7_a_gap_a_foreign_instance_damage_or_an_unknown_format_refuse() {
    let dir = tempfile::tempdir().unwrap();
    let path = three_commits(dir.path());
    let original = lines(&read(&path, "journal.log"));
    let attempt = |lines: Vec<Vec<u8>>| {
        write(&path, "journal.log", &lines.concat());
        refusal(&path)
    };
    assert_eq!(
        attempt(vec![original[0].clone(), original[2].clone()]),
        LogRefusal::Gap
    );
    assert_eq!(
        attempt(vec![
            original[0].clone(),
            reseal(&original[1], |p| p["instance"] = json!("another")),
            original[2].clone(),
        ]),
        LogRefusal::ForeignInstance
    );
    let mut damaged = original[0].clone();
    damaged[70] ^= 1;
    assert_eq!(
        attempt(vec![damaged, original[1].clone(), original[2].clone()]),
        LogRefusal::Corrupt
    );
    assert_eq!(
        attempt(vec![
            reseal(&original[0], |p| p["set"]["bogus"] = json!({"k": 1})),
            original[1].clone(),
            original[2].clone(),
        ]),
        LogRefusal::UnknownFormat
    );
    assert_eq!(
        attempt(vec![reseal(&original[0], |p| p["f"] = json!(2))]),
        LogRefusal::UnknownFormat
    );
    write(&path, "journal.log", &original.concat());
    let snapshot = read(&path, "journal.json");
    let text = String::from_utf8(snapshot)
        .unwrap()
        .replacen("\"format\":1", "\"format\":2", 1);
    write(&path, "journal.json", text.as_bytes());
    assert_eq!(refusal(&path), LogRefusal::UnknownFormat);
}

#[test]
fn row_8_a_torn_tail_refuses_and_is_never_truncated() {
    let dir = tempfile::tempdir().unwrap();
    let path = three_commits(dir.path());
    let log = read(&path, "journal.log");
    let snapshot = read(&path, "journal.json");
    let mut cuts = vec![
        log[..log.len() - 1].to_vec(),
        log[..log.len() - 40].to_vec(),
    ];
    let mut bad = log.clone();
    let at = bad.len() - 5;
    bad[at] ^= 1;
    cuts.push(bad);
    let first = lines(&log)[0].clone();
    cuts.push([first.clone(), first[..30].to_vec()].concat());
    cuts.push(first[..30].to_vec());
    for cut in cuts {
        write(&path, "journal.log", &cut);
        assert_eq!(refusal(&path), LogRefusal::TornTail);
        assert_eq!(read(&path, "journal.log"), cut);
        assert_eq!(read(&path, "journal.json"), snapshot);
    }
}

#[test]
fn row_9_a_retained_journal_next_refuses_a_v1_and_a_v2_journal() {
    let dir = tempfile::tempdir().unwrap();
    let path = three_commits(dir.path());
    write(&path, "journal.next", b"unresolved");
    assert!(matches!(
        Journal::open(&path, authority()),
        Err(Error::Persistence)
    ));
    let plain = dir.path().join("plain");
    drop(Journal::open(&plain, authority()).unwrap());
    write(&plain, "journal.next", b"unresolved");
    assert!(matches!(
        Journal::open(&plain, authority()),
        Err(Error::Persistence)
    ));
    assert_eq!(read(&plain, "journal.next"), b"unresolved");
}

#[test]
fn row_10_a_log_without_its_snapshot_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let path = three_commits(dir.path());
    std::fs::remove_file(path.join("journal.json")).unwrap();
    assert_eq!(refusal(&path), LogRefusal::LogWithoutSnapshot);
    write(&path, "journal.log", b"");
    assert_eq!(refusal(&path), LogRefusal::LogWithoutSnapshot);
}

#[test]
fn a_log_the_reader_cannot_place_is_larger_than_a_log_may_be() {
    let dir = tempfile::tempdir().unwrap();
    let path = three_commits(dir.path());
    let mut log = read(&path, "journal.log");
    log.resize(log::LOG_READ_BYTES as usize + 1, b' ');
    write(&path, "journal.log", &log);
    assert_eq!(refusal(&path), LogRefusal::LogTooLarge);
}

#[test]
fn a_log_past_the_writers_snapshot_threshold_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let mut journal = Journal::open_logged(&path, authority()).unwrap();
    journal.hooks.limit.set(Some(log::LOG_READ_BYTES));
    for generation in 0..3 {
        let mut next = State::clone(&journal.state);
        next.uncertain_installations.clear();
        for n in 0..16_000 {
            next.uncertain_installations
                .insert(format!("authority:{generation}-{n:05}-{}", "x".repeat(100)));
        }
        journal.persist(next).unwrap();
    }
    drop(journal);
    let log = read(&path, "journal.log");
    assert!(log.len() as u64 > log::LOG_SNAPSHOT_BYTES);
    assert!((log.len() as u64) < log::LOG_READ_BYTES);
    let recovered = log::recover(&path, Owner::Caller).unwrap();
    assert_eq!(recovered.seq, 3);
    assert_eq!(
        recovered.state.unwrap().uncertain_installations.len(),
        16_000
    );
    let reopened = Journal::open(&path, authority()).unwrap();
    assert_eq!(reopened.state.uncertain_installations.len(), 16_000);
}

#[test]
fn a_v2_wrapper_is_not_a_v1_state_and_every_collection_is_in_a_frame() {
    let dir = tempfile::tempdir().unwrap();
    let path = three_commits(dir.path());
    let snapshot = read(&path, "journal.json");
    assert!(serde_json::from_slice::<State>(&snapshot).is_err());
    let value: Value = serde_json::from_slice(&snapshot).unwrap();
    assert_eq!(value["v"], 2);
    assert_eq!(value["state"]["v"], 1);
}

#[test]
fn a_logged_journal_replays_to_the_state_it_held() {
    let dir = tempfile::tempdir().unwrap();
    let path = three_commits(dir.path());
    let mut journal =
        Journal::open_logged(&private_directory(dir.path(), "second"), authority()).unwrap();
    for id in ["a", "b", "c", "d"] {
        add(&mut journal, id);
    }
    let recovered = log::recover(&dir.path().join("second"), Owner::Caller).unwrap();
    assert_eq!(recovered.layout, Layout::V2);
    assert_eq!(recovered.seq, 4);
    assert_eq!(recovered.tail, Tail::Complete);
    assert_eq!(
        serde_json::to_vec(&recovered.state.unwrap()).unwrap(),
        serde_json::to_vec(&*journal.state).unwrap()
    );
    let _ = path;
}

#[test]
fn production_opens_never_write_a_log() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let mut journal = Journal::open(&path, authority()).unwrap();
    assert!(!journal.writes_log());
    for id in ["a", "b", "c"] {
        add(&mut journal, id);
        assert!(!path.join("journal.log").exists());
    }
    journal.close().unwrap();
    assert!(!path.join("journal.log").exists());
    drop(journal);
    let f = Fixture::new("authority-epoch-1");
    let host_path = dir.path().join("host");
    let mut host = host(&host_path, &f);
    host.consume(&f.bundle(), clock()).unwrap();
    host.finish(f.bundle().permit(), clock()).unwrap();
    assert!(!host.writes_log());
    assert!(!host_path.join("journal.log").exists());
    // A v2 journal a log writer left is folded: a runtime that writes no log goes on in v1.
    let left = three_commits(&private_directory(dir.path(), "left"));
    let journal = Journal::open(&left, authority()).unwrap();
    assert!(!journal.writes_log());
    assert!(!left.join("journal.log").exists());
    assert!(read(&left, "journal.json").starts_with(b"{\"v\":1,"));
}

#[test]
fn close_folds_a_log_writer_to_v1_and_ends_every_read_and_commit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let mut journal = Journal::open_logged(&path, authority()).unwrap();
    for id in ["a", "b"] {
        add(&mut journal, id);
    }
    let reader = journal.reader();
    journal.publish();
    assert_eq!(reader.view().status("x").unwrap(), None);
    journal.close().unwrap();
    assert!(!path.join("journal.log").exists());
    assert_eq!(
        read(&path, "journal.json"),
        serde_json::to_vec(&*journal.state).unwrap()
    );
    assert!(matches!(journal.status("x"), Err(Error::Closed)));
    assert!(matches!(reader.view().status("x"), Err(Error::Closed)));
    assert!(matches!(
        journal.refuse_installation_readiness("authority", "c"),
        Err(Error::Closed)
    ));
    assert!(journal.close().is_ok());
    let again = Journal::open(&path, authority());
    assert!(
        again.is_err(),
        "the lock is held while a reader is retained"
    );
    drop(reader);
    drop(journal);
    let journal = Journal::open(&path, authority()).unwrap();
    assert_eq!(marks(&journal), expected(&["a", "b"]));
}

#[test]
fn close_ends_a_journal_that_writes_no_log_without_writing_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let mut journal = Journal::open(&path, authority()).unwrap();
    let before = read(&path, "journal.json");
    journal.close().unwrap();
    assert_eq!(read(&path, "journal.json"), before);
    assert!(!path.join("journal.log").exists());
    assert!(matches!(
        journal.refuse_installation_readiness("authority", "x"),
        Err(Error::Closed)
    ));
}

#[test]
fn a_hand_over_leaves_the_log_for_the_next_process() {
    let dir = tempfile::tempdir().unwrap();
    let path = three_commits(dir.path());
    assert!(!read(&path, "journal.log").is_empty());
    let journal = Journal::open_logged(&path, authority()).unwrap();
    assert_eq!(marks(&journal), expected(&["a", "b", "c"]));
}

#[test]
fn a_log_writer_that_would_pass_its_bound_snapshots_instead() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let mut journal = Journal::open_logged(&path, authority()).unwrap();
    journal.hooks.limit.set(Some(700));
    for n in 0..12 {
        add(&mut journal, &format!("id-{n:02}"));
        assert!(read(&path, "journal.log").len() <= 700);
    }
    let snapshot = read(&path, "journal.json");
    assert!(
        !snapshot.starts_with(b"{\"v\":2,\"format\":1,\"seq\":0,"),
        "a snapshot was taken"
    );
    let recovered = log::recover(&path, Owner::Caller).unwrap();
    assert_eq!(recovered.seq, 12);
    assert_eq!(
        serde_json::to_vec(&recovered.state.unwrap()).unwrap(),
        serde_json::to_vec(&*journal.state).unwrap()
    );
}

#[test]
fn a_size_skew_is_rebased_at_the_next_snapshot_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let mut journal = Journal::open_logged(&path, authority()).unwrap();
    add(&mut journal, "a");
    let exact = serde_json::to_vec(&*journal.state).unwrap().len();
    assert_eq!(journal.stored_bytes, exact);
    journal.stored_bytes += 7;
    journal.hooks.limit.set(Some(1));
    add(&mut journal, "b");
    let actual = serde_json::to_vec(&*journal.state).unwrap().len();
    let drift = journal.hooks.drift.get().expect("a drift is reported");
    assert_eq!(drift.actual as usize, actual);
    assert_eq!(drift.counter as usize, actual + 7);
    assert_eq!(journal.stored_bytes, actual);
    journal.hooks.drift.set(None);
    add(&mut journal, "c");
    assert!(journal.hooks.drift.get().is_none());
}

#[test]
fn the_byte_cap_decides_on_the_running_size() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let mut journal = Journal::open_logged(&path, authority()).unwrap();
    let base = serde_json::to_vec(&*journal.state).unwrap().len();
    let sized = |journal: &Journal, target: usize| {
        let mut next = State::clone(&journal.state);
        next.uncertain_installations.clear();
        next.uncertain_installations.insert(String::new());
        let empty = serde_json::to_vec(&next).unwrap().len();
        next.uncertain_installations.clear();
        next.uncertain_installations
            .insert("x".repeat(target - empty));
        assert_eq!(serde_json::to_vec(&next).unwrap().len(), target);
        next
    };
    let _ = base;
    let cap = MAX_BYTES as usize;
    assert!(matches!(
        journal.persist(sized(&journal, cap + 1)),
        Err(Error::Full)
    ));
    journal.persist(sized(&journal, cap)).unwrap();
    assert_eq!(journal.stored_bytes, cap);
    let fits = log::recover(&path, Owner::Caller).unwrap();
    assert_eq!(serde_json::to_vec(&fits.state.unwrap()).unwrap().len(), cap);
    assert!(journal.hooks.drift.get().is_none());
}

#[test]
fn a_registration_cleared_to_null_replays_as_cleared() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let mut journal = Journal::open_logged(&path, Role::Host("host-1".into())).unwrap();
    let mut next = State::clone(&journal.state);
    next.registration = Some(HostRegistration {
        authority: "authority-1".into(),
        epoch: "epoch-1".into(),
        key_id: "key-1".into(),
        public_key: [7; 32],
        host_instance: journal.instance().into(),
        generation: 1,
    });
    next.registration_highwater = 1;
    journal.persist(next).unwrap();
    let mut next = State::clone(&journal.state);
    next.registration = None;
    journal.persist(next).unwrap();
    let log_text = String::from_utf8(read(&path, "journal.log")).unwrap();
    assert!(log_text.contains("\"registration\":null"));
    let recovered = log::recover(&path, Owner::Caller).unwrap().state.unwrap();
    assert!(recovered.registration.is_none());
    assert_eq!(recovered.registration_highwater, 1);
    assert_eq!(
        journal.stored_bytes,
        serde_json::to_vec(&recovered).unwrap().len()
    );
}

/// A deterministic walk: each step removes, adds or copies a record of a random collection of
/// a populated authority journal, and the running size, the replay and the fold must agree
/// with a full serialisation after every one.
#[test]
fn a_random_walk_keeps_the_running_size_exact_and_replays_to_the_writers_state() {
    let fixture: Value = serde_json::from_slice(include_bytes!(
        "../../../../tests/fixtures/authority-retired-v1.json"
    ))
    .unwrap();
    for seed in 1..=6u64 {
        let dir = tempfile::tempdir().unwrap();
        let path = private_directory(dir.path(), "journal");
        write(
            &path,
            "journal.json",
            &serde_json::to_vec(&fixture).unwrap(),
        );
        let mut journal = Journal::open_logged(&path, Role::Authority("region".into())).unwrap();
        journal.hooks.limit.set(Some(3_000 + seed * 2_000));
        let mut random = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut next_random = move || {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            random
        };
        let (mut applied, mut snapshots, mut length) = (0, 0, 0);
        for step in 0..150 {
            let mut value = serde_json::to_value(&*journal.state).unwrap();
            let names: Vec<String> = value
                .as_object()
                .unwrap()
                .iter()
                .filter(|(_, v)| v.is_object() || v.is_array())
                .filter(|(k, _)| !matches!(k.as_str(), "role" | "sealed_authority"))
                .map(|(k, _)| k.clone())
                .collect();
            let name = names[next_random() as usize % names.len()].clone();
            match &mut value[&name] {
                Value::Object(map) => {
                    let keys: Vec<String> = map.keys().cloned().collect();
                    match next_random() % 3 {
                        0 if !keys.is_empty() => {
                            map.remove(&keys[next_random() as usize % keys.len()]);
                        }
                        1 if !keys.is_empty() => {
                            let from = map[&keys[next_random() as usize % keys.len()]].clone();
                            map.insert(format!("k{step}"), from);
                        }
                        2 if !keys.is_empty() => {
                            let key = keys[next_random() as usize % keys.len()].clone();
                            let from = map[&keys[next_random() as usize % keys.len()]].clone();
                            map.insert(key, from);
                        }
                        _ => {}
                    }
                }
                Value::Array(items) => {
                    if step % 2 == 0 {
                        items.push(json!(format!("m{step}")));
                    } else {
                        items.pop();
                    }
                }
                _ => {}
            }
            if next_random() % 4 == 0 {
                value["clock_floor"] =
                    json!(next_random() % 10u64.pow((next_random() % 12) as u32 + 1));
            }
            let Ok(next) = serde_json::from_value::<State>(value) else {
                continue;
            };
            journal.persist(next).unwrap();
            applied += 1;
            let now = read(&path, "journal.log").len();
            snapshots += usize::from(now < length);
            length = now;
            assert_eq!(
                journal.stored_bytes,
                serde_json::to_vec(&*journal.state).unwrap().len(),
                "seed {seed} step {step}"
            );
            assert!(
                journal.hooks.drift.get().is_none(),
                "seed {seed} step {step}"
            );
        }
        assert!(
            applied > 100 && snapshots > 0,
            "seed {seed}: {applied} steps, {snapshots} snapshots"
        );
        let recovered = log::recover(&path, Owner::Caller).unwrap();
        assert_eq!(
            serde_json::to_vec(&recovered.state.unwrap()).unwrap(),
            serde_json::to_vec(&*journal.state).unwrap(),
            "seed {seed}"
        );
        journal.close().unwrap();
        assert_eq!(
            read(&path, "journal.json"),
            serde_json::to_vec(&*journal.state).unwrap()
        );
        assert!(!path.join("journal.log").exists());
    }
}

/// The default and the log path make the same state for the same actions: the same bytes,
/// after every action of a host that installs, consumes and finishes.
#[test]
fn a_log_writer_and_the_default_path_hold_the_same_state_after_every_action() {
    FIXED_INSTANCE.with(|i| *i.borrow_mut() = Some("fixed-instance".into()));
    let dir = tempfile::tempdir().unwrap();
    let f = Fixture::new("authority-epoch-1");
    let mut plain = Journal::open(&dir.path().join("plain"), Role::Host("host-1".into())).unwrap();
    let mut logged =
        Journal::open_logged(&dir.path().join("logged"), Role::Host("host-1".into())).unwrap();
    FIXED_INSTANCE.with(|i| *i.borrow_mut() = None);
    let same = |plain: &Journal, logged: &Journal, what: &str| {
        assert_eq!(
            serde_json::to_vec(&*plain.state).unwrap(),
            serde_json::to_vec(&*logged.state).unwrap(),
            "{what}"
        );
        assert_eq!(
            logged.stored_bytes,
            serde_json::to_vec(&*logged.state).unwrap().len()
        );
    };
    same(&plain, &logged, "open");
    let instance = plain.instance().to_owned();
    for journal in [&mut plain, &mut logged] {
        journal
            .fence("authority-1", &f.permit.authority_epoch, &instance, clock())
            .unwrap();
    }
    same(&plain, &logged, "fence");
    for journal in [&mut plain, &mut logged] {
        journal.install(&f.bundle(), &instance, clock()).unwrap();
    }
    same(&plain, &logged, "install");
    for journal in [&mut plain, &mut logged] {
        journal.consume(&f.bundle(), clock()).unwrap();
    }
    same(&plain, &logged, "consume");
    for journal in [&mut plain, &mut logged] {
        journal.finish(f.bundle().permit(), clock()).unwrap();
    }
    same(&plain, &logged, "finish");
    let later = Clock {
        now: 5_000_000,
        uncertainty: 1,
    };
    for journal in [&mut plain, &mut logged] {
        journal.prune(later).unwrap();
    }
    same(&plain, &logged, "prune");
    logged.close().unwrap();
    assert_eq!(
        read(&dir.path().join("logged"), "journal.json"),
        read(&dir.path().join("plain"), "journal.json")
    );
}

/// The journal a host with real actions leaves: registered, fenced, installed, consumed and
/// finished, under a fixed instance, so that its bytes are the same on every run.
fn golden_actions(path: &Path) {
    FIXED_INSTANCE.with(|i| *i.borrow_mut() = Some("golden-instance".into()));
    let f = Fixture::new("authority-epoch-1");
    let mut journal = Journal::open_logged(path, Role::Host("host-1".into())).unwrap();
    FIXED_INSTANCE.with(|i| *i.borrow_mut() = None);
    let instance = journal.instance().to_owned();
    journal
        .register_host(
            HostRegistration {
                authority: "authority-1".into(),
                epoch: f.permit.authority_epoch.clone(),
                key_id: "key-1".into(),
                public_key: [7; 32],
                host_instance: instance.clone(),
                generation: 1,
            },
            clock(),
        )
        .unwrap();
    journal
        .fence("authority-1", &f.permit.authority_epoch, &instance, clock())
        .unwrap();
    journal.install(&f.bundle(), &instance, clock()).unwrap();
    journal.consume(&f.bundle(), clock()).unwrap();
    journal.finish(f.bundle().permit(), clock()).unwrap();
}

fn golden_directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/journal-log-v1")
}

/// The frame format is frozen with the release that reads it (ADR 0175): what the writer
/// makes today is the bytes in `tests/fixtures/journal-log-v1`, which a reader of any later
/// release must keep reading. `regenerate_the_journal_log_fixture` rewrites them on purpose.
#[test]
fn the_writers_frames_are_the_frozen_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let path = private_directory(dir.path(), "journal");
    golden_actions(&path);
    for name in ["journal.json", "journal.log"] {
        assert_eq!(
            read(&path, name),
            std::fs::read(golden_directory().join(name)).unwrap(),
            "{name}: a change of format is a new frame version"
        );
    }
}

/// An open retires the current fences. One that would end over a cap is refused before either
/// mode writes anything: the next open would refuse the file (ADR 0192).
#[test]
fn an_open_that_would_pass_the_record_cap_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = private_directory(dir.path(), "journal");
    let mut journal = Journal::open(&path, authority()).unwrap();
    let next = fenced_beside_retired(&journal, MAX_RECORDS);
    journal.persist(next).unwrap();
    drop(journal);
    let before = std::fs::read(path.join("journal.json")).unwrap();
    assert!(matches!(
        Journal::open_logged(&path, authority()),
        Err(Error::Full)
    ));
    assert!(std::fs::read(path.join("journal.json")).unwrap() == before);
    assert!(!path.join("journal.next").exists());
    assert!(!path.join("journal.log").exists());
}

/// A release that only reads the log folds it without counting records, so a writer never
/// leaves a fence that its retirement would take past the cap (ADR 0192).
#[test]
fn a_log_writer_leaves_room_to_retire_every_fence() {
    let dir = tempfile::tempdir().unwrap();
    let path = private_directory(dir.path(), "journal");
    let mut journal = Journal::open_logged(&path, authority()).unwrap();
    let next = fenced_beside_retired(&journal, MAX_RECORDS);
    assert!(matches!(journal.persist(next), Err(Error::Full)));
    let next = fenced_beside_retired(&journal, MAX_RECORDS - 1);
    journal.persist(next).unwrap();
    drop(journal);
    drop(Journal::open(&path, authority()).unwrap());
    Journal::open(&path, authority()).unwrap();
}

fn fenced_beside_retired(journal: &Journal, retired: usize) -> State {
    let mut next = State::clone(&journal.state);
    next.retired.insert(
        "other".into(),
        (0..retired).map(|n| format!("{n}")).collect(),
    );
    next.fences.insert("other".into(), "current".into());
    next
}

#[test]
#[ignore = "rewrites tests/fixtures/journal-log-v1; run it on purpose"]
fn regenerate_the_journal_log_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let path = private_directory(dir.path(), "journal");
    golden_actions(&path);
    std::fs::create_dir_all(golden_directory()).unwrap();
    for name in ["journal.json", "journal.log"] {
        std::fs::write(golden_directory().join(name), read(&path, name)).unwrap();
    }
}
