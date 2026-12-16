//! What an operator and a script do with a journal directory (ADR 0175).
use super::log_cases::{add, authority, expected, marks, private_directory};
use super::*;
use std::io::Write;

fn bytes(journal: &Journal) -> Vec<u8> {
    serde_json::to_vec(&*journal.state).unwrap()
}

#[test]
fn read_reports_the_folded_state_while_a_writer_holds_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = private_directory(dir.path(), "journal");
    let mut journal = Journal::open_logged(&path, authority()).unwrap();
    for id in ["a", "b", "c"] {
        add(&mut journal, id);
    }
    let report = read_directory(&path).unwrap();
    assert_eq!(report.seq, 3);
    assert!(!report.incomplete_tail);
    assert!(report.log_bytes > 0);
    assert_eq!(report.bytes, bytes(&journal).len());
    assert_eq!(
        report.state["uncertain_installations"],
        json!(expected(&["a", "b", "c"]))
    );
    assert_eq!(report.state, serde_json::to_value(&*journal.state).unwrap());
}

#[test]
fn read_never_takes_the_writer_lock_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = private_directory(dir.path(), "journal");
    let mut journal = Journal::open_logged(&path, authority()).unwrap();
    add(&mut journal, "a");
    drop(journal);
    std::fs::remove_file(path.join("writer.lock")).unwrap();
    let before: Vec<_> = ["journal.json", "journal.log"]
        .map(|name| std::fs::read(path.join(name)).unwrap())
        .into();
    read_directory(&path).unwrap();
    assert!(!path.join("writer.lock").exists());
    let after: Vec<_> = ["journal.json", "journal.log"]
        .map(|name| std::fs::read(path.join(name)).unwrap())
        .into();
    assert_eq!(before, after);
}

#[test]
fn read_reports_an_incomplete_tail_without_refusing() {
    let dir = tempfile::tempdir().unwrap();
    let path = private_directory(dir.path(), "journal");
    let mut journal = Journal::open_logged(&path, authority()).unwrap();
    for id in ["a", "b"] {
        add(&mut journal, id);
    }
    let mut log = std::fs::OpenOptions::new()
        .append(true)
        .open(path.join("journal.log"))
        .unwrap();
    log.write_all(b"0123456789abcdef {\"f\":1,\"seq\":3")
        .unwrap();
    let report = read_directory(&path).unwrap();
    assert!(report.incomplete_tail);
    assert_eq!(report.seq, 2);
    assert_eq!(
        report.state["uncertain_installations"],
        json!(expected(&["a", "b"]))
    );
}

#[test]
fn read_refuses_what_an_open_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let path = private_directory(dir.path(), "journal");
    drop(Journal::open(&path, authority()).unwrap());
    let report = read_directory(&path).unwrap();
    assert_eq!(
        (report.seq, report.log_bytes, report.incomplete_tail),
        (0, 0, false)
    );
    assert_eq!(
        report.bytes as u64,
        std::fs::metadata(path.join("journal.json")).unwrap().len()
    );
    std::fs::write(path.join("journal.log"), b"x").unwrap();
    std::fs::set_permissions(
        path.join("journal.log"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert!(matches!(
        read_directory(&path),
        Err(Error::Log(LogRefusal::V1WithLog))
    ));
    assert!(matches!(
        read_directory(&dir.path().join("missing")),
        Err(Error::Ownership)
    ));
}

#[test]
fn read_digests_every_credential_and_keeps_the_real_size() {
    let dir = tempfile::tempdir().unwrap();
    let path = private_directory(dir.path(), "journal");
    let fixture = include_bytes!("../../../../tests/fixtures/authority-retired-v1.json");
    std::fs::write(path.join("journal.json"), fixture).unwrap();
    std::fs::set_permissions(
        path.join("journal.json"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let state: Value = serde_json::from_slice(fixture).unwrap();
    let intent = state["delegation_intents"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap();
    let grant = intent["request"]["grant"].as_str().unwrap().to_owned();
    assert!(!grant.is_empty());
    let report = read_directory(&path).unwrap();
    let printed = serde_json::to_string(&report.state).unwrap();
    assert!(!printed.contains(&grant));
    assert!(printed.contains(&token_digest(&grant)));
    assert_eq!(
        report.bytes,
        serde_json::to_vec(&serde_json::from_value::<State>(state).unwrap())
            .unwrap()
            .len()
    );
}

#[test]
fn a_read_beside_a_writer_that_snapshots_sees_a_commit_boundary_or_says_it_changed() {
    let dir = tempfile::tempdir().unwrap();
    let path = private_directory(dir.path(), "journal");
    let mut journal = Journal::open_logged(&path, authority()).unwrap();
    journal.hooks.limit.set(Some(900));
    let done = std::sync::Arc::new(AtomicBool::new(false));
    let reader = {
        let (path, done) = (path.clone(), done.clone());
        std::thread::spawn(move || {
            let mut reads = 0;
            while !done.load(Ordering::SeqCst) {
                match read_directory(&path) {
                    Ok(report) => {
                        let marks = report.state["uncertain_installations"]
                            .as_array()
                            .unwrap()
                            .len();
                        assert!(
                            report.incomplete_tail || marks as u64 == report.seq,
                            "{marks} marks at seq {}",
                            report.seq
                        );
                        reads += 1;
                    }
                    Err(Error::Log(LogRefusal::Changed)) => {}
                    Err(other) => panic!("{other}"),
                }
            }
            reads
        })
    };
    for n in 0..300 {
        add(&mut journal, &format!("id-{n:03}"));
    }
    done.store(true, Ordering::SeqCst);
    assert!(reader.join().unwrap() > 0);
}

#[test]
fn fold_writes_v1_without_changing_the_state_and_only_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = private_directory(dir.path(), "journal");
    let mut journal = Journal::open_logged(&path, authority()).unwrap();
    for id in ["a", "b"] {
        add(&mut journal, id);
    }
    assert!(
        matches!(fold_directory(&path), Err(Error::Ownership)),
        "the writer is running"
    );
    let held = bytes(&journal);
    drop(journal);
    assert!(fold_directory(&path).unwrap());
    assert_eq!(std::fs::read(path.join("journal.json")).unwrap(), held);
    assert!(!path.join("journal.log").exists());
    assert!(!fold_directory(&path).unwrap());
    let journal = Journal::open(&path, authority()).unwrap();
    assert_eq!(marks(&journal), expected(&["a", "b"]));
}

#[test]
fn fold_and_repair_refuse_what_is_not_a_clean_tail() {
    let dir = tempfile::tempdir().unwrap();
    let path = private_directory(dir.path(), "journal");
    let mut journal = Journal::open_logged(&path, authority()).unwrap();
    for id in ["a", "b", "c"] {
        add(&mut journal, id);
    }
    drop(journal);
    let log = std::fs::read(path.join("journal.log")).unwrap();
    assert!(
        repair_tail(&path, 1).unwrap().is_none(),
        "no tail to repair"
    );
    let mut torn = log.clone();
    torn.extend(b"abc");
    std::fs::write(path.join("journal.log"), &torn).unwrap();
    assert!(matches!(
        fold_directory(&path),
        Err(Error::Log(LogRefusal::TornTail))
    ));
    let mut damaged = log.clone();
    damaged[70] ^= 1;
    damaged.extend(b"abc");
    std::fs::write(path.join("journal.log"), &damaged).unwrap();
    assert!(matches!(
        repair_tail(&path, 1),
        Err(Error::Log(LogRefusal::Corrupt))
    ));
    assert_eq!(std::fs::read(path.join("journal.log")).unwrap(), damaged);
    assert!(std::fs::read_dir(&path).unwrap().all(|entry| !entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with("journal.tail")));
}

#[test]
fn capacity_projection_reads_a_directory_as_its_folded_v1() {
    let dir = tempfile::tempdir().unwrap();
    let path = private_directory(dir.path(), "journal");
    let mut journal = Journal::open_logged(&path, authority()).unwrap();
    add(&mut journal, "a");
    let from_directory = project_capacity(&path, 1_999_000).unwrap();
    assert_eq!(from_directory.bytes_before, bytes(&journal).len());
    drop(journal);
    fold_directory(&path).unwrap();
    let from_file = project_capacity(&path.join("journal.json"), 1_999_000).unwrap();
    assert_eq!(from_file.bytes_before, from_directory.bytes_before);
}
