//! Every durable step of the writer failing once, and what an open then finds (ADR 0175).
use super::log_cases::{add, authority, expected, marks, private_directory};
use super::*;
use crate::execution::admission::log_writer::NEXT_OPEN_FAILS;

fn setup(parent: &Path, ids: &[&str]) -> (PathBuf, Journal) {
    let path = private_directory(parent, "journal");
    let mut journal = Journal::open_logged(&path, authority()).unwrap();
    for id in ids {
        add(&mut journal, id);
    }
    (path, journal)
}

fn fail_nth(journal: &Journal, n: usize) {
    journal
        .hooks
        .target
        .set(Some(("*", journal.hooks.checkpoints() + n)));
}

/// What a runtime that writes no log finds after a failure: the state the operation began
/// with or the one it would have made, or a refusal an operator resolves; never anything else.
fn after_failure(path: &Path, pre: &[&str], post: &[&str], what: &str) {
    match Journal::open(path, authority()) {
        Ok(journal) => {
            let found = marks(&journal);
            assert!(
                found == expected(pre) || found == expected(post),
                "{what}: found {found:?}"
            );
        }
        Err(Error::Persistence) => assert!(
            path.join("journal.next").exists(),
            "{what}: refused with no retained journal.next"
        ),
        Err(Error::Log(LogRefusal::TornTail)) => {}
        Err(other) => panic!("{what}: {other}"),
    }
}

#[test]
fn a_failed_commit_poisons_the_writer_and_reopens_to_a_known_state() {
    for (limit, label) in [(None, "append"), (Some(1), "snapshot")] {
        let mut steps = 0;
        for n in 0..30 {
            let dir = tempfile::tempdir().unwrap();
            let (path, mut journal) = setup(dir.path(), &["a", "b"]);
            journal.hooks.limit.set(limit);
            fail_nth(&journal, n);
            let result = journal.refuse_installation_readiness("authority", "c");
            if result.is_ok() {
                break;
            }
            steps += 1;
            assert!(matches!(result, Err(Error::Persistence)), "{label} {n}");
            assert!(matches!(
                journal.refuse_installation_readiness("authority", "d"),
                Err(Error::Persistence)
            ));
            assert_eq!(
                marks(&journal),
                expected(&["a", "b"]),
                "memory never advances"
            );
            drop(journal);
            after_failure(
                &path,
                &["a", "b"],
                &["a", "b", "c"],
                &format!("{label} {n}"),
            );
        }
        assert!(steps >= 2, "{label}: {steps} steps");
    }
}

#[test]
fn a_frame_written_before_a_failed_fdatasync_is_applied_at_the_next_open() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut journal) = setup(dir.path(), &["a"]);
    let seen = journal.hooks.seen("append_fdatasync");
    journal.hooks.target.set(Some(("append_fdatasync", seen)));
    assert!(journal
        .refuse_installation_readiness("authority", "b")
        .is_err());
    drop(journal);
    let journal = Journal::open(&path, authority()).unwrap();
    assert_eq!(marks(&journal), expected(&["a", "b"]));
}

#[test]
fn a_short_write_is_a_torn_tail_that_repair_tail_archives() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut journal) = setup(dir.path(), &["a", "b"]);
    let seen = journal.hooks.seen("append");
    journal.hooks.target.set(Some(("append", seen)));
    assert!(journal
        .refuse_installation_readiness("authority", "c")
        .is_err());
    drop(journal);
    assert!(matches!(
        Journal::open(&path, authority()),
        Err(Error::Log(LogRefusal::TornTail))
    ));
    let log = std::fs::read(path.join("journal.log")).unwrap();
    let report = repair_tail(&path, 7).unwrap().expect("a torn tail");
    assert_eq!(report.seq, 2);
    assert_eq!(report.archive, "journal.tail-2-7");
    let archived = std::fs::read(path.join(&report.archive)).unwrap();
    assert_eq!(archived.len() as u64, report.bytes);
    assert_eq!(
        std::fs::read(path.join("journal.log")).unwrap(),
        log[..log.len() - archived.len()]
    );
    assert_eq!(log[log.len() - archived.len()..], archived[..]);
    assert_eq!(
        std::fs::metadata(path.join(&report.archive))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let journal = Journal::open(&path, authority()).unwrap();
    assert_eq!(marks(&journal), expected(&["a", "b"]));
    assert!(repair_tail(&path, 8).is_err(), "the journal is running");
}

#[test]
fn opening_a_log_writer_fails_at_every_step_to_a_known_state() {
    for start in ["fresh", "v1", "v2"] {
        let mut steps = 0;
        for n in 0..30 {
            let dir = tempfile::tempdir().unwrap();
            let path = match start {
                "v2" => {
                    let (path, journal) = setup(dir.path(), &["a", "b"]);
                    drop(journal);
                    path
                }
                _ => {
                    let path = private_directory(dir.path(), "journal");
                    if start == "v1" {
                        let mut journal = Journal::open(&path, authority()).unwrap();
                        for id in ["a", "b"] {
                            add(&mut journal, id);
                        }
                    }
                    path
                }
            };
            let pre: &[&str] = if start == "fresh" { &[] } else { &["a", "b"] };
            NEXT_OPEN_FAILS.with(|f| f.set(Some(("*", n))));
            let result = Journal::open_logged(&path, authority());
            NEXT_OPEN_FAILS.with(|f| f.set(None));
            if result.is_ok() {
                break;
            }
            steps += 1;
            after_failure(&path, pre, pre, &format!("open from {start} at {n}"));
        }
        assert!(steps >= 5, "{start}: {steps} steps");
    }
}

/// The fold a runtime that writes no log runs when it opens a v2 directory (a rollback): a
/// failure at any step leaves a retained `journal.next` that refuses the next open, or a
/// directory that opens at once with every acknowledged commit.
#[test]
fn the_fold_of_a_rollback_open_fails_at_every_step_to_a_known_state() {
    let (mut refused, mut opened) = (0, 0);
    let mut steps = 0;
    for n in 0..40 {
        let dir = tempfile::tempdir().unwrap();
        let (path, journal) = setup(dir.path(), &["a", "b"]);
        drop(journal);
        NEXT_OPEN_FAILS.with(|f| f.set(Some(("*", n))));
        let result = Journal::open(&path, authority());
        NEXT_OPEN_FAILS.with(|f| f.set(None));
        if result.is_ok() {
            break;
        }
        steps += 1;
        let retained = path.join("journal.next").exists();
        match Journal::open(&path, authority()) {
            Err(Error::Persistence) => {
                assert!(retained, "fold {n}: refused with no retained journal.next");
                refused += 1;
            }
            Ok(journal) => {
                assert!(!retained, "fold {n}: opened over a retained journal.next");
                assert_eq!(marks(&journal), expected(&["a", "b"]), "fold {n}");
                opened += 1;
            }
            Err(other) => panic!("fold {n}: {other}"),
        }
    }
    assert!(steps >= 12, "{steps} steps");
    assert!(
        refused >= 4 && opened >= 4,
        "{refused} refused, {opened} opened"
    );
}

#[test]
fn close_fails_at_every_step_to_a_known_state() {
    let mut steps = 0;
    for n in 0..40 {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut journal) = setup(dir.path(), &["a", "b"]);
        fail_nth(&journal, n);
        if journal.close().is_ok() {
            break;
        }
        steps += 1;
        assert!(matches!(journal.status("x"), Err(Error::Closed)));
        drop(journal);
        after_failure(&path, &["a", "b"], &["a", "b"], &format!("close {n}"));
        let found = Journal::open(&path, authority());
        if let Err(error) = found {
            assert!(matches!(error, Error::Persistence), "close {n}: {error}");
        }
    }
    assert!(steps >= 9, "{steps} steps");
}

/// A kill between the snapshot an open writes and its truncate leaves frames of the old
/// instance below a snapshot of the new: the next open must start (ADR 0175, Fable P3).
#[test]
fn a_kill_between_the_snapshot_of_an_open_and_its_truncate_reopens() {
    let dir = tempfile::tempdir().unwrap();
    let (path, journal) = setup(dir.path(), &["a", "b"]);
    drop(journal);
    NEXT_OPEN_FAILS.with(|f| f.set(Some(("truncate", 0))));
    assert!(Journal::open_logged(&path, authority()).is_err());
    let snapshot = std::fs::read(path.join("journal.json")).unwrap();
    assert!(snapshot.starts_with(b"{\"v\":2,\"format\":1,\"seq\":2,"));
    assert!(!std::fs::read(path.join("journal.log")).unwrap().is_empty());
    for _ in 0..2 {
        let journal = Journal::open_logged(&path, authority()).unwrap();
        assert_eq!(marks(&journal), expected(&["a", "b"]));
    }
}
