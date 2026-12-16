#![cfg(feature = "execution-admission")]

//! A journal log written by the release that first wrote one stays readable (ADR 0175): the
//! files in `fixtures/journal-log-v1` are the frozen output of that writer. A later release runs
//! this file unchanged.
use briqyard_api::execution::admission::{
    fold_directory, read_directory, Journal, LogRefusal, Role, Status,
};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn copy(parent: &Path) -> PathBuf {
    let path = parent.join("journal");
    std::fs::create_dir(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    for (name, bytes) in [
        (
            "journal.json",
            include_bytes!("fixtures/journal-log-v1/journal.json").as_slice(),
        ),
        (
            "journal.log",
            include_bytes!("fixtures/journal-log-v1/journal.log").as_slice(),
        ),
    ] {
        std::fs::write(path.join(name), bytes).unwrap();
        std::fs::set_permissions(path.join(name), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

#[test]
fn a_runtime_that_reads_logs_replays_the_frozen_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let path = copy(dir.path());
    let report = read_directory(&path).unwrap();
    assert_eq!((report.seq, report.incomplete_tail), (6, false));
    assert_eq!(report.state["admissions"].as_object().unwrap().len(), 1);
    let journal = Journal::open(&path, Role::Host("host-1".into())).unwrap();
    assert_eq!(
        journal.status("admission-1").unwrap(),
        Some(Status::Finished)
    );
    assert!(
        journal.registration().unwrap().is_none(),
        "an open retires the registration"
    );
    drop(journal);
    assert!(
        !path.join("journal.log").exists(),
        "a runtime that writes no log folds at open"
    );
    assert!(std::fs::read(path.join("journal.json"))
        .unwrap()
        .starts_with(b"{\"v\":1,"));
}

#[test]
fn a_torn_fixture_is_refused_and_a_fold_refuses_it_too() {
    let dir = tempfile::tempdir().unwrap();
    let path = copy(dir.path());
    let log = std::fs::read(path.join("journal.log")).unwrap();
    std::fs::write(path.join("journal.log"), &log[..log.len() - 9]).unwrap();
    assert!(read_directory(&path).unwrap().incomplete_tail);
    assert!(matches!(
        Journal::open(&path, Role::Host("host-1".into())),
        Err(briqyard_api::execution::admission::Error::Log(
            LogRefusal::TornTail
        ))
    ));
    assert!(fold_directory(&path).is_err());
}
