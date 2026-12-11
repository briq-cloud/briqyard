#![cfg(feature = "execution-admission")]

//! Run by `hack/older-runtime-journal-check.sh` against the source of a runtime older than the
//! one that reads journal logs (ADR 0175). It is not part of this tree's tests: this tree
//! reads what the older one refuses.
use briqyard_api::execution::admission::{Journal, Role};
use std::os::unix::fs::PermissionsExt;

#[test]
fn the_older_runtime_refuses_a_v2_journal_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    std::fs::create_dir(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let files = [
        ("journal.json", include_bytes!("journal-log-v1/journal.json").as_slice()),
        ("journal.log", include_bytes!("journal-log-v1/journal.log").as_slice()),
    ];
    for (name, bytes) in files {
        std::fs::write(path.join(name), bytes).unwrap();
        std::fs::set_permissions(path.join(name), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let refused = Journal::open(&path, Role::Host("host-1".into()));
    assert!(refused.is_err(), "an older runtime must not open a v2 journal");
    for (name, bytes) in files {
        assert_eq!(std::fs::read(path.join(name)).unwrap(), bytes, "{name} changed");
    }
    assert!(!path.join("journal.next").exists());
}
