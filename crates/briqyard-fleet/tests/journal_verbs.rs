//! `briqyard-fleet journal` and its probe (ADR 0175), on the frozen journal-log fixture.
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn copy(parent: &Path) -> PathBuf {
    let path = parent.join("journal");
    std::fs::create_dir(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    for (name, bytes) in [
        (
            "journal.json",
            include_bytes!("../../briqyard-api/tests/fixtures/journal-log-v1/journal.json")
                .as_slice(),
        ),
        (
            "journal.log",
            include_bytes!("../../briqyard-api/tests/fixtures/journal-log-v1/journal.log")
                .as_slice(),
        ),
    ] {
        std::fs::write(path.join(name), bytes).unwrap();
        std::fs::set_permissions(path.join(name), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

fn fleet(args: &[&str], path: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_briqyard-fleet"))
        .arg("journal")
        .args(args)
        .arg(path)
        .output()
        .unwrap()
}

#[test]
fn the_probe_answers_the_log_format_and_nothing_else() {
    let output = Command::new(env!("CARGO_BIN_EXE_briqyard-fleet"))
        .arg("execution-journal-capabilities")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        output.stdout,
        b"execution-journal-log-v1\nexecution-journal-log-writer-v1\n"
    );
    let unknown = Command::new(env!("CARGO_BIN_EXE_briqyard-fleet"))
        .arg("execution-journal-capabilities-v2")
        .output()
        .unwrap();
    assert!(!unknown.status.success());
}

#[test]
fn read_prints_one_json_object_and_never_takes_the_writer_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = copy(dir.path());
    let output = fleet(&["read"], &path);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["seq"], 6);
    assert_eq!(report["incomplete_tail"], false);
    assert_eq!(report["state"]["v"], 1);
    assert!(report["bytes"].as_u64().unwrap() > 0);
    assert!(report["log_bytes"].as_u64().unwrap() > 0);
    assert!(!path.join("writer.lock").exists());
    let log = std::fs::read(path.join("journal.log")).unwrap();
    std::fs::write(path.join("journal.log"), &log[..log.len() - 5]).unwrap();
    let torn: serde_json::Value = serde_json::from_slice(&fleet(&["read"], &path).stdout).unwrap();
    assert_eq!(torn["incomplete_tail"], true);
    assert_eq!(torn["seq"], 5);
}

#[test]
fn a_failed_verb_prints_nothing_on_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    for verb in ["read", "repair-tail", "fold"] {
        let output = fleet(&[verb], &missing);
        assert!(!output.status.success(), "{verb}");
        assert!(output.stdout.is_empty(), "{verb}");
        assert!(!output.stderr.is_empty(), "{verb}");
    }
    let path = copy(dir.path());
    let output = fleet(&["repair-tail"], &path);
    assert!(!output.status.success(), "no torn tail to repair");
    assert!(output.stdout.is_empty());
}

#[test]
fn repair_tail_then_fold_make_a_v1_journal() {
    let dir = tempfile::tempdir().unwrap();
    let path = copy(dir.path());
    let log = std::fs::read(path.join("journal.log")).unwrap();
    std::fs::write(path.join("journal.log"), &log[..log.len() - 5]).unwrap();
    let fold = fleet(&["fold"], &path);
    assert!(!fold.status.success(), "a torn tail is not folded");
    let repaired = fleet(&["repair-tail"], &path);
    assert!(
        repaired.status.success(),
        "{}",
        String::from_utf8_lossy(&repaired.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&repaired.stdout).unwrap();
    assert_eq!(report["seq"], 5);
    assert!(path.join(report["archive"].as_str().unwrap()).exists());
    let folded = fleet(&["fold"], &path);
    assert_eq!(folded.stdout, b"{\"folded\":true}\n");
    assert!(!path.join("journal.log").exists());
    assert!(std::fs::read(path.join("journal.json"))
        .unwrap()
        .starts_with(b"{\"v\":1,"));
    assert_eq!(fleet(&["fold"], &path).stdout, b"{\"folded\":false}\n");
}
