//! A host's dispatch evidence through the journal log (ADR 0192, ADR 0049): a process killed
//! or out of disk while it admits commands keeps every admission it acknowledged, and none of
//! them can be admitted again.
use super::log_cases::private_directory;
use super::*;
use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const CHILD: &str = "execution::admission::tests::log_lifecycle::child";

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn admission(n: usize) -> String {
    format!("admission-{n}")
}

/// A host journal that writes the log, fenced and installed as a controller leaves it, and the
/// fixture that signs one command after another. A reopened journal takes a new authority epoch.
fn open(path: &Path, epoch: &str) -> (Journal, Fixture) {
    let mut journal = Journal::open_logged(path, Role::Host("host-1".into())).unwrap();
    let instance = journal.instance().to_owned();
    let fixture = Fixture::with_units(epoch, 1_000_000, 1_000_000);
    journal
        .fence("authority-1", epoch, &instance, clock())
        .unwrap();
    journal
        .install(&fixture.bundle(), &instance, clock())
        .unwrap();
    (journal, fixture)
}

#[derive(Default)]
struct Acked {
    consumed: Vec<usize>,
    finished: Vec<usize>,
}

/// Runs the child on `path` until it ends by itself or is killed after `kill_after`.
fn run(path: &Path, limit: Option<u64>, kill_after: Option<Duration>) -> Acked {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--ignored",
            "--exact",
            CHILD,
            "--nocapture",
            "--test-threads=1",
        ])
        .env("BRIQYARD_LIFECYCLE_DIRECTORY", path)
        .env(
            "BRIQYARD_LIFECYCLE_FILE_LIMIT",
            limit.unwrap_or(0).to_string(),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = Running(command.spawn().unwrap());
    let stdout = child.0.stdout.take().unwrap();
    let started = Instant::now();
    let mut acked = Acked::default();
    let mut killed = false;
    for line in BufReader::new(stdout).lines() {
        let line = line.unwrap();
        if let Some(n) = line.strip_prefix("consumed ") {
            acked.consumed.push(n.parse().unwrap());
        }
        if let Some(n) = line.strip_prefix("finished ") {
            acked.finished.push(n.parse().unwrap());
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the child did not end"
        );
        if !killed
            && acked.consumed.len() >= 3
            && kill_after.is_some_and(|after| started.elapsed() >= after)
        {
            child.0.kill().unwrap();
            killed = true;
        }
    }
    child.0.wait().unwrap();
    acked
}

/// The child: admits and finishes commands until it is killed or a commit fails. A file size
/// limit fails the write that crosses it as a full disk does: part of it lands, then an error.
#[test]
#[ignore = "the child of the lifecycle tests"]
fn child() {
    let Some(path) = std::env::var_os("BRIQYARD_LIFECYCLE_DIRECTORY") else {
        return;
    };
    let (mut journal, mut fixture) = open(Path::new(&path), "epoch-1");
    let limit: u64 = std::env::var("BRIQYARD_LIFECYCLE_FILE_LIMIT")
        .unwrap()
        .parse()
        .unwrap();
    if limit > 0 {
        let bound = libc::rlimit {
            rlim_cur: limit,
            rlim_max: limit,
        };
        // SAFETY: ignoring a signal installs no handler code, and `bound` outlives the call.
        unsafe {
            assert_ne!(libc::signal(libc::SIGXFSZ, libc::SIG_IGN), libc::SIG_ERR);
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &bound), 0);
        }
    }
    println!("started");
    for n in 0..4_000 {
        fixture.permit.admission = admission(n);
        if journal.consume(&fixture.bundle(), clock()).is_err() {
            break;
        }
        println!("consumed {n}");
        if journal.finish(&fixture.permit, clock()).is_err() {
            break;
        }
        println!("finished {n}");
    }
    // A writer whose commit failed stays stopped.
    fixture.permit.admission = admission(1_000_000);
    assert!(limit == 0 || journal.consume(&fixture.bundle(), clock()).is_err());
}

/// Opens what a child left, as an operator does, and checks it against what was acknowledged.
fn check(path: &Path, acked: &Acked, tail: u64) {
    match Journal::open(path, Role::Host("host-1".into())) {
        Ok(journal) => drop(journal),
        Err(Error::Log(LogRefusal::TornTail)) => {
            repair_tail(path, tail).unwrap().expect("a torn tail");
        }
        Err(other) => panic!("{other}"),
    }
    let (mut journal, mut fixture) = open(path, "epoch-2");
    for &n in &acked.consumed {
        let status = journal.status(&admission(n)).unwrap();
        assert!(
            status.is_some(),
            "admission {n} was acknowledged and is gone"
        );
        if acked.finished.contains(&n) {
            assert_eq!(status, Some(Status::Finished), "admission {n}");
        }
        fixture.permit.admission = admission(n);
        assert!(
            matches!(
                journal.consume(&fixture.bundle(), clock()),
                Err(Error::AlreadyAdmitted)
            ),
            "admission {n} could run twice"
        );
    }
    // At most the command in flight was recorded without its caller hearing of it.
    let unheard = journal.state.admissions.len() - acked.consumed.len();
    assert!(unheard <= 1, "{unheard} admissions nobody acknowledged");
}

#[test]
fn a_killed_host_loses_no_admission_and_admits_none_twice() {
    for seed in 0..12u64 {
        let dir = tempfile::tempdir().unwrap();
        let path = private_directory(dir.path(), "journal");
        let acked = run(&path, None, Some(Duration::from_millis(20 + seed * 23)));
        assert!(acked.consumed.len() >= 3, "seed {seed}");
        check(&path, &acked, seed);
    }
}

#[test]
fn a_full_disk_loses_no_admission_and_admits_none_twice() {
    for (tail, limit) in [20_000, 33_000, 64 * 1024, 100_000, 150_000]
        .into_iter()
        .enumerate()
    {
        let dir = tempfile::tempdir().unwrap();
        let path = private_directory(dir.path(), "journal");
        let acked = run(&path, Some(limit), None);
        assert!(!acked.consumed.is_empty(), "limit {limit}");
        assert!(acked.consumed.len() < 4_000, "limit {limit}: never full");
        check(&path, &acked, tail as u64);
    }
}
