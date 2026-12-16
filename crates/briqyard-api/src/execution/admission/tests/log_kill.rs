//! A process killed inside the append of a small frame that crosses a page of the log
//! (ADR 0175, ADR 0049): every commit it acknowledged is there at the next open, and nothing
//! after a torn frame is accepted. The child is this test binary, run once more on its own
//! ignored test; it ends with the parent and the parent ends it.
use super::log_cases::{add, authority, private_directory};
use super::*;
use std::{
    io::{BufRead, BufReader},
    os::unix::process::ExitStatusExt,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const CHILD: &str = "execution::admission::tests::log_kill::child";

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn id(n: usize) -> String {
    format!("{n}-{}", "x".repeat(n % 37))
}

/// The commits a child acknowledged before it ended, and how it ended.
fn run(path: &Path, tear: bool, kill_after: Option<Duration>) -> (Vec<String>, Option<i32>) {
    let mut child = Running(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                CHILD,
                "--nocapture",
                "--test-threads=1",
            ])
            .env("BRIQYARD_LOG_KILL_DIRECTORY", path)
            .env("BRIQYARD_LOG_KILL_TEAR", if tear { "1" } else { "0" })
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let started = Instant::now();
    let mut acked = Vec::new();
    let mut killed = false;
    for line in BufReader::new(stdout).lines() {
        let line = line.unwrap();
        if let Some(id) = line.strip_prefix("ack ") {
            acked.push(id.to_owned());
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the child did not end"
        );
        if !killed && acked.len() >= 3 && kill_after.is_some_and(|after| started.elapsed() >= after)
        {
            child.0.kill().unwrap();
            killed = true;
        }
    }
    let status = child.0.wait().unwrap();
    (acked, status.signal())
}

/// The child: commits until it is killed or its append is torn at a page boundary.
#[test]
#[ignore = "the child of the kill tests"]
fn child() {
    let Some(path) = std::env::var_os("BRIQYARD_LOG_KILL_DIRECTORY") else {
        return;
    };
    let mut journal = Journal::open_logged(Path::new(&path), authority()).unwrap();
    journal
        .hooks
        .tear_at_page
        .set(std::env::var("BRIQYARD_LOG_KILL_TEAR").as_deref() == Ok("1"));
    println!("started");
    for n in 0.. {
        let id = id(n);
        journal
            .refuse_installation_readiness("authority", &id)
            .unwrap();
        println!("ack {id}");
        if n > 100_000 {
            return;
        }
    }
}

fn marks_of(journal: &Journal) -> Vec<String> {
    journal
        .state
        .uncertain_installations
        .iter()
        .cloned()
        .collect()
}

fn sorted(ids: &[String]) -> Vec<String> {
    let mut marks: Vec<String> = ids.iter().map(|id| format!("authority:{id}")).collect();
    marks.sort();
    marks
}

#[test]
fn a_small_frame_torn_at_a_page_boundary_loses_no_acknowledged_commit() {
    for seed in 0..8usize {
        let dir = tempfile::tempdir().unwrap();
        let path = private_directory(dir.path(), "journal");
        // Frames of 150 to 300 bytes: this many acknowledged before the first crossing
        // differs with the seed through the offset the child starts at.
        let mut warm = Journal::open_logged(&path, authority()).unwrap();
        for n in 0..seed * 3 {
            add(&mut warm, &format!("warm-{n}"));
        }
        drop(warm);
        let warmed: Vec<String> = (0..seed * 3).map(|n| format!("warm-{n}")).collect();
        let (acked, signal) = run(&path, true, None);
        assert_eq!(signal, Some(libc::SIGABRT), "seed {seed}");
        assert!(!acked.is_empty(), "seed {seed}");
        let all: Vec<String> = warmed.iter().chain(&acked).cloned().collect();
        assert!(matches!(
            Journal::open(&path, authority()),
            Err(Error::Log(LogRefusal::TornTail))
        ));
        let log = std::fs::read(path.join("journal.log")).unwrap();
        assert!(log.last() != Some(&b'\n'), "the log ends mid-frame");
        assert_eq!(log.len() % 4096, 0, "the tear is at a page boundary");
        let report = read_directory(&path).unwrap();
        assert!(report.incomplete_tail);
        assert_eq!(
            report.state["uncertain_installations"],
            serde_json::to_value(sorted(&all)).unwrap()
        );
        // A complete frame written after the torn bytes is not accepted behind them.
        let mut appended = log.clone();
        let frame = log.rsplit(|b| *b == b'\n').nth(1).unwrap().to_vec();
        appended.extend(&frame);
        appended.push(b'\n');
        std::fs::write(path.join("journal.log"), &appended).unwrap();
        assert!(matches!(
            Journal::open(&path, authority()),
            Err(Error::Log(LogRefusal::TornTail))
        ));
        std::fs::write(path.join("journal.log"), &log).unwrap();
        repair_tail(&path, seed as u64)
            .unwrap()
            .expect("a torn tail");
        let journal = Journal::open(&path, authority()).unwrap();
        assert_eq!(marks_of(&journal), sorted(&all), "seed {seed}");
    }
}

#[test]
fn a_killed_writer_leaves_every_acknowledged_commit() {
    for seed in 0..6u64 {
        let dir = tempfile::tempdir().unwrap();
        let path = private_directory(dir.path(), "journal");
        let (acked, _) = run(&path, false, Some(Duration::from_millis(30 + seed * 17)));
        let found = match Journal::open(&path, authority()) {
            Ok(journal) => marks_of(&journal),
            Err(Error::Log(LogRefusal::TornTail)) => {
                repair_tail(&path, seed).unwrap().expect("a torn tail");
                marks_of(&Journal::open(&path, authority()).unwrap())
            }
            Err(other) => panic!("seed {seed}: {other}"),
        };
        for id in sorted(&acked) {
            assert!(
                found.contains(&id),
                "seed {seed}: {id} was acknowledged and is gone"
            );
        }
        assert!(acked.len() >= 3);
        assert!(
            found.len() <= acked.len() + 1,
            "at most the commit in flight"
        );
    }
}
