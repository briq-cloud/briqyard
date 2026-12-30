use super::*;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;

fn file(path: PathBuf, content: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn array(block: &Path, name: &str, state: &str, degraded: u64, members: &[&str]) {
    let md = block.join(name).join("md");
    file(md.join("array_state"), &format!("{state}\n"));
    file(md.join("level"), "raid1\n");
    file(md.join("degraded"), &format!("{degraded}\n"));
    for (i, s) in members.iter().enumerate() {
        file(md.join(format!("dev-nvme{i}n1p1/state")), &format!("{s}\n"));
    }
}

fn found(name: &str, healthy: bool, missing: u64, failed: u64) -> Array {
    Array {
        name: name.into(),
        healthy,
        missing,
        failed,
    }
}

#[test]
fn healthy_arrays_and_pool() {
    let dir = tempfile::tempdir().unwrap();
    array(dir.path(), "md1", "clean", 0, &["in_sync", "in_sync"]);
    array(
        dir.path(),
        "md2",
        "active",
        0,
        &["in_sync", "in_sync,write_mostly"],
    );
    fs::create_dir_all(dir.path().join("nvme0n1")).unwrap();
    let md = read_md(dir.path());
    assert!(md.read);
    assert_eq!(
        md.arrays,
        [found("md1", true, 0, 0), found("md2", true, 0, 0)]
    );
    file(dir.path().join("byard/state"), "ONLINE\n");
    let pool = read_zpool(dir.path(), "byard");
    assert!(pool.read);
    assert_eq!(pool.pool.unwrap().state, "online");
}

#[test]
fn a_faulty_member_and_a_degraded_pool() {
    let dir = tempfile::tempdir().unwrap();
    array(dir.path(), "md1", "clean", 1, &["faulty", "in_sync"]);
    assert_eq!(read_md(dir.path()).arrays, [found("md1", false, 1, 1)]);
    file(dir.path().join("byard/state"), "DEGRADED\n");
    assert_eq!(
        read_zpool(dir.path(), "byard").pool.unwrap().state,
        "degraded"
    );
}

#[test]
fn a_missing_member_and_an_array_that_is_not_running() {
    let dir = tempfile::tempdir().unwrap();
    array(dir.path(), "md1", "clean", 1, &["in_sync"]);
    file(dir.path().join("md2/md/array_state"), "inactive\n");
    let md = read_md(dir.path());
    assert!(md.read);
    assert_eq!(
        md.arrays,
        [found("md1", false, 1, 0), found("md2", false, 0, 0)]
    );
}

#[test]
fn an_array_that_takes_no_write_is_not_healthy() {
    let dir = tempfile::tempdir().unwrap();
    array(dir.path(), "md1", "broken", 0, &["in_sync", "in_sync"]);
    array(
        dir.path(),
        "md2",
        "write-pending",
        0,
        &["in_sync", "in_sync"],
    );
    array(dir.path(), "md3", "suspended", 0, &["in_sync", "in_sync"]);
    array(dir.path(), "md4", "read-auto", 0, &["in_sync", "in_sync"]);
    let healthy: Vec<_> = read_md(dir.path())
        .arrays
        .iter()
        .map(|a| a.healthy)
        .collect();
    assert_eq!(healthy, [false, false, false, true]);
}

#[test]
fn what_cannot_be_read_is_said_and_the_rest_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    array(dir.path(), "md1", "clean", 0, &["in_sync", "in_sync"]);
    array(dir.path(), "md2", "clean", 0, &["in_sync", "in_sync"]);
    fs::remove_file(dir.path().join("md2/md/degraded")).unwrap();
    let md = read_md(dir.path());
    assert!(!md.read);
    assert_eq!(md.arrays, [found("md1", true, 0, 0)]);
    assert_eq!(read_md(&dir.path().join("none")), Sample::default());
    assert_eq!(read_zpool(dir.path(), "byard"), Sample::default());
    assert_eq!(read_root(&dir.path().join("none")), Sample::default());
}

#[test]
fn the_root_filesystem_is_measured() {
    let dir = tempfile::tempdir().unwrap();
    let root = read_root(dir.path()).root.unwrap();
    assert!(root.size > 0 && root.used + root.avail <= root.size);
}

fn page(path: &Path) -> io::Result<[u8; 512]> {
    if path.ends_with("nvme1") {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let mut page = [0; 512];
    page[0] = 0x04;
    page[3] = 97;
    page[4] = 10;
    page[5] = 42;
    page[160..176].copy_from_slice(&7u128.to_le_bytes());
    Ok(page)
}

#[test]
fn a_drive_that_does_not_answer_leaves_the_others_read() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("nvme0")).unwrap();
    let dev = Path::new("/dev");
    let one = read_nvme(dir.path(), dev, page);
    assert!(one.read);
    assert_eq!(
        one.drives,
        [Drive {
            device: "nvme0".into(),
            critical_warning: 4,
            spare_percent: 97,
            spare_threshold_percent: 10,
            used_percent: 42,
            media_errors: 7,
        }]
    );
    fs::create_dir_all(dir.path().join("nvme1")).unwrap();
    let two = read_nvme(dir.path(), dev, page);
    assert!(!two.read);
    assert_eq!(two.drives, one.drives);
    let none = read_nvme(&dir.path().join("none"), dev, page);
    assert!(none.read && none.drives.is_empty());
}

#[test]
fn a_read_that_hangs_is_started_once_and_holds_nothing_up() {
    let (release, held) = mpsc::channel::<()>();
    let held = Mutex::new(held);
    let started = Arc::new(AtomicUsize::new(0));
    let count = started.clone();
    let monitor = Monitor::new(vec![
        (
            Source::Nvme,
            Arc::new(move || {
                count.fetch_add(1, Ordering::SeqCst);
                let _ = held.lock().unwrap().recv();
                Sample {
                    read: true,
                    ..Default::default()
                }
            }),
        ),
        (
            Source::Md,
            Arc::new(|| Sample {
                read: true,
                ..Default::default()
            }),
        ),
    ]);
    let wait = |until: &dyn Fn() -> bool| {
        let began = Instant::now();
        while !until() {
            assert!(began.elapsed() < Duration::from_secs(10), "no answer");
            std::thread::yield_now();
        }
    };
    let read = |now: Instant, source: Source| {
        monitor
            .snapshot(now)
            .sources
            .into_iter()
            .find(|(s, _)| *s == source)
            .map(|(_, sample)| sample.read)
    };
    monitor.poll();
    wait(&|| read(Instant::now(), Source::Md) == Some(true));
    wait(&|| started.load(Ordering::SeqCst) == 1);
    monitor.poll();
    assert_eq!(read(Instant::now(), Source::Nvme), None, "no sample yet");
    let late = Instant::now() + DEADLINE + Duration::from_secs(1);
    assert_eq!(read(late, Source::Nvme), Some(false));
    assert_eq!(started.load(Ordering::SeqCst), 1);
    let stale = Instant::now() + STALE + Duration::from_secs(1);
    assert_eq!(read(stale, Source::Md), Some(false));
    release.send(()).unwrap();
    wait(&|| read(Instant::now(), Source::Nvme) == Some(true));
}
