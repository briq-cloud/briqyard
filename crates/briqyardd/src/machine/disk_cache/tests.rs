use super::*;
use crate::machine::tests::harness;
use std::sync::mpsc;

const MIB: u64 = 1 << 20;
const THRESHOLD: u64 = 32 * MIB;

#[derive(Default)]
struct Fake {
    machines: Mutex<HashMap<String, (u64, u64)>>,
    reads: AtomicU64,
    drops: Mutex<Vec<String>>,
    /// The slab a drop leaves.
    left: AtomicU64,
    fails: AtomicBool,
    /// A drop of this machine does not return until it is told to.
    stuck: Mutex<Option<(String, mpsc::Receiver<()>)>>,
}

impl Fake {
    fn set(&self, id: &str, reclaimed: u64, slab: u64) {
        self.machines
            .lock()
            .unwrap()
            .insert(id.into(), (reclaimed, slab));
    }

    fn dropped(&self) -> Vec<String> {
        self.drops.lock().unwrap().clone()
    }
}

impl Host for Fake {
    fn memory(&self, id: &str) -> Option<Memory> {
        self.reads.fetch_add(1, SeqCst);
        let machines = self.machines.lock().unwrap();
        machines
            .get(id)
            .map(|&(reclaimed, slab)| Memory { reclaimed, slab })
    }

    fn drop_cached(&self, disks: &[PathBuf]) -> std::io::Result<()> {
        let id = disks[0].display().to_string();
        let stuck = {
            let mut stuck = self.stuck.lock().unwrap();
            stuck.take_if(|(of, _)| *of == id)
        };
        if let Some((_, until)) = stuck {
            let _ = until.recv();
        }
        self.drops.lock().unwrap().push(id.clone());
        if self.fails.load(SeqCst) {
            return Err(std::io::Error::other("no such disk"));
        }
        if let Some(m) = self.machines.lock().unwrap().get_mut(&id) {
            m.1 = self.left.load(SeqCst);
        }
        Ok(())
    }
}

fn target(id: &str) -> Target {
    Target {
        id: id.into(),
        disks: vec![id.into()],
    }
}

fn watch() -> (Watch, Arc<Fake>, Arc<DiskCacheStats>) {
    let fake = Arc::new(Fake::default());
    let stats = Arc::new(DiskCacheStats::default());
    let watch = Watch::new(THRESHOLD, fake.clone(), stats.clone());
    (watch, fake, stats)
}

/// Waits for the drops' threads.
fn until(done: impl Fn() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < Duration::from_secs(5), "never happened");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn settled(stats: &DiskCacheStats) {
    until(|| stats.dropping.lock().unwrap().is_empty());
}

#[test]
fn a_machine_that_reclaims_nothing_keeps_its_cache_while_the_index_is_small() {
    let (mut watch, fake, stats) = watch();
    let a = [target("a")];
    let now = Instant::now();
    fake.set("a", 0, INDEX_CAP * THRESHOLD - 1);
    watch.look(&a, now);
    assert_eq!(watch.look(&a, now + EVERY), EVERY);
    assert!(fake.dropped().is_empty());
    assert_eq!(stats.behind.load(SeqCst), 0);
}

#[test]
fn an_index_past_the_cap_is_dropped_before_any_reclaim() {
    let (mut watch, fake, stats) = watch();
    let a = [target("a")];
    let now = Instant::now();
    fake.set("a", 0, THRESHOLD);
    assert_eq!(watch.look(&a, now), EVERY_WHILE_GROWING);
    assert!(fake.dropped().is_empty());
    fake.set("a", 0, INDEX_CAP * THRESHOLD);
    watch.look(&a, now + EVERY);
    until(|| stats.drops.load(SeqCst) == 1);
    assert_eq!(stats.behind.load(SeqCst), 0);
}

#[test]
fn a_drop_follows_the_records_growing_past_the_threshold() {
    let (mut watch, fake, stats) = watch();
    let a = [target("a")];
    let now = Instant::now();
    fake.set("a", 1, THRESHOLD - 1);
    watch.look(&a, now);
    assert!(fake.dropped().is_empty());

    fake.set("a", 2, THRESHOLD);
    watch.look(&a, now + EVERY);
    until(|| stats.drops.load(SeqCst) == 1);
    settled(&stats);

    // What a drop left is not tried again at once, only once it has grown by the threshold.
    fake.left.store(40 * MIB, SeqCst);
    fake.set("a", 3, 40 * MIB);
    let second = now + EVERY + AGAIN;
    watch.look(&a, second);
    until(|| stats.drops.load(SeqCst) == 2);
    settled(&stats);
    fake.set("a", 4, 40 * MIB + THRESHOLD - 1);
    watch.look(&a, second + EVERY);
    assert_eq!(stats.drops.load(SeqCst), 2);
    fake.set("a", 5, 40 * MIB + THRESHOLD);
    watch.look(&a, second + EVERY * 2);
    until(|| stats.drops.load(SeqCst) == 3);
}

#[test]
fn records_that_grow_fast_are_looked_at_sooner_for_that_machine_alone() {
    let (mut watch, fake, stats) = watch();
    let both = [target("a"), target("b")];
    let now = Instant::now();
    fake.set("a", 1, FAST_GROWTH);
    fake.set("b", 1, MIB);
    assert_eq!(watch.look(&both, now), EVERY_WHILE_GROWING);
    assert_eq!(fake.reads.load(SeqCst), 2);
    fake.set("a", 2, FAST_GROWTH + 1);
    fake.set("b", 2, MIB);
    let sooner = now + EVERY_WHILE_GROWING;
    assert_eq!(watch.look(&both, sooner), EVERY - EVERY_WHILE_GROWING);
    assert_eq!(fake.reads.load(SeqCst), 3);
    assert_eq!(stats.behind.load(SeqCst), 0);
    fake.set("a", 3, (INDEX_CAP + 1) * THRESHOLD);
    assert_eq!(watch.look(&both, sooner + EVERY), EVERY_WHILE_GROWING);
    assert_eq!(stats.behind.load(SeqCst), 1);
}

#[test]
fn a_drop_that_hangs_holds_up_neither_the_watch_nor_another_machines_drop() {
    let (mut watch, fake, stats) = watch();
    let both = [target("a"), target("b")];
    let (release, stuck) = mpsc::channel();
    *fake.stuck.lock().unwrap() = Some(("a".into(), stuck));
    let now = Instant::now();
    fake.set("a", 1, THRESHOLD);
    fake.set("b", 1, THRESHOLD);
    watch.look(&both, now);
    until(|| fake.dropped() == ["b"]);
    // Its own drop still running: the machine is looked at, and no second drop starts.
    fake.set("a", 2, 8 * THRESHOLD);
    for after in 1..5 {
        watch.look(&both, now + AGAIN * after);
    }
    // Nor after it left the machines to watch and came back, as a failed suspend does.
    watch.look(&both[1..], now + AGAIN * 5);
    fake.set("a", 3, 9 * THRESHOLD);
    watch.look(&both, now + AGAIN * 6);
    assert_eq!(fake.dropped(), ["b"]);
    release.send(()).unwrap();
    until(|| stats.drops.load(SeqCst) == 2);
}

#[test]
fn a_drop_that_fails_is_counted_and_tried_again() {
    let (mut watch, fake, stats) = watch();
    let a = [target("a")];
    let now = Instant::now();
    fake.fails.store(true, SeqCst);
    fake.set("a", 1, THRESHOLD);
    watch.look(&a, now);
    until(|| stats.failures.load(SeqCst) == 1);
    settled(&stats);
    // Not at every look: once a second.
    fake.set("a", 2, THRESHOLD);
    watch.look(&a, now + EVERY);
    assert_eq!(fake.dropped().len(), 1);
    fake.set("a", 3, THRESHOLD);
    watch.look(&a, now + AGAIN);
    until(|| stats.failures.load(SeqCst) == 2);
    assert_eq!(stats.drops.load(SeqCst), 0);
}

#[test]
fn a_machine_no_longer_watched_is_forgotten() {
    let (mut watch, fake, _) = watch();
    fake.set("a", 1, 0);
    watch.look(&[target("a")], Instant::now());
    assert_eq!(watch.seen.len(), 1);
    watch.look(&[], Instant::now());
    assert!(watch.seen.is_empty());
}

#[test]
fn only_a_machine_that_can_be_killed_for_the_records_is_watched() {
    assert!(!can_overflow(128));
    assert!(!can_overflow(4096));
    assert!(can_overflow(6144));
    assert!(can_overflow(8192));
    assert!(can_overflow(u32::MAX));
}

#[tokio::test]
async fn the_watched_are_the_large_running_machines_with_both_their_disks() {
    let h = harness("10.64.0.0/22", 65_536).await;
    h.add("m_large", state::RUNNING, 8192);
    h.add("m_small", state::RUNNING, 512);
    h.add("m_stopped", state::STOPPED, 8192);
    let targets = h.m.disk_cache_targets();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].id, "m_large");
    assert_eq!(
        targets[0].disks,
        [
            h.m.inner.zfs.dev("m/m_large/root"),
            h.m.inner.zfs.dev("m/m_large/data")
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_destroy_waits_for_its_own_machines_drop_and_not_for_ever() {
    let h = harness("10.64.0.0/22", 65_536).await;
    let stats = h.m.inner.stats.disk_cache.clone();
    let dropping = Dropping::begin(&stats, "m_a").unwrap();
    assert!(Dropping::begin(&stats, "m_a").is_none());
    let began = tokio::time::Instant::now();
    h.m.disk_cache_settled("m_b").await;
    assert_eq!(began.elapsed(), Duration::ZERO);
    let m = h.m.clone();
    let waiting = tokio::spawn(async move { m.disk_cache_settled("m_a").await });
    tokio::time::sleep(EVERY * 5).await;
    assert!(!waiting.is_finished());
    drop(dropping);
    waiting.await.unwrap();

    let _held = Dropping::begin(&stats, "m_a").unwrap();
    let began = tokio::time::Instant::now();
    h.m.disk_cache_settled("m_a").await;
    assert_eq!(began.elapsed(), DROP_WAIT);
}

#[test]
fn a_disk_that_is_not_there_is_not_a_failure() {
    let missing = std::env::temp_dir().join("briqyard-no-such-disk");
    Cgroups.drop_cached(&[missing]).unwrap();
}

#[test]
fn counters_are_read_from_their_lines() {
    let stat = "pgsteal_direct 1\npgsteal 12\nslab_reclaimable_extra 1\nslab_reclaimable 4096\n";
    assert_eq!(field(stat, "pgsteal"), Some(12));
    assert_eq!(field(stat, "slab_reclaimable"), Some(4096));
    assert_eq!(field(stat, "shmem"), None);
}

/// Which pages of a file the host holds, by the kernel.
#[cfg(target_os = "linux")]
fn resident(file: &std::fs::File, len: usize) -> usize {
    use std::os::fd::AsRawFd;
    // SAFETY: a private, read-only map of an open file of `len` bytes, unmapped before return;
    // `mincore` writes one byte per page into a vector that long.
    unsafe {
        let map = libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        );
        assert_ne!(map, libc::MAP_FAILED);
        let mut pages = vec![0u8; len.div_ceil(4096)];
        assert_eq!(libc::mincore(map, len, pages.as_mut_ptr()), 0);
        assert_eq!(libc::munmap(map, len), 0);
        pages.iter().filter(|p| *p & 1 == 1).count()
    }
}

/// Real pages, on the filesystem the tests run from: what is written and not yet on disk is
/// read back after any number of drops made while it was being written.
#[cfg(target_os = "linux")]
#[test]
fn a_drop_loses_no_write() {
    use std::os::unix::fs::FileExt;
    const BLOCKS: usize = 2048;
    let dir = tempfile::tempdir_in(".").unwrap();
    let path = dir.path().join("disk");
    let file = std::fs::File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    file.set_len((BLOCKS * 4096) as u64).unwrap();
    /// Ends the dropping however the writes end.
    struct Stop<'a>(&'a AtomicBool);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            self.0.store(true, SeqCst);
        }
    }
    let (stop, drops) = (AtomicBool::new(false), AtomicU64::new(0));
    let mut last = vec![0u8; BLOCKS];
    let mut block = [0u8; 4096];
    std::thread::scope(|scope| {
        let _stop = Stop(&stop);
        scope.spawn(|| {
            while !stop.load(SeqCst) {
                Cgroups.drop_cached(std::slice::from_ref(&path)).unwrap();
                drops.fetch_add(1, SeqCst);
            }
        });
        for round in 1..=8u8 {
            for i in 0..BLOCKS {
                let at = (i * 1117) % BLOCKS;
                // What the last round wrote is still there before it is written over.
                file.read_exact_at(&mut block, (at * 4096) as u64).unwrap();
                assert!(block.iter().all(|b| *b == last[at]), "block {at}");
                block.fill(round);
                file.write_all_at(&block, (at * 4096) as u64).unwrap();
                last[at] = round;
            }
        }
    });
    assert!(drops.load(SeqCst) > 0);
    // Written to disk, every page is clean, and a drop leaves the host none of them.
    file.sync_all().unwrap();
    Cgroups.drop_cached(std::slice::from_ref(&path)).unwrap();
    assert!(resident(&file, BLOCKS * 4096) < BLOCKS / 10);
    for (at, round) in last.iter().enumerate() {
        file.read_exact_at(&mut block, (at * 4096) as u64).unwrap();
        assert!(block.iter().all(|b| b == round), "block {at}");
    }
}
