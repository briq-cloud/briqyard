//! A VMM's cgroup is charged the host's page cache of its disks, and the record the kernel
//! keeps of each page it evicted from it. Those records are reclaimed only past about 1.8% of
//! the cgroup, guest memory included: on a large machine that is more than its allowance, and
//! the VMM is killed (ADR 0215). `POSIX_FADV_DONTNEED` on a disk drops them with its clean
//! pages; a page that is dirty or being written stays.
//!
//! The watch runs on its own thread and each drop on another, so neither holds a lock nor a
//! runtime worker anything else waits for.

use super::*;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::time::Instant;

/// How often a machine that reclaims is looked at.
const EVERY: Duration = Duration::from_millis(100);
/// How often while the records of one grow fast.
const EVERY_WHILE_GROWING: Duration = Duration::from_millis(20);
/// Growth between two looks that is fast.
const FAST_GROWTH: u64 = 4 << 20;
/// How many thresholds of slab a machine may hold before it ever reclaims.
const INDEX_CAP: u64 = 4;
/// What an earlier drop could not remove is tried again this often.
const AGAIN: Duration = Duration::from_secs(1);
/// How often the machines to watch are listed again.
const LIST_EVERY: Duration = Duration::from_secs(1);

/// How long a destroy waits for the drop of its machine's disks.
const DROP_WAIT: Duration = Duration::from_secs(60);

/// What the watch counts, for `/metrics`, and the drops under way.
#[derive(Default)]
pub struct DiskCacheStats {
    /// The machines with a drop under way: their disks are held open.
    dropping: Mutex<HashSet<String>>,
    pub drops: AtomicU64,
    pub failures: AtomicU64,
    /// Looks that found a threshold past the index cap: the drops are not keeping up.
    pub behind: AtomicU64,
    pub drop_usec: AtomicU64,
    pub look_usec: AtomicU64,
}

/// One machine's drop, under way until this is dropped.
pub(super) struct Dropping {
    stats: Arc<DiskCacheStats>,
    id: String,
}

impl Dropping {
    /// None while the machine has one.
    pub(super) fn begin(stats: &Arc<DiskCacheStats>, id: &str) -> Option<Self> {
        stats
            .dropping
            .lock()
            .unwrap()
            .insert(id.into())
            .then(|| Self {
                stats: stats.clone(),
                id: id.into(),
            })
    }
}

impl Drop for Dropping {
    fn drop(&mut self) {
        self.stats.dropping.lock().unwrap().remove(&self.id);
    }
}

/// A machine's cgroup, as one look finds it.
#[derive(Clone, Copy)]
pub(super) struct Memory {
    /// Pages reclaimed from it since it was made, by its own limits or by the host's.
    pub reclaimed: u64,
    /// Its reclaimable slab, in bytes.
    pub slab: u64,
}

/// What the watch reads and does on the host.
pub(super) trait Host: Send + Sync + 'static {
    /// None without a cgroup.
    fn memory(&self, id: &str) -> Option<Memory>;
    fn drop_cached(&self, disks: &[PathBuf]) -> std::io::Result<()>;
}

pub(super) struct Cgroups;

/// The value of a `key value` line.
fn field(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix(' ')?.parse().ok())
}

impl Host for Cgroups {
    fn memory(&self, id: &str) -> Option<Memory> {
        let stat = std::fs::read_to_string(fc::cgroup_dir(id).join("memory.stat")).ok()?;
        Some(Memory {
            reclaimed: field(&stat, "pgsteal")?,
            slab: field(&stat, "slab_reclaimable")?,
        })
    }

    fn drop_cached(&self, disks: &[PathBuf]) -> std::io::Result<()> {
        for disk in disks {
            match std::fs::File::open(disk) {
                Ok(file) => drop_file(&file)?,
                // A machine without a volume, or one destroyed since it was listed.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

/// Starts writing what is dirty and drops every clean page, and the records of evicted ones.
#[cfg(target_os = "linux")]
fn drop_file(file: &std::fs::File) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: the descriptor is open for the call, which takes no pointer.
    match unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) } {
        0 => Ok(()),
        error => Err(std::io::Error::from_raw_os_error(error)),
    }
}

#[cfg(not(target_os = "linux"))]
fn drop_file(_: &std::fs::File) -> std::io::Result<()> {
    Ok(())
}

/// A running machine large enough to be killed for the records.
pub(super) struct Target {
    pub id: String,
    pub disks: Vec<PathBuf>,
}

/// Whether a machine's page tables and the most records the kernel lets its cgroup keep, one
/// 576-byte node per eight of its pages, can take more than half of an ordinary machine's
/// allowance. Smaller machines keep their cache.
pub(super) fn can_overflow(guest_mb: u32) -> bool {
    let allowance = api::VMM_OVERHEAD_MB;
    let cgroup_mb = u64::from(guest_mb) + u64::from(allowance);
    let records_mb = cgroup_mb * 576 / (8 * 4096);
    u64::from(guest_mb / 256) + records_mb > u64::from(allowance / 2)
}

#[derive(Default)]
struct Seen {
    reclaimed: u64,
    slab: u64,
    /// When it is next looked at.
    due: Option<Instant>,
    /// The slab the last drop left.
    left: Arc<AtomicU64>,
    dropped_at: Option<Instant>,
    warned: Arc<AtomicBool>,
}

pub(super) struct Watch {
    threshold: u64,
    host: Arc<dyn Host>,
    stats: Arc<DiskCacheStats>,
    seen: HashMap<String, Seen>,
}

impl Watch {
    pub(super) fn new(threshold: u64, host: Arc<dyn Host>, stats: Arc<DiskCacheStats>) -> Self {
        Self {
            threshold,
            host,
            stats,
            seen: HashMap::new(),
        }
    }

    /// Looks at each machine that is due and says when the next one is. Never waits for a drop.
    pub(super) fn look(&mut self, targets: &[Target], now: Instant) -> Duration {
        let began = std::time::Instant::now();
        self.seen
            .retain(|id, _| targets.iter().any(|t| &t.id == id));
        let mut next = EVERY;
        for target in targets {
            let seen = self.seen.entry(target.id.clone()).or_default();
            if let Some(due) = seen.due.filter(|due| *due > now) {
                next = next.min(due - now);
                continue;
            }
            seen.due = Some(now + EVERY);
            let Some(Memory { reclaimed, slab }) = self.host.memory(&target.id) else {
                continue;
            };
            let grown = slab.saturating_sub(std::mem::replace(&mut seen.slab, slab));
            if grown >= FAST_GROWTH {
                seen.due = Some(now + EVERY_WHILE_GROWING);
                next = next.min(EVERY_WHILE_GROWING);
            }
            // Records are made by reclaim. Without it the slab is the index of cached pages,
            // which reclaim turns into records, faster than a drop that starts then can be
            // sure to remove them: past the cap it does not wait for reclaim.
            if reclaimed == seen.reclaimed && slab < self.threshold.saturating_mul(INDEX_CAP) {
                continue;
            }
            seen.reclaimed = reclaimed;
            if slab >= self.threshold.saturating_mul(INDEX_CAP + 1) {
                self.stats.behind.fetch_add(1, SeqCst);
            }
            let left = seen.left.fetch_min(slab, SeqCst).min(slab);
            let again = seen
                .dropped_at
                .is_none_or(|at| now.duration_since(at) >= AGAIN);
            if slab < self.threshold || (slab < left + self.threshold && !again) {
                continue;
            }
            let Some(dropping) = Dropping::begin(&self.stats, &target.id) else {
                continue;
            };
            seen.dropped_at = Some(now);
            let (host, stats) = (self.host.clone(), self.stats.clone());
            let (id, disks) = (target.id.clone(), target.disks.clone());
            let (left, warned) = (seen.left.clone(), seen.warned.clone());
            let dropper = std::thread::Builder::new().name("disk-cache-drop".into());
            let spawned = dropper.spawn(move || {
                let began = std::time::Instant::now();
                let result = host.drop_cached(&disks);
                let usec = began.elapsed().as_micros() as u64;
                stats.drop_usec.fetch_add(usec, SeqCst);
                match result {
                    Ok(()) => {
                        stats.drops.fetch_add(1, SeqCst);
                        warned.store(false, SeqCst);
                        let after = host.memory(&id).map_or(0, |m| m.slab);
                        left.store(after, SeqCst);
                        tracing::debug!(
                            machine = id,
                            before = slab,
                            after,
                            usec,
                            "disk cache dropped"
                        );
                    }
                    Err(error) => {
                        stats.failures.fetch_add(1, SeqCst);
                        left.store(slab, SeqCst);
                        if !warned.swap(true, SeqCst) {
                            tracing::warn!(machine = id, %error, "disk cache not dropped");
                        }
                    }
                }
                drop(dropping);
            });
            if spawned.is_err() {
                self.stats.failures.fetch_add(1, SeqCst);
            }
        }
        self.stats
            .look_usec
            .fetch_add(began.elapsed().as_micros() as u64, SeqCst);
        next
    }
}

impl Manager {
    /// Waits for a drop of the machine's disks, which holds them open, before they are
    /// destroyed. The kernel writes what is unwritten when a disk's last user closes it, so a
    /// destroy waits for that write whether a drop or the VMM was the last. A drop that does
    /// not end is left to the destroy's own retries.
    pub(super) async fn disk_cache_settled(&self, id: &str) {
        let stats = &self.inner.stats.disk_cache;
        let until = tokio::time::Instant::now() + DROP_WAIT;
        while stats.dropping.lock().unwrap().contains(id) && tokio::time::Instant::now() < until {
            tokio::time::sleep(EVERY).await;
        }
    }

    /// The machines to watch: running ones, large enough.
    fn disk_cache_targets(&self) -> Vec<Target> {
        let entries: Vec<_> = {
            let machines = self.inner.machines.lock().unwrap();
            machines.values().cloned().collect()
        };
        entries
            .iter()
            .filter_map(|e| {
                let r = e.rec.lock().unwrap();
                (r.state == state::RUNNING && can_overflow(r.size.memory_mb)).then(|| Target {
                    id: r.id.clone(),
                    disks: [r.root_dataset(), r.data_dataset()]
                        .iter()
                        .map(|d| self.inner.zfs.dev(d))
                        .collect(),
                })
            })
            .collect()
    }

    /// Starts the watch, unless `disk_cache_drop_mb` is 0. It ends with the manager.
    pub fn watch_disk_caches(&self) {
        let threshold = u64::from(self.inner.cfg.disk_cache_drop_mb) << 20;
        // A diagnostic start runs no background work (ADR 0102).
        if threshold == 0 || self.recovery_fault().is_some() {
            return;
        }
        let inner = Arc::downgrade(&self.inner);
        let stats = self.inner.stats.disk_cache.clone();
        let watcher = std::thread::Builder::new().name("disk-cache".into());
        let spawned = watcher.spawn(move || {
            let mut watch = Watch::new(threshold, Arc::new(Cgroups), stats);
            let mut targets = Vec::new();
            let mut listed: Option<Instant> = None;
            while inner.strong_count() > 0 {
                let now = Instant::now();
                if listed.is_none_or(|at| now.duration_since(at) >= LIST_EVERY) {
                    let Some(inner) = inner.upgrade() else {
                        break;
                    };
                    targets = Manager { inner }.disk_cache_targets();
                    listed = Some(now);
                }
                std::thread::sleep(watch.look(&targets, now));
            }
        });
        if let Err(error) = spawned {
            tracing::error!(%error, "disk caches are not watched");
        }
    }
}

#[cfg(test)]
mod tests;
