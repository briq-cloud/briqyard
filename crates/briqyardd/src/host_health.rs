//! The host's own disks (ADR 0209): the md arrays, the pool's state, the root filesystem and the
//! NVMe drives' health log, read from the kernel with no tool to run. Each source is read on a
//! thread of its own, one read at a time: a read the kernel does not answer stays on that thread
//! and the source is reported unread. A scrape, the tick and a hand-over never wait on it.

use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const INTERVAL: Duration = Duration::from_secs(60);
/// A read still running after this long is a source that does not answer.
const DEADLINE: Duration = Duration::from_secs(30);
/// A sample this old says nothing about the disks now.
const STALE: Duration = Duration::from_secs(180);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Md,
    Zpool,
    Root,
    Nvme,
}

impl Source {
    pub const ALL: [Source; 4] = [Source::Md, Source::Zpool, Source::Root, Source::Nvme];

    pub fn name(self) -> &'static str {
        match self {
            Source::Md => "md",
            Source::Zpool => "zpool",
            Source::Root => "root",
            Source::Nvme => "nvme",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Array {
    pub name: String,
    /// Running, with every member in sync and none faulty.
    pub healthy: bool,
    pub missing: u64,
    pub failed: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolState {
    pub pool: String,
    /// As the kernel says it, in lower case: `online`, `degraded`, `faulted`...
    pub state: String,
}

/// Bytes, as `df` counts them: `used + avail` leaves out the blocks reserved for root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Root {
    pub size: u64,
    pub used: u64,
    pub avail: u64,
}

/// From the SMART / Health Information log (NVMe Base Specification, log page 02h).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drive {
    pub device: String,
    pub critical_warning: u8,
    pub spare_percent: u8,
    pub spare_threshold_percent: u8,
    /// The vendor's estimate of the endurance used; it may pass 100.
    pub used_percent: u8,
    pub media_errors: u128,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    /// False when any part of the source could not be read; what was read is still here.
    pub read: bool,
    pub arrays: Vec<Array>,
    pub pool: Option<PoolState>,
    pub root: Option<Root>,
    pub drives: Vec<Drive>,
}

/// What `/metrics` renders: a source with no sample yet is absent.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub sources: Vec<(Source, Sample)>,
}

type Reader = Arc<dyn Fn() -> Sample + Send + Sync>;

#[derive(Default)]
struct Slot {
    started: Option<Instant>,
    last: Option<(Instant, Sample)>,
}

pub struct Monitor {
    sources: Vec<(Source, Reader, Arc<Mutex<Slot>>)>,
}

impl Monitor {
    /// The host's sources; `pool` is `storage.pool`, a pool or a dataset of one.
    pub fn host(pool: &str) -> Self {
        let pool = pool.split('/').next().unwrap_or(pool).to_string();
        Self::new(vec![
            (Source::Md, Arc::new(|| read_md(Path::new("/sys/block")))),
            (
                Source::Zpool,
                Arc::new(move || read_zpool(Path::new("/proc/spl/kstat/zfs"), &pool)),
            ),
            (Source::Root, Arc::new(|| read_root(Path::new("/")))),
            (
                Source::Nvme,
                Arc::new(|| read_nvme(Path::new("/sys/class/nvme"), Path::new("/dev"), health_log)),
            ),
        ])
    }

    fn new(sources: Vec<(Source, Reader)>) -> Self {
        Self {
            sources: sources
                .into_iter()
                .map(|(s, r)| (s, r, Arc::default()))
                .collect(),
        }
    }

    pub async fn run(self: Arc<Self>) {
        let mut tick = tokio::time::interval(INTERVAL);
        loop {
            tick.tick().await;
            self.poll();
        }
    }

    /// Starts a read of every source that has none running. A plain thread, not the runtime's
    /// blocking pool: the runtime waits for that pool when it stops.
    fn poll(&self) {
        for (source, reader, slot) in &self.sources {
            {
                let mut s = slot.lock().unwrap();
                if s.started.is_some() {
                    continue;
                }
                s.started = Some(Instant::now());
            }
            let (reader, done) = (reader.clone(), slot.clone());
            let spawned = std::thread::Builder::new()
                .name(format!("health-{}", source.name()))
                .spawn(move || {
                    let sample = reader();
                    let mut s = done.lock().unwrap();
                    s.started = None;
                    s.last = Some((Instant::now(), sample));
                });
            if let Err(e) = spawned {
                tracing::warn!(source = source.name(), error = %e, "host health: no thread");
                let mut s = slot.lock().unwrap();
                s.started = None;
                s.last = Some((Instant::now(), Sample::default()));
            }
        }
    }

    pub fn snapshot(&self, now: Instant) -> Snapshot {
        let older = |at: Instant, than: Duration| now.saturating_duration_since(at) > than;
        let sources = self
            .sources
            .iter()
            .filter_map(|(source, _, slot)| {
                let s = slot.lock().unwrap();
                if s.started.is_some_and(|at| older(at, DEADLINE)) {
                    return Some((*source, Sample::default()));
                }
                let (at, sample) = s.last.as_ref()?;
                let sample = match older(*at, STALE) {
                    true => Sample::default(),
                    false => sample.clone(),
                };
                Some((*source, sample))
            })
            .collect();
        Snapshot { sources }
    }
}

fn line(path: &Path) -> io::Result<String> {
    Ok(std::fs::read_to_string(path)?.trim().to_string())
}

fn names(dir: &Path, prefix: &str) -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name.starts_with(prefix) {
            out.push(name);
        }
    }
    out.sort();
    Ok(out)
}

fn read_array(md: &Path, name: &str) -> io::Result<Array> {
    let state = line(&md.join("array_state"))?;
    let active = !matches!(state.as_str(), "clear" | "inactive");
    // Assembled, but not serving writes. One that only passes through such a state is not seen
    // twice in a row, which the alert waits for.
    let blocked = matches!(state.as_str(), "broken" | "suspended" | "write-pending");
    // Only a level with redundancy has `degraded`; an array that is not running has no level.
    let redundant = active && !matches!(line(&md.join("level"))?.as_str(), "raid0" | "linear");
    let missing = match redundant {
        true => line(&md.join("degraded"))?
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        false => 0,
    };
    let mut failed = 0;
    for dev in names(md, "dev-")? {
        let state = line(&md.join(dev).join("state"))?;
        failed += u64::from(state.split(',').any(|s| s == "faulty"));
    }
    Ok(Array {
        name: name.to_string(),
        healthy: active && !blocked && missing == 0 && failed == 0,
        missing,
        failed,
    })
}

fn read_md(block: &Path) -> Sample {
    let Ok(blocks) = names(block, "md") else {
        return Sample::default();
    };
    let mut sample = Sample {
        read: true,
        ..Default::default()
    };
    for name in blocks {
        let md = block.join(&name).join("md");
        if !md.is_dir() {
            continue;
        }
        match read_array(&md, &name) {
            Ok(a) => sample.arrays.push(a),
            Err(_) => sample.read = false,
        }
    }
    sample
}

fn read_zpool(kstat: &Path, pool: &str) -> Sample {
    match line(&kstat.join(pool).join("state")) {
        Ok(state) if !state.is_empty() => Sample {
            read: true,
            pool: Some(PoolState {
                pool: pool.to_string(),
                state: state.to_ascii_lowercase(),
            }),
            ..Default::default()
        },
        _ => Sample::default(),
    }
}

fn read_root(path: &Path) -> Sample {
    let Ok(st) = nix::sys::statvfs::statvfs(path) else {
        return Sample::default();
    };
    #[allow(clippy::useless_conversion)]
    let (blocks, free, avail, unit) = (
        u64::from(st.blocks()),
        u64::from(st.blocks_free()),
        u64::from(st.blocks_available()),
        u64::from(st.fragment_size()),
    );
    Sample {
        read: true,
        root: Some(Root {
            size: blocks * unit,
            used: blocks.saturating_sub(free) * unit,
            avail: avail * unit,
        }),
        ..Default::default()
    }
}

/// A host with no NVMe drive has no class directory: nothing to read, not a failure.
fn read_nvme(class: &Path, dev: &Path, log: fn(&Path) -> io::Result<[u8; 512]>) -> Sample {
    let controllers = match names(class, "nvme") {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(_) => return Sample::default(),
    };
    let mut sample = Sample {
        read: true,
        ..Default::default()
    };
    for device in controllers {
        match log(&dev.join(&device)) {
            Ok(page) => sample.drives.push(parse_health_log(device, &page)),
            Err(_) => sample.read = false,
        }
    }
    sample
}

fn parse_health_log(device: String, page: &[u8; 512]) -> Drive {
    let mut media_errors = [0; 16];
    media_errors.copy_from_slice(&page[160..176]);
    Drive {
        device,
        critical_warning: page[0],
        spare_percent: page[3],
        spare_threshold_percent: page[4],
        used_percent: page[5],
        media_errors: u128::from_le_bytes(media_errors),
    }
}

/// `struct nvme_admin_cmd` of `linux/nvme_ioctl.h`.
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Default)]
#[allow(dead_code)] // The kernel reads them.
struct AdminCommand {
    opcode: u8,
    flags: u8,
    rsvd1: u16,
    nsid: u32,
    cdw2: u32,
    cdw3: u32,
    metadata: u64,
    addr: u64,
    metadata_len: u32,
    data_len: u32,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
    cdw13: u32,
    cdw14: u32,
    cdw15: u32,
    timeout_ms: u32,
    result: u32,
}

/// Get Log Page 02h of the whole controller, which the kernel gives up on after 5 seconds.
#[cfg(target_os = "linux")]
fn health_log(device: &Path) -> io::Result<[u8; 512]> {
    use std::os::fd::AsRawFd;
    /// `_IOWR('N', 0x41, struct nvme_admin_cmd)`.
    const NVME_IOCTL_ADMIN_CMD: u64 = 0xC048_4E41;
    let file = std::fs::File::open(device)?;
    let mut page = [0u8; 512];
    let mut command = AdminCommand {
        opcode: 0x02,
        nsid: u32::MAX,
        addr: page.as_mut_ptr() as u64,
        data_len: page.len() as u32,
        // The log id, and the number of dwords less one in the upper half.
        cdw10: 0x02 | ((page.len() as u32 / 4 - 1) << 16),
        timeout_ms: 5000,
        ..Default::default()
    };
    // SAFETY: the command is the kernel's layout and `addr` holds `data_len` writable bytes.
    let status = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            NVME_IOCTL_ADMIN_CMD as _,
            &mut command as *mut AdminCommand,
        )
    };
    match status {
        0 => Ok(page),
        s if s < 0 => Err(io::Error::last_os_error()),
        s => Err(io::Error::other(format!("NVMe status {s:#x}"))),
    }
}

#[cfg(not(target_os = "linux"))]
fn health_log(_: &Path) -> io::Result<[u8; 512]> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests;
