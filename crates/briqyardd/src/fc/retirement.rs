//! Checked, nonrecursive removal of one stopped VMM's canonical cgroup.

use std::{
    ffi::{CStr, CString},
    fs::{File, OpenOptions},
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

/// A held leaf, never a record-supplied path. The lifecycle owner retains this through
/// validation and removes it synchronously before forgetting the machine.
pub(super) struct Leaf {
    root: File,
    root_path: std::path::PathBuf,
    parent: File,
    dir: File,
    name: CString,
    original: String,
    owner: u32,
    memberships: Vec<super::recovery::fs::Membership>,
}

fn invalid() -> io::Error {
    io::Error::from_raw_os_error(libc::EINVAL)
}

fn directory(parent: &File, name: &CStr) -> io::Result<File> {
    // SAFETY: the descriptor is held, and name is a single checked component.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn same(a: &File, b: &File) -> io::Result<bool> {
    let (a, b) = (a.metadata()?, b.metadata()?);
    Ok(a.dev() == b.dev() && a.ino() == b.ino())
}

fn name(id: &str) -> io::Result<CString> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(invalid());
    }
    let encoded = super::fc_id(id);
    // Firecracker's command-line decoder must recover the original identity exactly.
    // Otherwise two original IDs could address the same kernel leaf.
    if encoded.replacen("m-", "m_", 1) != id {
        return Err(invalid());
    }
    CString::new(encoded).map_err(|_| invalid())
}

fn open_ancestry(root: &Path) -> io::Result<File> {
    let mut root_fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/")?;
    for component in root.components() {
        use std::{os::unix::ffi::OsStrExt, path::Component};
        match component {
            Component::RootDir => {}
            Component::Normal(part) => {
                root_fd = directory(
                    &root_fd,
                    &CString::new(part.as_bytes()).map_err(|_| invalid())?,
                )?;
            }
            _ => return Err(invalid()),
        }
    }
    Ok(root_fd)
}

/// The machines whose leaf exists under the VMM parent: one directory read, no leaf opened.
/// A name that does not decode to a machine id is not ours and is left out.
#[cfg(target_os = "linux")]
pub(super) fn leaves() -> io::Result<Vec<String>> {
    let entries = match std::fs::read_dir("/sys/fs/cgroup/firecracker") {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut ids = Vec::new();
    for entry in entries {
        let name = entry?.file_name();
        if let Some(rest) = name.to_str().and_then(|n| n.strip_prefix("m-")) {
            ids.push(format!("m_{rest}"));
        }
    }
    Ok(ids)
}

impl Leaf {
    #[cfg(target_os = "linux")]
    pub(super) fn capture(id: &str) -> io::Result<Option<Self>> {
        let held = Self::open_owned(Path::new("/sys/fs/cgroup"), id, 0)?;
        if let Some(leaf) = &held {
            let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
            if unsafe { libc::fstatfs(leaf.root.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if unsafe { stat.assume_init() }.f_type != libc::CGROUP2_SUPER_MAGIC {
                return Err(invalid());
            }
        }
        Ok(held)
    }

    #[cfg(test)]
    fn open(root: &Path, id: &str) -> io::Result<Option<Self>> {
        Self::open_owned(&root.canonicalize()?, id, unsafe { libc::geteuid() })
    }

    fn open_owned(root: &Path, id: &str, owner: u32) -> io::Result<Option<Self>> {
        let name = name(id)?;
        let root_file = open_ancestry(root)?;
        let root_path = root.to_path_buf();
        let root = root_file;
        let expected = super::recovery::fs::Owner {
            uid: owner,
            gid: if owner == 0 {
                0
            } else {
                root.metadata()?.gid()
            },
        };
        let mut memberships = vec![super::recovery::fs::Membership::capture(&root, expected)?];
        let parent = match directory(&root, c"firecracker") {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        memberships.push(super::recovery::fs::Membership::capture(&parent, expected)?);
        let dir = match directory(&parent, &name) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        memberships.push(super::recovery::fs::Membership::capture(&dir, expected)?);
        for directory in [&root, &parent, &dir] {
            let metadata = directory.metadata()?;
            if metadata.uid() != owner
                || metadata.gid() != expected.gid
                || metadata.mode() & 0o022 != 0
            {
                return Err(invalid());
            }
        }
        Ok(Some(Self {
            root,
            root_path,
            parent,
            dir,
            name,
            original: id.into(),
            owner,
            memberships,
        }))
    }

    fn read(&self, name: &CStr) -> io::Result<String> {
        let began = std::time::Instant::now();
        let result = self.read_control(name);
        if let Some(index) = [
            c"cgroup.procs",
            c"cgroup.events",
            c"cpu.stat",
            c"memory.current",
            c"memory.events.local",
        ]
        .iter()
        .position(|candidate| *candidate == name)
        {
            READ_US[index].fetch_add(
                began.elapsed().as_micros() as u64,
                std::sync::atomic::Ordering::Relaxed,
            );
            READ_COUNT[index].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        result
    }

    fn read_control(&self, name: &CStr) -> io::Result<String> {
        // SAFETY: static control filename, held directory, no symlink following.
        let fd = unsafe {
            libc::openat(
                self.dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new owned descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        if !file.metadata()?.is_file() {
            return Err(invalid());
        }
        let mut text = String::new();
        file.take(4097).read_to_string(&mut text)?;
        if text.len() > 4096 {
            return Err(invalid());
        }
        Ok(text)
    }

    fn check_shape(&self, id: &str) -> io::Result<()> {
        for guard in &self.memberships {
            guard.check()?;
        }
        if id != self.original || name(id)? != self.name {
            return Err(invalid());
        }
        for directory in [&self.root, &self.parent, &self.dir] {
            let metadata = directory.metadata()?;
            if metadata.uid() != self.owner || metadata.mode() & 0o022 != 0 {
                return Err(invalid());
            }
        }
        if !same(&open_ancestry(&self.root_path)?, &self.root)? {
            return Err(invalid());
        }
        let parent = directory(&self.root, c"firecracker")?;
        if !same(&parent, &self.parent)? || !same(&directory(&parent, &self.name)?, &self.dir)? {
            return Err(invalid());
        }
        // Open a fresh directory description: duplicated descriptors share enumeration offsets.
        let scan = directory(&self.dir, c".")?;
        // SAFETY: fdopendir takes ownership of this newly duplicated descriptor.
        use std::os::fd::IntoRawFd;
        let raw = scan.into_raw_fd();
        let stream = unsafe { libc::fdopendir(raw) };
        if stream.is_null() {
            unsafe {
                libc::close(raw);
            }
            return Err(io::Error::last_os_error());
        }
        let result = (|| {
            loop {
                // SAFETY: stream remains open until this loop ends.
                #[cfg(target_os = "linux")]
                unsafe {
                    *libc::__errno_location() = 0;
                }
                #[cfg(target_os = "macos")]
                unsafe {
                    *libc::__error() = 0;
                }
                let entry = unsafe { libc::readdir(stream) };
                if entry.is_null() {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() != Some(0) {
                        return Err(error);
                    }
                    break;
                }
                let component = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
                if component == c"." || component == c".." {
                    continue;
                }
                // Any directory or symlink is unresolved ownership; never descend.
                let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
                if unsafe {
                    libc::fstatat(
                        self.dir.as_raw_fd(),
                        component.as_ptr(),
                        stat.as_mut_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                {
                    return Err(io::Error::last_os_error());
                }
                let stat = unsafe { stat.assume_init() };
                if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
                    return Err(invalid());
                }
            }
            Ok(())
        })();
        unsafe {
            libc::closedir(stream);
        }
        result?;
        for guard in &self.memberships {
            guard.check()?;
        }
        Ok(())
    }

    /// The leaf's device and inode, to tell at the end of a look that it is the same group.
    pub(super) fn identity(&self) -> io::Result<(u64, u64)> {
        let m = self.dir.metadata()?;
        Ok((m.dev(), m.ino()))
    }

    pub(super) fn inventory(&self, id: &str) -> io::Result<Vec<u32>> {
        let (members, populated) = self.membership(id)?;
        if populated == members.is_empty() {
            return Err(invalid());
        }
        Ok(members)
    }

    /// Who is in the leaf. A VMM is on its way out while the leaf is still populated and its
    /// process no longer shows as a member, or its one member has begun to exit.
    pub(super) fn occupant(&self, id: &str) -> io::Result<Occupant> {
        let (members, populated) = self.membership(id)?;
        match members.as_slice() {
            [] if populated => Ok(Occupant::Exiting),
            [] => Ok(Occupant::Nobody),
            [pid] if exiting_process(*pid) => Ok(Occupant::Exiting),
            [pid] if populated => Ok(Occupant::Running(*pid)),
            _ => Err(invalid()),
        }
    }

    /// Members and `populated`, read one after the other, of a sound and unfrozen leaf.
    fn membership(&self, id: &str) -> io::Result<(Vec<u32>, bool)> {
        self.check_shape(id)?;
        let members = super::recovery::fs::pids(&self.read(c"cgroup.procs")?)?;
        let events = self.read(c"cgroup.events")?;
        let value = |key: &str| {
            let values: Vec<_> = events
                .lines()
                .filter_map(|line| line.split_once(' '))
                .filter(|(k, _)| *k == key)
                .collect();
            if values.len() != 1 {
                return None;
            }
            values[0].1.trim().parse::<u32>().ok()
        };
        match (value("frozen"), value("populated")) {
            (Some(0), Some(populated @ (0 | 1))) => Ok((members, populated == 1)),
            _ => Err(invalid()),
        }
    }

    pub(super) fn check(&self, id: &str) -> io::Result<()> {
        if self.inventory(id)?.is_empty() {
            Ok(())
        } else {
            Err(invalid())
        }
    }

    pub(super) fn final_usage(&self, id: &str) -> io::Result<super::CgroupUse> {
        self.check(id)?;
        let cpu = self.read(c"cpu.stat")?;
        let values: Vec<_> = cpu
            .lines()
            .filter_map(|line| line.split_once(' '))
            .filter(|(key, _)| *key == "usage_usec")
            .collect();
        if values.len() != 1 {
            return Err(invalid());
        }
        let cpu_usec = values[0].1.trim().parse().map_err(|_| invalid())?;
        let memory_bytes = self
            .read(c"memory.current")?
            .trim()
            .parse()
            .map_err(|_| invalid())?;
        let events = self.read(c"memory.events.local")?;
        let value = |key: &str| -> io::Result<u64> {
            let values: Vec<_> = events
                .lines()
                .filter_map(|line| line.split_once(' '))
                .filter(|(name, _)| *name == key)
                .collect();
            if values.len() != 1 {
                return Err(invalid());
            }
            values[0].1.trim().parse().map_err(|_| invalid())
        };
        let (oom, killed, group_killed) =
            (value("oom")?, value("oom_kill")?, value("oom_group_kill")?);
        // These are final local totals, not fabricated per-incarnation deltas. The exit
        // watcher separately records a delta only when it captured a valid baseline.
        tracing::debug!(
            machine = id,
            oom_total = oom,
            oom_kill_total = killed,
            oom_group_kill_total = group_killed,
            "final VMM local memory events"
        );
        self.check(id)?;
        Ok(super::CgroupUse {
            cpu_usec,
            memory_bytes,
            ..Default::default()
        })
    }

    /// Caller must first establish exact process death and capture OOM/final usage.
    /// A failure keeps this leaf and the machine's durable destroying record available.
    pub(super) fn remove(self, id: &str) -> io::Result<()> {
        self.check(id)?;
        if !same(&open_ancestry(&self.root_path)?, &self.root)? {
            return Err(invalid());
        }
        let parent = directory(&self.root, c"firecracker")?;
        if !same(&parent, &self.parent)? || !same(&directory(&parent, &self.name)?, &self.dir)? {
            return Err(invalid());
        }
        // SAFETY: one checked component below the held parent; never recursive.
        if unsafe {
            libc::unlinkat(
                self.parent.as_raw_fd(),
                self.name.as_ptr(),
                libc::AT_REMOVEDIR,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Occupant {
    Nobody,
    Running(u32),
    /// Its leaf does not add up until it is gone.
    Exiting,
}

/// The kernel's `PF_EXITING` in `/proc/PID/stat`, or no such process.
pub(super) fn exiting_process(pid: u32) -> bool {
    const PF_EXITING: u64 = 0x4;
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(6))
            .and_then(|flags| flags.parse::<u64>().ok())
            .is_some_and(|flags| flags & PF_EXITING != 0),
        Err(err) => {
            err.kind() == io::ErrorKind::NotFound || err.raw_os_error() == Some(libc::ESRCH)
        }
    }
}

/// Looks again while `look` finds a process on its way out (`None`); its errors stand at
/// once. `None` when it is still exiting at `deadline`.
pub(super) async fn look_until_gone<T, E>(
    deadline: tokio::time::Instant,
    mut look: impl FnMut() -> Result<Option<T>, E>,
) -> Result<Option<T>, E> {
    loop {
        if let Some(seen) = look()? {
            return Ok(Some(seen));
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(None);
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

// Cumulative timings: bounded output once per startup phase or collector pass, never per leaf.
static READ_US: [std::sync::atomic::AtomicU64; 5] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 5];
static READ_COUNT: [std::sync::atomic::AtomicU64; 5] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 5];
pub(super) fn log_read_times(phase: &'static str) {
    use std::sync::atomic::Ordering::Relaxed;
    let us = READ_US.each_ref().map(|v| v.load(Relaxed));
    let reads = READ_COUNT.each_ref().map(|v| v.load(Relaxed));
    #[cfg(not(target_os = "linux"))]
    let (jailer_check_us, jailer_checks) = (0u64, 0u64);
    #[cfg(target_os = "linux")]
    let (jailer_check_us, jailer_checks) = super::recovery::provenance::check_times();
    tracing::info!(
        phase,
        jailer_check_us,
        jailer_checks,
        procs_us = us[0],
        events_us = us[1],
        cpu_stat_us = us[2],
        memory_current_us = us[3],
        memory_events_us = us[4],
        ?reads,
        "cgroup control read timings"
    );
}

#[cfg(test)]
mod tests;
