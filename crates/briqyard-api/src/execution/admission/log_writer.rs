//! The writer of the journal log (ADR 0175): a frame appended per commit, a snapshot when the
//! log would pass its bound, and the fold back to v1 when a service stops.
//!
//! Release N carries all of it and writes none of it: `Journal::open` and `open_guarded` leave
//! `log` empty, and the only constructor that sets it is `Journal::open_logged`, compiled for
//! this crate's tests alone. There is no switch, no environment variable and no config field.
//! A later release turns it on by changing that constructor, after every reader reads logs.
#![cfg_attr(not(test), allow(dead_code))]
use super::log::{self, Delta, Layout, Payload, LOG_SNAPSHOT_BYTES};
use super::storage::write_atomic;
use super::*;
use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, time::Instant};

/// Whether an open makes a journal that writes a log. `On` exists only in this crate's tests:
/// no production code can name it, so none can ask for a log.
#[derive(Clone, Copy)]
pub(super) enum LogMode {
    Off,
    #[cfg(test)]
    On,
}

impl LogMode {
    pub(super) fn writes(self) -> bool {
        match self {
            Self::Off => false,
            #[cfg(test)]
            Self::On => true,
        }
    }
}

/// The open `journal.log` of a journal that writes one.
pub(super) struct LogWriter {
    file: File,
    bytes: u64,
}

/// What a snapshot found when it compared the running size with the real one.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SizeDrift {
    pub(super) counter: u64,
    pub(super) actual: u64,
}

fn append_handle(root: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(root.join(log::LOG))
}

/// `journal.log` emptied and the emptiness made durable.
fn truncate_log(
    root: &Path,
    checkpoint: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> std::io::Result<()> {
    checkpoint("truncate")?;
    let file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(root.join(log::LOG))?;
    file.set_len(0)?;
    checkpoint("truncate_fsync")?;
    file.sync_all()
}

/// A v2 snapshot of `v1` at `seq`, then an empty log: the crash between them is row 4.
pub(super) fn write_snapshot(
    root: &Path,
    directory: &File,
    seq: u64,
    v1: &[u8],
    times: &mut CommitStats,
    checkpoint: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> std::io::Result<()> {
    write_atomic(root, directory, &log::wrap(seq, v1), times, checkpoint)?;
    truncate_log(root, checkpoint)
}

/// A journal at `seq` back to v1: a v2 snapshot and an empty log, then v1, then no log. Every
/// crash point is row 4, row 1 or a v1 file with no log.
pub(super) fn write_fold(
    root: &Path,
    directory: &File,
    seq: u64,
    v1: &[u8],
    times: &mut CommitStats,
    checkpoint: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> std::io::Result<()> {
    write_snapshot(root, directory, seq, v1, times, checkpoint)?;
    write_atomic(root, directory, v1, times, checkpoint)?;
    checkpoint("unlink")?;
    std::fs::remove_file(root.join(log::LOG))?;
    checkpoint("unlink_fsync")?;
    directory.sync_all()
}

impl Journal {
    /// Whether this journal appends frames to `journal.log`. No production journal does.
    pub fn writes_log(&self) -> bool {
        self.log.is_some()
    }

    fn io_checkpoint<'a>(
        &'a self,
        fail: &'a mut dyn FnMut(&str) -> bool,
    ) -> impl FnMut(&str) -> std::io::Result<()> + 'a {
        move |stage: &str| {
            if fail(stage) || self.injected_failure(stage) {
                Err(std::io::ErrorKind::WriteZero.into())
            } else {
                Ok(())
            }
        }
    }

    /// Makes the journal a writer of `journal.log`: the log exists and is durable before
    /// the first v2 snapshot is renamed in, and the snapshot holds the opened state.
    pub(super) fn start_log(&mut self, layout: Layout) -> Result<(), Error> {
        let v1 = serialise(&self.state).map_err(|_| Error::Persistence)?;
        if v1.len() as u64 > MAX_BYTES {
            return Err(Error::Full);
        }
        let started = Instant::now();
        let mut times = CommitStats::default();
        let opened = {
            let mut never = |_: &str| false;
            let mut checkpoint = self.io_checkpoint(&mut never);
            (|| -> std::io::Result<File> {
                if layout == Layout::Fresh {
                    // A log with no journal.json is row 10: the first file is today's v1.
                    write_atomic(
                        &self.fence.root,
                        &self.fence.directory,
                        &v1,
                        &mut times,
                        &mut checkpoint,
                    )?;
                }
                if layout != Layout::V2 {
                    checkpoint("log_create")?;
                }
                let file = append_handle(&self.fence.root)?;
                if layout != Layout::V2 {
                    checkpoint("log_fsync")?;
                    file.sync_all()?;
                    checkpoint("log_directory_fsync")?;
                    self.fence.directory.sync_all()?;
                }
                write_snapshot(
                    &self.fence.root,
                    &self.fence.directory,
                    self.seq,
                    &v1,
                    &mut times,
                    &mut checkpoint,
                )?;
                Ok(file)
            })()
        };
        times.count = 1;
        times.total = started.elapsed();
        self.commits.add(times);
        let file = opened.map_err(|_| {
            self.fence.poisoned.store(true, Ordering::SeqCst);
            Error::Persistence
        })?;
        self.log = Some(LogWriter { file, bytes: 0 });
        self.stored_bytes = v1.len();
        Ok(())
    }

    #[cfg(test)]
    fn log_limit(&self) -> u64 {
        self.hooks.limit.get().unwrap_or(LOG_SNAPSHOT_BYTES)
    }

    #[cfg(not(test))]
    fn log_limit(&self) -> u64 {
        LOG_SNAPSHOT_BYTES
    }

    /// A commit of a log writer: a frame, or a snapshot when the log has no room for it.
    pub(super) fn persist_logged(
        &mut self,
        next: State,
        fail: &mut dyn FnMut(&str) -> bool,
    ) -> Result<(), Error> {
        let delta = Delta::diff(&self.state, &next)?;
        let size = delta.size_after(&self.state, self.stored_bytes as u64)?;
        self.persist_delta(next, delta, size, fail)
    }

    /// `next` is `self.state` plus `delta`, and `size` its v1 canonical size.
    pub(super) fn persist_delta(
        &mut self,
        next: State,
        delta: Delta,
        size: u64,
        fail: &mut dyn FnMut(&str) -> bool,
    ) -> Result<(), Error> {
        self.ownership()?;
        if over_records(&next) || size > MAX_BYTES {
            return Err(Error::Full);
        }
        let started = Instant::now();
        let seq = self.seq + 1;
        let frame = Payload::new(seq, &next.instance, delta).encode()?;
        let limit = self.log_limit();
        let room = self
            .log
            .as_ref()
            .is_some_and(|log| log.bytes + frame.len() as u64 <= limit);
        let size = if room {
            self.append(&frame, started, fail)?;
            size
        } else {
            self.snapshot(&next, seq, size, started, fail)?
        };
        self.view.state = Arc::new(next);
        self.seq = seq;
        self.stored_bytes = size as usize;
        Ok(())
    }

    fn append(
        &mut self,
        frame: &[u8],
        started: Instant,
        fail: &mut dyn FnMut(&str) -> bool,
    ) -> Result<(), Error> {
        let mut times = CommitStats::default();
        let mut log = self.log.take().ok_or(Error::Binding)?;
        let written = {
            let mut checkpoint = self.io_checkpoint(fail);
            (|| -> std::io::Result<()> {
                let mut stage = Instant::now();
                #[cfg(test)]
                self.hooks.append(&mut log.file, frame, log.bytes)?;
                #[cfg(not(test))]
                checkpoint("append")?;
                log.file.write_all(frame)?;
                times.write = lap(&mut stage);
                checkpoint("append_fdatasync")?;
                log.file.sync_data()?;
                times.file_fsync = lap(&mut stage);
                Ok(())
            })()
        };
        times.count = 1;
        times.total = started.elapsed();
        self.commits.add(times);
        if written.is_ok() {
            log.bytes += frame.len() as u64;
        }
        self.log = Some(log);
        if written.is_err() {
            // After a failed fdatasync a retried one can report success for lost data.
            self.fence.poisoned.store(true, Ordering::SeqCst);
            return Err(Error::Persistence);
        }
        Ok(())
    }

    /// A snapshot of `next` at `seq` in place of its frame. Compares the v1 bytes it is about
    /// to hold with the running size, and answers the real one.
    fn snapshot(
        &mut self,
        next: &State,
        seq: u64,
        counter: u64,
        started: Instant,
        fail: &mut dyn FnMut(&str) -> bool,
    ) -> Result<u64, Error> {
        let v1 = serialise(next).map_err(|_| Error::Persistence)?;
        let actual = v1.len() as u64;
        if actual > MAX_BYTES {
            return Err(Error::Full);
        }
        if actual != counter {
            tracing::error!(
                target: "execution_journal",
                diagnostic = "execution_journal",
                counter,
                actual,
                "execution journal size drift"
            );
            #[cfg(test)]
            {
                self.hooks.drift.set(Some(SizeDrift { counter, actual }));
            }
        }
        let mut times = CommitStats::default();
        let written = {
            let mut checkpoint = self.io_checkpoint(fail);
            write_snapshot(
                &self.fence.root,
                &self.fence.directory,
                seq,
                &v1,
                &mut times,
                &mut checkpoint,
            )
        };
        times.count = 1;
        times.total = started.elapsed();
        self.commits.add(times);
        if written.is_err() {
            self.fence.poisoned.store(true, Ordering::SeqCst);
            return Err(Error::Persistence);
        }
        if let Some(log) = self.log.as_mut() {
            log.bytes = 0;
        }
        Ok(actual)
    }

    /// The commit of a log writer that goes through retirement, compaction and the
    /// capacity checks as the default path does, on the running size.
    pub(super) fn commit_logged(
        &mut self,
        mut next: State,
        clock: Option<Clock>,
        mut reserve: Option<State>,
    ) -> Result<(), Error> {
        self.retire_in_place(&mut next, reserve.as_mut(), clock)?;
        if !matches!(next.role, Role::Authority(_)) {
            return self.persist(next);
        }
        let delta = Delta::diff(&self.state, &next)?;
        let size = delta.size_after(&self.state, self.stored_bytes as u64)?;
        let (near, over) = capacity_at(&next, size as usize);
        if near || over || reserve.as_ref().is_some_and(over_capacity) {
            let Some(clock) = clock else {
                return if over {
                    Err(Error::Full)
                } else {
                    self.persist_delta(next, delta, size, &mut |_| false)
                };
            };
            self.compact_and_persist(next, clock, reserve)
        } else {
            self.persist_delta(next, delta, size, &mut |_| false)
        }
    }

    /// Stops the journal for good. A log writer folds first, in two writes, so that a stopped
    /// journal is today's v1 file; every commit and read after this fails with `Closed`.
    /// Call it when the process is stopped by SIGTERM; a hand-over leaves the log to the next
    /// process, which replays it.
    pub fn close(&mut self) -> Result<(), Error> {
        if self.fence.closed.load(Ordering::SeqCst) {
            return Ok(());
        }
        let owned = self.ownership();
        self.fence.closed.store(true, Ordering::SeqCst);
        owned?;
        if self.log.is_none() {
            return Ok(());
        }
        self.fold()
    }

    /// A journal opened from v2 by a runtime that does not write a log is folded at once: it
    /// continues on v1, as before.
    pub(super) fn fold_at_open(&mut self) -> Result<(), Error> {
        let file = append_handle(&self.fence.root).map_err(|_| Error::Persistence)?;
        self.log = Some(LogWriter { file, bytes: 0 });
        self.fold()
    }

    fn fold(&mut self) -> Result<(), Error> {
        let v1 = serialise(&self.state).map_err(|_| Error::Persistence)?;
        let started = Instant::now();
        let mut times = CommitStats::default();
        let written = {
            let mut never = |_: &str| false;
            let mut checkpoint = self.io_checkpoint(&mut never);
            write_fold(
                &self.fence.root,
                &self.fence.directory,
                self.seq,
                &v1,
                &mut times,
                &mut checkpoint,
            )
        };
        times.count = 2;
        times.total = started.elapsed();
        self.commits.add(times);
        if written.is_err() {
            self.fence.poisoned.store(true, Ordering::SeqCst);
            return Err(Error::Persistence);
        }
        self.log = None;
        self.stored_bytes = v1.len();
        Ok(())
    }
}

fn lap(since: &mut Instant) -> std::time::Duration {
    let now = Instant::now();
    let elapsed = now.duration_since(*since);
    *since = now;
    elapsed
}

/// What a test injects into the writer: a checkpoint failing, a drift seen, a frame torn where
/// it crosses a page, a smaller log bound.
#[cfg(test)]
pub(super) struct Hooks {
    /// The checkpoint to fail: a stage and which occurrence of it (`"*"`: any stage).
    pub(super) target: std::cell::Cell<Option<(&'static str, usize)>>,
    all: std::cell::Cell<usize>,
    named: std::cell::RefCell<BTreeMap<String, usize>>,
    pub(super) drift: std::cell::Cell<Option<SizeDrift>>,
    pub(super) tear_at_page: std::cell::Cell<bool>,
    pub(super) limit: std::cell::Cell<Option<u64>>,
}

#[cfg(test)]
thread_local! {
    /// The checkpoint the next journal opened by this thread fails, from its first write.
    pub(super) static NEXT_OPEN_FAILS: std::cell::Cell<Option<(&'static str, usize)>> = const { std::cell::Cell::new(None) };
    /// The instance the journals opened by this thread take instead of a random one.
    pub(super) static FIXED_INSTANCE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
impl Default for Hooks {
    fn default() -> Self {
        Self {
            target: std::cell::Cell::new(NEXT_OPEN_FAILS.with(|n| n.take())),
            all: Default::default(),
            named: Default::default(),
            drift: Default::default(),
            tear_at_page: Default::default(),
            limit: Default::default(),
        }
    }
}

#[cfg(test)]
impl Hooks {
    /// How many times this journal has passed `stage`.
    pub(super) fn seen(&self, stage: &str) -> usize {
        self.named.borrow().get(stage).copied().unwrap_or(0)
    }

    /// How many checkpoints this journal has passed.
    pub(super) fn checkpoints(&self) -> usize {
        self.all.get()
    }

    /// Whether this checkpoint is the one a test fails. Counts every checkpoint it sees.
    pub(super) fn checkpoint(&self, stage: &str) -> bool {
        let all = self.all.get();
        self.all.set(all + 1);
        let named = {
            let mut named = self.named.borrow_mut();
            let seen = named.entry(stage.to_owned()).or_default();
            *seen += 1;
            *seen - 1
        };
        match self.target.get() {
            Some(("*", n)) => n == all,
            Some((target, n)) => target == stage && n == named,
            None => false,
        }
    }

    /// The `append` checkpoint. A failed one is a short write: half of the frame reached the
    /// file. With `tear_at_page`, a frame that crosses a page boundary of the log is written up
    /// to the boundary and the process aborts, as a killed write does.
    fn append(&self, file: &mut File, frame: &[u8], offset: u64) -> std::io::Result<()> {
        const PAGE: u64 = 4096;
        if self.checkpoint("append") {
            file.write_all(&frame[..frame.len() / 2])?;
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        if !self.tear_at_page.get() {
            return Ok(());
        }
        let before = PAGE - offset % PAGE;
        if (frame.len() as u64) > before {
            file.write_all(&frame[..before as usize])?;
            std::process::abort();
        }
        Ok(())
    }
}
