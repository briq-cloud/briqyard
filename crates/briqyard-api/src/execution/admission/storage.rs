use super::log::{self, Layout, Owner, Tail};
use super::log_writer::LogMode;
use super::*;
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    time::Instant,
};

type GuardedJournalOpen<'a> = (
    Clock,
    &'a sealed::objects::Plan,
    &'a dyn Fn(&str) -> Result<sealed::transition::Guard, Error>,
);
impl Journal {
    pub fn open(root: &Path, role: Role) -> Result<Self, Error> {
        Self::open_inner(root, role, None, CommitPath::selected(), LogMode::Off)
    }

    /// A journal on `commit_path` whatever the process selected, from its first write on.
    #[cfg(test)]
    pub(super) fn open_on(root: &Path, role: Role, commit_path: CommitPath) -> Result<Self, Error> {
        Self::open_inner(root, role, None, commit_path, LogMode::Off)
    }

    /// A journal that writes `journal.log`. Only this release's tests open one: no
    /// production path can (ADR 0175).
    #[cfg(test)]
    pub(super) fn open_logged(root: &Path, role: Role) -> Result<Self, Error> {
        Self::open_inner(root, role, None, CommitPath::selected(), LogMode::On)
    }

    pub(in crate::execution) fn open_guarded(
        root: &Path,
        role: Role,
        clock: Clock,
        plan: &sealed::objects::Plan,
        start: &dyn Fn(&str) -> Result<sealed::transition::Guard, Error>,
    ) -> Result<Self, Error> {
        if role != Role::Authority(plan.pre_record.authority.to_string()) {
            return Err(Error::Binding);
        }
        validate_authority_plan(plan)?;
        Self::open_inner(
            root,
            role,
            Some((clock, plan, start)),
            CommitPath::selected(),
            LogMode::Off,
        )
    }

    fn open_inner(
        root: &Path,
        role: Role,
        guarded: Option<GuardedJournalOpen<'_>>,
        commit_path: CommitPath,
        logged: LogMode,
    ) -> Result<Self, Error> {
        debug_assert!(!(logged.writes() && guarded.is_some()));
        if !valid_id(match &role {
            Role::Authority(id) | Role::Host(id) => id,
        }) {
            return Err(Error::Binding);
        }
        match std::fs::DirBuilder::new().mode(0o700).create(root) {
            Ok(()) => File::open(root.parent().ok_or(Error::Ownership)?)
                .and_then(|f| f.sync_all())
                .map_err(|_| Error::Persistence)?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(Error::Persistence),
        }
        let Locked {
            root,
            directory,
            lock,
        } = lock_directory(root)?;
        if guarded.is_some() {
            guarded_clean(&root)?;
        }
        let recovered = recover_for_open(&root)?;
        if guarded.is_some() && recovered.layout == Layout::V2 {
            return Err(Error::Log(LogRefusal::Guarded));
        }
        let layout = recovered.layout;
        let mut state = match recovered.state {
            Some(state) if state.v == 1 && state.role == role => state,
            Some(_) => return Err(Error::Binding),
            None => State {
                v: 1,
                role,
                instance: String::new(),
                clock_floor: 0,
                allocations: BTreeMap::new(),
                fences: BTreeMap::new(),
                retired: BTreeMap::new(),
                admissions: BTreeMap::new(),
                registration: None,
                registration_highwater: 0,
                ownership: BTreeMap::new(),
                ownership_highwater: BTreeMap::new(),
                delegations: BTreeMap::new(),
                delegation_versions: BTreeMap::new(),
                delegation_tombstones: BTreeMap::new(),
                prepared: BTreeMap::new(),
                protections: BTreeMap::new(),
                authority_intents: BTreeMap::new(),
                authority_highwater: BTreeMap::new(),
                discovery_intents: BTreeMap::new(),
                protection_intents: BTreeMap::new(),
                delegation_intents: BTreeMap::new(),
                operation_intents: BTreeMap::new(),
                uncertain_installations: BTreeSet::new(),
                active_operations: BTreeMap::new(),
                operation_policies: BTreeMap::new(),
                renewal_attempts: BTreeMap::new(),
                sealed_authority: None,
            },
        };
        if over_capacity(&state) {
            return Err(Error::Full);
        }
        // A journal image can contain an ACK whose rename succeeded but whose directory
        // fsync failed. Its bytes cannot establish that the old owner saw durable success.
        // Reattachment is read-only to a still-live owner; disk is offline evidence only.
        if state.sealed_authority.is_some() {
            return Err(Error::Binding);
        }
        if let Some((_, plan, _)) = guarded {
            sealed_authority::validate_predecessor(&state, plan)?;
        }
        let mut random = [0u8; 24];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| Error::Persistence)?;
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        state.instance = URL_SAFE_NO_PAD.encode(random);
        #[cfg(test)]
        if let Some(fixed) = log_writer::FIXED_INSTANCE.with(|i| i.borrow().clone()) {
            state.instance = fixed;
        }
        // No allocation silently survives a service incarnation. Old admissions remain
        // status-only evidence. A restored journal must acquire new fenced authority.
        state.allocations.clear();
        for operation in state.active_operations.values_mut() {
            if matches!(operation.phase, ActivePhase::Consumed | ActivePhase::Active) {
                operation.phase = ActivePhase::Recovered;
            }
        }
        for (authority, epoch) in &state.fences {
            let retired = state.retired.entry(authority.clone()).or_default();
            if !retired.contains(epoch) {
                retired.push(epoch.clone());
            }
        }
        state.fences.clear();
        // A host restart retires the old registration. Ownership and prepared
        // records remain as rejection evidence, never as current authority.
        state.registration = None;
        if let Some((clock, plan, start)) = guarded {
            if clock.now < state.clock_floor
                || clock.now > MAX_SAFE_INTEGER
                || clock.uncertainty > 5
            {
                return Err(Error::Binding);
            }
            let guard = start(&state.instance)?;
            if guard.phase != sealed::transition::GuardPhase::Started
                || guard.x != plan.x
                || guard.plan != sealed::h(plan).map_err(|_| Error::Binding)?
                || guard.proc.boot != plan.pre_a.boot
                || guard.proc.exe != plan.next_a
                || guard.proc.build != plan.abuild
                || guard.proc == plan.pre_a
                || guard.ordinary_kid != plan.pre_record.key_id
                || guard.ordinary_key != plan.ordinary_key
                || guard.set != plan.new.set().map_err(|_| Error::Binding)?
            {
                return Err(Error::Binding);
            }
            state.sealed_authority = Some(SealedAuthority::started(guard));
            state.clock_floor = clock.now;
            sealed_authority::validate_state(&state)?;
        }
        let view = JournalView {
            state: Arc::new(state),
            fence: Arc::new(Fence {
                root,
                directory,
                lock,
                poisoned: AtomicBool::new(false),
                closed: AtomicBool::new(false),
            }),
        };
        let mut journal = Self {
            published: Arc::new(RwLock::new(view.clone())),
            view,
            stored_bytes: 0,
            commits: CommitStats::default(),
            commit_path,
            log: None,
            seq: recovered.seq,
            #[cfg(test)]
            fail_at: None,
            #[cfg(test)]
            hooks: Default::default(),
        };
        if logged.writes() {
            journal.start_log(layout)?;
        } else if layout == Layout::V2 {
            journal.fold_at_open()?;
        } else {
            journal.persist(State::clone(&journal.state))?;
        }
        journal.publish();
        Ok(journal)
    }

    pub(super) fn commit(&mut self, next: State, clock: Option<Clock>) -> Result<(), Error> {
        self.commit_inner(next, clock, None)
    }

    pub(super) fn commit_install(
        &mut self,
        next: State,
        clock: Clock,
        reserve: State,
    ) -> Result<(), Error> {
        self.commit_inner(next, Some(clock), Some(reserve))
    }

    fn commit_inner(
        &mut self,
        next: State,
        clock: Option<Clock>,
        reserve: Option<State>,
    ) -> Result<(), Error> {
        self.ownership()?;
        if self.is_guarded_authority() {
            return Err(Error::Binding);
        }
        if self.log.is_some() {
            return self.commit_logged(next, clock, reserve);
        }
        if self.commit_path == CommitPath::Lean {
            return self.commit_lean(next, clock, reserve);
        }
        let (next, reserve) = match clock {
            Some(clock) if matches!(next.role, Role::Authority(_)) => {
                self.check(clock)?;
                let earliest = clock
                    .now
                    .checked_sub(clock.uncertainty)
                    .and_then(|now| now.checked_mul(1000))
                    .ok_or(Error::Binding)?;
                (
                    retirement::retire(&next, earliest).0,
                    reserve.map(|reserve| retirement::retire(&reserve, earliest).0),
                )
            }
            Some(clock) if matches!(next.role, Role::Host(_)) => {
                let mut next = next;
                host_retirement::retire(&mut next, clock);
                (next, reserve)
            }
            _ => (next, reserve),
        };
        if matches!(next.role, Role::Authority(_))
            && (near_capacity(&next)
                || over_capacity(&next)
                || reserve.as_ref().is_some_and(over_capacity))
        {
            let Some(clock) = clock else {
                return if over_capacity(&next) {
                    Err(Error::Full)
                } else {
                    self.persist(next)
                };
            };
            self.compact_and_persist(next, clock, reserve)
        } else {
            self.persist(next)
        }
    }

    /// The commit of the default path: the state is retired where it is and serialised once,
    /// and the bytes serve the capacity checks and the write.
    fn commit_lean(
        &mut self,
        mut next: State,
        clock: Option<Clock>,
        mut reserve: Option<State>,
    ) -> Result<(), Error> {
        self.retire_in_place(&mut next, reserve.as_mut(), clock)?;
        if !matches!(next.role, Role::Authority(_)) {
            return self.persist(next);
        }
        let mut started = Instant::now();
        let bytes = serialise(&next).map_err(|_| Error::Full)?;
        let (near, over) = capacity_at(&next, bytes.len());
        let reserve_over = match reserve.as_ref() {
            Some(reserve) if !near && !over => {
                let checking = Instant::now();
                let reserve_over = over_capacity(reserve);
                started += checking.elapsed();
                reserve_over
            }
            _ => false,
        };
        if near || over || reserve_over {
            let Some(clock) = clock else {
                return if over {
                    Err(Error::Full)
                } else {
                    self.persist_serialised(next, bytes, started, &mut |_| false)
                };
            };
            self.compact_and_persist(next, clock, reserve)
        } else {
            self.persist_serialised(next, bytes, started, &mut |_| false)
        }
    }

    /// Retirement of a clocked commit, on the state the commit owns (and on its reserve).
    pub(super) fn retire_in_place(
        &self,
        next: &mut State,
        reserve: Option<&mut State>,
        clock: Option<Clock>,
    ) -> Result<(), Error> {
        match clock {
            Some(clock) if matches!(next.role, Role::Authority(_)) => {
                self.check(clock)?;
                let earliest = clock
                    .now
                    .checked_sub(clock.uncertainty)
                    .and_then(|now| now.checked_mul(1000))
                    .ok_or(Error::Binding)?;
                retirement::retire_in_place(next, earliest);
                if let Some(reserve) = reserve {
                    retirement::retire_in_place(reserve, earliest);
                }
            }
            Some(clock) if matches!(next.role, Role::Host(_)) => {
                host_retirement::retire(next, clock);
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) fn compact_and_persist(
        &mut self,
        next: State,
        clock: Clock,
        reserve: Option<State>,
    ) -> Result<(), Error> {
        self.check(clock)?;
        let (compacted, report) = compact_authority(&next, clock)?;
        debug_assert_eq!(report.retired_versions > 0, report.reclaimed_bytes > 0);
        if let Some(mut reserve) = reserve {
            capacity::compact_reserve(&next, &compacted, &mut reserve)?;
            if over_capacity(&reserve) {
                return Err(Error::Full);
            }
        }
        self.persist(compacted)
    }

    #[cfg(test)]
    pub(super) fn injected_failure(&self, stage: &str) -> bool {
        self.hooks.checkpoint(stage) || self.fail_at == Some(stage)
    }

    #[cfg(not(test))]
    pub(super) fn injected_failure(&self, _stage: &str) -> bool {
        false
    }

    pub(super) fn persist(&mut self, next: State) -> Result<(), Error> {
        self.persist_inner(next, &mut |_| false)
    }

    pub(super) fn persist_inner(
        &mut self,
        next: State,
        fail: &mut dyn FnMut(&str) -> bool,
    ) -> Result<(), Error> {
        self.ownership()?;
        if self.log.is_some() {
            return self.persist_logged(next, fail);
        }
        if self.commit_path == CommitPath::Legacy && over_capacity(&next) {
            return Err(Error::Full);
        }
        let started = Instant::now();
        let bytes = serialise(&next).map_err(|_| Error::Persistence)?;
        self.persist_serialised(next, bytes, started, fail)
    }

    /// Writes `next`, already serialised as `bytes`, after the capacity checks that need
    /// no further serialisation.
    pub(super) fn persist_serialised(
        &mut self,
        next: State,
        bytes: Vec<u8>,
        started: Instant,
        fail: &mut dyn FnMut(&str) -> bool,
    ) -> Result<(), Error> {
        if over_records(&next) || bytes.len() as u64 > MAX_BYTES {
            return Err(Error::Full);
        }
        self.write_file(&bytes, started, fail)?;
        // Visible to readers only at `publish`, once the whole action has returned.
        self.view.state = Arc::new(next);
        self.stored_bytes = bytes.len();
        Ok(())
    }

    /// The whole file `journal.json`, through `journal.next`: write, fsync, rename and a
    /// directory fsync. An uncertain write poisons the journal and is never retried.
    pub(super) fn write_file(
        &mut self,
        bytes: &[u8],
        started: Instant,
        fail: &mut dyn FnMut(&str) -> bool,
    ) -> Result<(), Error> {
        let mut times = CommitStats::default();
        let written = {
            let mut checkpoint = |stage: &str| -> std::io::Result<()> {
                if fail(stage) || self.injected_failure(stage) {
                    Err(std::io::ErrorKind::WriteZero.into())
                } else {
                    Ok(())
                }
            };
            write_atomic(
                &self.fence.root,
                &self.fence.directory,
                bytes,
                &mut times,
                &mut checkpoint,
            )
        };
        // A retained temp file is uncertain evidence. It is not silently removed or retried.
        times.count = 1;
        times.total = started.elapsed();
        self.commits.add(times);
        if written.is_err() {
            self.fence.poisoned.store(true, Ordering::SeqCst);
            return Err(Error::Persistence);
        }
        Ok(())
    }
}

/// A journal directory whose writer lock this process holds.
pub(super) struct Locked {
    pub(super) root: PathBuf,
    pub(super) directory: File,
    pub(super) lock: WriterLock,
}

/// A journal directory's `writer.lock`, held with `flock`. A child the process forks holds a
/// copy of the descriptor until it execs or exits, and the lock lives as long as any copy: a
/// close alone could leave it held after its owner is gone. Its drop unlocks, which releases it
/// for every copy.
pub(super) struct WriterLock(File);

impl WriterLock {
    pub(super) fn file(&self) -> &File {
        &self.0
    }
}

impl Drop for WriterLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// The directory of a journal, checked as a writer needs it, and its `writer.lock` taken.
/// Fails with `Ownership` while another process holds the lock.
pub(super) fn lock_directory(root: &Path) -> Result<Locked, Error> {
    if std::fs::symlink_metadata(root)
        .map_err(|_| Error::Ownership)?
        .file_type()
        .is_symlink()
    {
        return Err(Error::Ownership);
    }
    let root = root.canonicalize().map_err(|_| Error::Persistence)?;
    let metadata = root.metadata().map_err(|_| Error::Persistence)?;
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
        return Err(Error::Ownership);
    }
    let directory = File::open(&root).map_err(|_| Error::Persistence)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(root.join("writer.lock"))
        .map_err(|_| Error::Ownership)?;
    let lm = lock.metadata().map_err(|_| Error::Ownership)?;
    if !lm.is_file() || lm.uid() != metadata.uid() || lm.mode() & 0o777 != 0o600 || lm.nlink() != 1
    {
        return Err(Error::Ownership);
    }
    lock.try_lock().map_err(|_| Error::Ownership)?;
    Ok(Locked {
        root,
        directory,
        lock: WriterLock(lock),
    })
}

/// `journal.json` replaced by `bytes`: `journal.next` created, written and fsynced, renamed
/// over it, and the directory fsynced.
pub(super) fn write_atomic(
    root: &Path,
    directory: &File,
    bytes: &[u8],
    times: &mut CommitStats,
    checkpoint: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let mut stage = Instant::now();
    checkpoint("create")?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(root.join(log::RETAINED))?;
    checkpoint("write")?;
    file.write_all(bytes)?;
    times.write = lap(&mut stage);
    checkpoint("file_fsync")?;
    file.sync_all()?;
    times.file_fsync = lap(&mut stage);
    checkpoint("rename")?;
    std::fs::rename(root.join(log::RETAINED), root.join(log::SNAPSHOT))?;
    times.rename = lap(&mut stage);
    checkpoint("directory_fsync")?;
    let synced = directory.sync_all();
    times.directory_fsync = lap(&mut stage);
    synced
}

/// What a writer opens: the files read together, with a retained `journal.next` and a torn
/// tail refused. Nothing is changed.
fn recover_for_open(root: &Path) -> Result<log::Recovered, Error> {
    match std::fs::symlink_metadata(root.join(log::RETAINED)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err(Error::Persistence),
    }
    let recovered = log::recover(root, Owner::Caller)?;
    if matches!(recovered.tail, Tail::Torn { .. }) {
        return Err(Error::Log(LogRefusal::TornTail));
    }
    Ok(recovered)
}

fn lap(since: &mut Instant) -> std::time::Duration {
    let now = Instant::now();
    let elapsed = now.duration_since(*since);
    *since = now;
    elapsed
}

pub(super) fn guarded_clean(root: &Path) -> Result<(), Error> {
    match std::fs::symlink_metadata(root.join("journal.next")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(Error::Persistence),
    }
}

#[cfg(test)]
pub(super) fn read_state(path: &Path) -> Result<Option<State>, Error> {
    read_state_size(path).map(|state| state.map(|(state, _)| state))
}

pub(super) fn read_state_size(path: &Path) -> Result<Option<(State, usize)>, Error> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::Persistence),
    };
    let metadata = file.metadata().map_err(|_| Error::Persistence)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(Error::Ownership);
    }
    if metadata.len() > MAX_BYTES {
        return Err(Error::Full);
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Persistence)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(Error::Full);
    }
    let size = usize::try_from(metadata.len()).map_err(|_| Error::Full)?;
    let state = serde_json::from_slice(&bytes).map_err(|_| Error::Persistence)?;
    sealed_authority::validate_state(&state)?;
    Ok(Some((state, size)))
}
