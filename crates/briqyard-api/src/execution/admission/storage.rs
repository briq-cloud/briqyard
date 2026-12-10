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
        Self::open_inner(root, role, None)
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
        Self::open_inner(root, role, Some((clock, plan, start)))
    }

    fn open_inner(
        root: &Path,
        role: Role,
        guarded: Option<GuardedJournalOpen<'_>>,
    ) -> Result<Self, Error> {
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
        if !lm.is_file()
            || lm.uid() != metadata.uid()
            || lm.mode() & 0o777 != 0o600
            || lm.nlink() != 1
        {
            return Err(Error::Ownership);
        }
        lock.try_lock().map_err(|_| Error::Ownership)?;
        if guarded.is_some() {
            guarded_clean(&root)?;
        }
        let mut state = match read_state(&root.join("journal.json"))? {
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
            }),
        };
        let mut journal = Self {
            published: Arc::new(RwLock::new(view.clone())),
            view,
            stored_bytes: 0,
            commits: CommitStats::default(),
            proto: test_proto(),
            deferred: None,
        };
        journal.persist(State::clone(&journal.state))?;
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
        if self.proto.lean {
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
                let spent = Instant::now();
                let retired = (
                    retirement::retire(&next, earliest).0,
                    reserve.map(|reserve| retirement::retire(&reserve, earliest).0),
                );
                self.commits.cloning += spent.elapsed();
                retired
            }
            Some(clock) if matches!(next.role, Role::Host(_)) => {
                let mut next = next;
                host_retirement::retire(&mut next, clock);
                (next, reserve)
            }
            _ => (next, reserve),
        };
        if matches!(next.role, Role::Authority(_))
            && (self.serializing(|| near_capacity(&next))
                || self.serializing(|| over_capacity(&next))
                || reserve
                    .as_ref()
                    .is_some_and(|reserve| self.serializing(|| over_capacity(reserve))))
        {
            let Some(clock) = clock else {
                return if self.serializing(|| over_capacity(&next)) {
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

    /// The `lean` commit: the state is retired where it is and serialised once, and the
    /// bytes serve the capacity checks and the write.
    fn commit_lean(
        &mut self,
        mut next: State,
        clock: Option<Clock>,
        mut reserve: Option<State>,
    ) -> Result<(), Error> {
        match clock {
            Some(clock) if matches!(next.role, Role::Authority(_)) => {
                self.check(clock)?;
                let earliest = clock
                    .now
                    .checked_sub(clock.uncertainty)
                    .and_then(|now| now.checked_mul(1000))
                    .ok_or(Error::Binding)?;
                let spent = Instant::now();
                retirement::retire_in_place(&mut next, earliest);
                if let Some(reserve) = reserve.as_mut() {
                    retirement::retire_in_place(reserve, earliest);
                }
                self.commits.cloning += spent.elapsed();
            }
            Some(clock) if matches!(next.role, Role::Host(_)) => {
                host_retirement::retire(&mut next, clock);
            }
            _ => {}
        }
        if !matches!(next.role, Role::Authority(_)) {
            return self.persist(next);
        }
        if let (Some(deferred), Some(clock), None) = (self.deferred.as_mut(), clock, &reserve) {
            if over_records(&next) {
                return Err(Error::Full);
            }
            deferred.clock = Some(clock);
            self.view.state = Arc::new(next);
            return Ok(());
        }
        self.settle_lean(next, clock, reserve)
    }

    fn settle_lean(
        &mut self,
        next: State,
        clock: Option<Clock>,
        reserve: Option<State>,
    ) -> Result<(), Error> {
        let bytes = self.serialize(&next).map_err(|_| Error::Full)?;
        let (near, over) = capacity_at(&next, bytes.len());
        if near
            || over
            || reserve
                .as_ref()
                .is_some_and(|reserve| self.serializing(|| over_capacity(reserve)))
        {
            let Some(clock) = clock else {
                return if over {
                    Err(Error::Full)
                } else {
                    self.persist_serialised(next, Some(bytes), &mut |_| false)
                };
            };
            self.compact_and_persist(next, clock, reserve)
        } else {
            self.persist_serialised(next, Some(bytes), &mut |_| false)
        }
    }

    fn compact_and_persist(
        &mut self,
        next: State,
        clock: Clock,
        reserve: Option<State>,
    ) -> Result<(), Error> {
        self.check(clock)?;
        let spent = Instant::now();
        let compacted = compact_authority(&next, clock);
        self.commits.compacting += spent.elapsed();
        let (compacted, report) = compacted?;
        debug_assert_eq!(report.retired_versions > 0, report.reclaimed_bytes > 0);
        if let Some(mut reserve) = reserve {
            let spent = Instant::now();
            let compacted_reserve = capacity::compact_reserve(&next, &compacted, &mut reserve);
            self.commits.compacting += spent.elapsed();
            compacted_reserve?;
            if self.serializing(|| over_capacity(&reserve)) {
                return Err(Error::Full);
            }
        }
        self.persist(compacted)
    }

    /// Commits made until `flush_deferred` stay in memory when `coalesce` is on and
    /// otherwise write at once. The caller flushes before any effect outside the journal.
    pub fn defer_commits(&mut self) {
        if self.proto.coalesce && self.deferred.is_none() {
            self.deferred = Some(Deferred {
                durable: self.view.state.clone(),
                clock: None,
            });
        }
    }

    /// Writes what `defer_commits` staged as one commit. On a refusal the journal returns to
    /// the last durable state.
    pub fn flush_deferred(&mut self) -> Result<(), Error> {
        let Some(deferred) = self.deferred.take() else {
            return Ok(());
        };
        let Some(clock) = deferred.clock else {
            return Ok(());
        };
        let next = self.working_copy();
        let written = self
            .ownership()
            .and_then(|()| self.settle_lean(next, Some(clock), None));
        if written.is_err() && !self.fence.poisoned.load(Ordering::SeqCst) {
            self.view.state = deferred.durable;
        }
        written
    }

    /// The copy of the state a transition edits and commits, timed as `cloning`.
    pub(super) fn working_copy(&mut self) -> State {
        let spent = Instant::now();
        let copy = State::clone(&self.view.state);
        self.commits.cloning += spent.elapsed();
        copy
    }

    /// The reserve a trusted installation commits with `next`, timed as `cloning`.
    pub(super) fn reserve_copy(&mut self, next: &State) -> State {
        let spent = Instant::now();
        let copy = State::clone(next);
        self.commits.cloning += spent.elapsed();
        copy
    }

    fn serializing<T>(&mut self, work: impl FnOnce() -> T) -> T {
        let spent = Instant::now();
        let out = work();
        self.commits.serializing += spent.elapsed();
        out
    }

    fn serialize(&mut self, state: &State) -> Result<Vec<u8>, Error> {
        self.serializing(|| serde_json::to_vec(state))
            .map_err(|_| Error::Persistence)
    }

    pub(super) fn persist(&mut self, next: State) -> Result<(), Error> {
        self.persist_inner(next, &mut |_| false)
    }

    pub(super) fn persist_inner(
        &mut self,
        next: State,
        fail: &mut dyn FnMut(&str) -> bool,
    ) -> Result<(), Error> {
        self.persist_serialised(next, None, fail)
    }

    /// `bytes` is `next` already serialised by a `lean` commit.
    pub(super) fn persist_serialised(
        &mut self,
        next: State,
        bytes: Option<Vec<u8>>,
        fail: &mut dyn FnMut(&str) -> bool,
    ) -> Result<(), Error> {
        self.ownership()?;
        if !self.proto.lean && self.serializing(|| over_capacity(&next)) {
            return Err(Error::Full);
        }
        let started = Instant::now();
        let bytes = match bytes {
            Some(bytes) => bytes,
            None => self.serialize(&next)?,
        };
        if self.proto.lean && over_records(&next) {
            return Err(Error::Full);
        }
        if bytes.len() as u64 > MAX_BYTES {
            return Err(Error::Full);
        }
        let mut times = CommitStats::default();
        let mut write = || -> std::io::Result<()> {
            let mut checkpoint = |stage| -> std::io::Result<()> {
                if fail(stage) {
                    Err(std::io::ErrorKind::WriteZero.into())
                } else {
                    Ok(())
                }
            };
            let mut stage = Instant::now();
            checkpoint("create")?;
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(self.fence.root.join("journal.next"))?;
            checkpoint("write")?;
            file.write_all(&bytes)?;
            times.write = lap(&mut stage);
            checkpoint("file_fsync")?;
            file.sync_all()?;
            times.file_fsync = lap(&mut stage);
            checkpoint("rename")?;
            std::fs::rename(
                self.fence.root.join("journal.next"),
                self.fence.root.join("journal.json"),
            )?;
            times.rename = lap(&mut stage);
            checkpoint("directory_fsync")?;
            let synced = self.fence.directory.sync_all();
            times.directory_fsync = lap(&mut stage);
            synced
        };
        // A retained temp file is uncertain evidence. It is not silently removed or retried.
        let written = write();
        times.count = 1;
        times.total = started.elapsed();
        self.commits.add(times);
        if written.is_err() {
            self.fence.poisoned.store(true, Ordering::SeqCst);
            return Err(Error::Persistence);
        }
        // Visible to readers only at `publish`, once the whole action has returned.
        self.view.state = Arc::new(next);
        self.stored_bytes = bytes.len();
        Ok(())
    }
}

/// Lets `BRIQYARD_JOURNAL_PROTO=lean cargo test` run every journal test on the lean path.
#[cfg(test)]
fn test_proto() -> JournalProto {
    std::env::var("BRIQYARD_JOURNAL_PROTO")
        .ok()
        .and_then(|value| JournalProto::parse(&value))
        .unwrap_or_default()
}

#[cfg(not(test))]
fn test_proto() -> JournalProto {
    JournalProto::OFF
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
