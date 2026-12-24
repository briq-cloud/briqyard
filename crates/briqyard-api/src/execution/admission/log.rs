//! The append-only journal log (ADR 0175): the frame, its physical diff, and how a journal
//! directory is read back. A frame is one commit: what changed, collection by collection.
//! Replaying frames never runs a transition: it sets and removes keys.
use super::*;
use std::os::unix::fs::OpenOptionsExt;
use std::{fs::OpenOptions, io::Read};

/// The wrapper format of a v2 snapshot, and the frame format this release writes and reads.
pub(super) const WRAPPER_FORMAT: u8 = 1;
pub(super) const FRAME_FORMAT: u64 = 1;
/// A commit whose frame would take the log past this writes a snapshot instead.
pub(super) const LOG_SNAPSHOT_BYTES: u64 = 4 * 1024 * 1024;
/// The largest log a reader accepts: twice the journal cap, so a later release can raise its
/// snapshot threshold up to this and a rollback to this reader still opens (ADR 0175).
pub(super) const LOG_READ_BYTES: u64 = 32 * 1024 * 1024;
/// What a v2 snapshot adds to the v1 bytes it holds.
pub(super) const WRAPPER_SLACK: u64 = 64;

/// What `execution-journal-capabilities` answers: this runtime reads a journal log of format
/// `FRAME_FORMAT` and `WRAPPER_FORMAT` (ADR 0175).
pub const JOURNAL_LOG_CAPABILITY: &str = "execution-journal-log-v1";

/// The second line it answers: this runtime can write that log (ADR 0191). What installs a
/// runtime asks for it before it puts a writer beside scripts that read `journal.json` alone.
pub const JOURNAL_LOG_WRITER_CAPABILITY: &str = "execution-journal-log-writer-v1";

pub(super) const SNAPSHOT: &str = "journal.json";
pub(super) const LOG: &str = "journal.log";
pub(super) const RETAINED: &str = "journal.next";

/// Why an open or a read refused a journal's files. Each is a state the writer never
/// produces, or one it cannot prove safe; none is repaired by guessing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LogRefusal {
    #[error("journal.json is v1 but journal.log holds frames")]
    V1WithLog,
    #[error("journal.json is v2 but journal.log is missing")]
    V2WithoutLog,
    #[error("journal.log is present without journal.json")]
    LogWithoutSnapshot,
    #[error("journal.log holds frames at or below the snapshot mixed with frames above it")]
    HistoryThenNew,
    #[error("journal.log frames do not follow the snapshot one by one")]
    Gap,
    #[error("a journal.log frame above the snapshot belongs to another instance")]
    ForeignInstance,
    #[error("a journal.log frame before the last is damaged")]
    Corrupt,
    #[error("journal.json or journal.log has a format this runtime does not know")]
    UnknownFormat,
    #[error("journal.log ends in an incomplete frame; resolve it with `journal repair-tail`")]
    TornTail,
    #[error("a frame removes a key the journal does not hold")]
    Replay,
    #[error("journal.log is larger than a log may be (32 MiB)")]
    LogTooLarge,
    #[error("journal.json was replaced while it was read (journal_changed)")]
    Changed,
    #[error("a guarded open needs a v1 journal.json with no log or an empty one: run `journal fold` first")]
    Guarded,
}

macro_rules! collections {
    ($($field:ident: $value:ty,)*) => {
        /// What a frame upserts, per collection.
        #[derive(Default, Serialize, Deserialize, PartialEq)]
        #[serde(deny_unknown_fields)]
        pub(super) struct Sets {
            $(#[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
              $field: BTreeMap<String, $value>,)*
            #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
            uncertain_installations: BTreeMap<String, ()>,
        }

        /// What a frame removes, per collection.
        #[derive(Default, Serialize, Deserialize, PartialEq)]
        #[serde(deny_unknown_fields)]
        pub(super) struct Removals {
            $(#[serde(default, skip_serializing_if = "Vec::is_empty")]
              $field: Vec<String>,)*
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            uncertain_installations: Vec<String>,
        }

        impl Delta {
            /// What changed from `old` to `new`, a key at a time.
            fn between(old: &State, new: &State) -> Self {
                let mut delta = Self::default();
                $(
                    for (key, value) in &new.$field {
                        if old.$field.get(key) != Some(value) {
                            delta.set.$field.insert(key.clone(), value.clone());
                        }
                    }
                    for key in old.$field.keys() {
                        if !new.$field.contains_key(key) {
                            delta.del.$field.push(key.clone());
                        }
                    }
                )*
                for key in &new.uncertain_installations {
                    if !old.uncertain_installations.contains(key) {
                        delta.set.uncertain_installations.insert(key.clone(), ());
                    }
                }
                for key in &old.uncertain_installations {
                    if !new.uncertain_installations.contains(key) {
                        delta.del.uncertain_installations.push(key.clone());
                    }
                }
                delta
            }

            /// Applies the frame's collections to `state`. A removal of a key that is not
            /// there is a frame the writer cannot have written.
            fn apply_collections(self, state: &mut State) -> Result<(), LogRefusal> {
                $(
                    for key in &self.del.$field {
                        state.$field.remove(key).ok_or(LogRefusal::Replay)?;
                    }
                    state.$field.extend(self.set.$field);
                )*
                for key in &self.del.uncertain_installations {
                    if !state.uncertain_installations.remove(key) {
                        return Err(LogRefusal::Replay);
                    }
                }
                state
                    .uncertain_installations
                    .extend(self.set.uncertain_installations.into_keys());
                Ok(())
            }

            /// The change in the v1 canonical size from `old` to `old + self`, collections only.
            fn collections_size_change(&self, old: &State) -> Result<i64, Error> {
                let mut change = 0i64;
                $(
                    change += map_change(
                        old.$field.len(),
                        self.set.$field.iter(),
                        &self.del.$field,
                        &old.$field,
                    )?;
                )*
                change += set_change(
                    old.uncertain_installations.len(),
                    self.set.uncertain_installations.keys(),
                    &self.del.uncertain_installations,
                    &old.uncertain_installations,
                )?;
                Ok(change)
            }
        }
    };
}

collections! {
    allocations: Installed,
    fences: String,
    retired: Vec<String>,
    admissions: Admission,
    ownership: HostOwnership,
    ownership_highwater: u64,
    delegations: HostDelegation,
    delegation_versions: Vec<HostDelegation>,
    delegation_tombstones: u64,
    prepared: PreparedAdmission,
    protections: InstalledProtection,
    authority_intents: AuthorityIntent,
    authority_highwater: u64,
    discovery_intents: DiscoveryIntent,
    protection_intents: ProtectionIntent,
    delegation_intents: DelegationIntent,
    operation_intents: OperationIntent,
    active_operations: ActiveOperation,
    operation_policies: HostOperationPolicy,
    renewal_attempts: RenewalAttempt,
}

/// What a frame sets besides the collections. A key absent from the frame is unchanged and a
/// key present is set, `registration` to `null` included.
#[derive(Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Scalars {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    clock_floor: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    registration_highwater: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    registration: Option<Option<HostRegistration>>,
}

#[derive(Default, PartialEq)]
pub(super) struct Delta {
    set: Sets,
    del: Removals,
    scalars: Scalars,
}

impl Delta {
    /// The frame's content for the commit that takes `old` to `new`. What no commit changes
    /// (`v`, `role`, the instance, the sealed authority) must be equal.
    pub(super) fn diff(old: &State, new: &State) -> Result<Self, Error> {
        every_field_is_named(old);
        if old.v != new.v
            || old.role != new.role
            || old.instance != new.instance
            || old.sealed_authority.is_some()
            || new.sealed_authority.is_some()
        {
            return Err(Error::Binding);
        }
        let mut delta = Self::between(old, new);
        delta.scalars = Scalars {
            clock_floor: (old.clock_floor != new.clock_floor).then_some(new.clock_floor),
            registration_highwater: (old.registration_highwater != new.registration_highwater)
                .then_some(new.registration_highwater),
            registration: (old.registration != new.registration).then(|| new.registration.clone()),
        };
        Ok(delta)
    }

    /// The v1 canonical size of `old + self`, from the v1 canonical size of `old`.
    pub(super) fn size_after(&self, old: &State, old_size: u64) -> Result<u64, Error> {
        let mut change = self.collections_size_change(old)?;
        if let Some(floor) = self.scalars.clock_floor {
            change += json_len(&floor)? - json_len(&old.clock_floor)?;
        }
        if let Some(highwater) = self.scalars.registration_highwater {
            change += json_len(&highwater)? - json_len(&old.registration_highwater)?;
        }
        if let Some(registration) = &self.scalars.registration {
            change += json_len(registration)? - json_len(&old.registration)?;
        }
        u64::try_from(old_size as i64 + change).map_err(|_| Error::Persistence)
    }

    fn apply(self, state: &mut State) -> Result<(), LogRefusal> {
        if let Some(floor) = self.scalars.clock_floor {
            state.clock_floor = floor;
        }
        if let Some(highwater) = self.scalars.registration_highwater {
            state.registration_highwater = highwater;
        }
        if let Some(registration) = self.scalars.registration.clone() {
            state.registration = registration;
        }
        self.apply_collections(state)
    }
}

/// A field added to `State` stops this compiling, until a frame carries it.
fn every_field_is_named(state: &State) {
    let State {
        v: _,
        role: _,
        instance: _,
        clock_floor: _,
        allocations: _,
        fences: _,
        retired: _,
        admissions: _,
        registration: _,
        registration_highwater: _,
        ownership: _,
        ownership_highwater: _,
        delegations: _,
        delegation_versions: _,
        delegation_tombstones: _,
        prepared: _,
        protections: _,
        authority_intents: _,
        authority_highwater: _,
        discovery_intents: _,
        protection_intents: _,
        delegation_intents: _,
        operation_intents: _,
        uncertain_installations: _,
        active_operations: _,
        operation_policies: _,
        renewal_attempts: _,
        sealed_authority: _,
    } = state;
}

fn json_len<T: Serialize + ?Sized>(value: &T) -> Result<i64, Error> {
    serde_json::to_vec(value)
        .map(|bytes| bytes.len() as i64)
        .map_err(|_| Error::Persistence)
}

/// A map serialises as `{}` when empty and as `{` entries `,` between them `}` otherwise: a
/// size of `1 + entries + length`, or 2 for none.
fn collection_change(before: usize, after: usize, entries: i64) -> i64 {
    entries + after as i64 - before as i64 + i64::from(after == 0) - i64::from(before == 0)
}

fn map_change<'a, V: Serialize + 'a>(
    before: usize,
    set: impl Iterator<Item = (&'a String, &'a V)>,
    del: &[String],
    old: &BTreeMap<String, V>,
) -> Result<i64, Error> {
    let entry =
        |key: &str, value: &V| -> Result<i64, Error> { Ok(json_len(key)? + 1 + json_len(value)?) };
    let mut entries = 0i64;
    let mut after = before as i64;
    for (key, value) in set {
        entries += entry(key, value)?;
        match old.get(key) {
            Some(previous) => entries -= entry(key, previous)?,
            None => after += 1,
        }
    }
    for key in del {
        entries -= entry(key, old.get(key).ok_or(Error::Persistence)?)?;
        after -= 1;
    }
    Ok(collection_change(before, after as usize, entries))
}

fn set_change<'a>(
    before: usize,
    added: impl Iterator<Item = &'a String>,
    removed: &[String],
    old: &BTreeSet<String>,
) -> Result<i64, Error> {
    let mut entries = 0i64;
    let mut after = before as i64;
    for key in added {
        if !old.contains(key) {
            entries += json_len(key)?;
            after += 1;
        }
    }
    for key in removed {
        entries -= json_len(key)?;
        after -= 1;
    }
    Ok(collection_change(before, after as usize, entries))
}

/// The payload of one frame.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Payload {
    f: u64,
    seq: u64,
    instance: String,
    set: Sets,
    del: Removals,
    scalars: Scalars,
}

impl Payload {
    pub(super) fn new(seq: u64, instance: &str, delta: Delta) -> Self {
        Self {
            f: FRAME_FORMAT,
            seq,
            instance: instance.to_owned(),
            set: delta.set,
            del: delta.del,
            scalars: delta.scalars,
        }
    }

    /// `<sha256 hex of the payload> <payload>\n`.
    pub(super) fn encode(&self) -> Result<Vec<u8>, Error> {
        let payload = serde_json::to_vec(self).map_err(|_| Error::Persistence)?;
        let digest = ring::digest::digest(&ring::digest::SHA256, &payload);
        let mut line = Vec::with_capacity(payload.len() + 66);
        line.extend_from_slice(hex::encode(digest).as_bytes());
        line.push(b' ');
        line.extend_from_slice(&payload);
        line.push(b'\n');
        Ok(line)
    }

    fn into_delta(self) -> Delta {
        Delta {
            set: self.set,
            del: self.del,
            scalars: self.scalars,
        }
    }
}

/// A line without its `\n`. `None` when its digest fails; `Err` when the digest holds but
/// the payload is not a frame this runtime knows.
fn decode(line: &[u8]) -> Option<Result<Payload, LogRefusal>> {
    let (digest, payload) = (line.get(..64)?, line.get(65..)?);
    if line.get(64) != Some(&b' ')
        || hex::encode(ring::digest::digest(&ring::digest::SHA256, payload)).as_bytes() != digest
    {
        return None;
    }
    Some(match serde_json::from_slice::<Payload>(payload) {
        Ok(frame) if frame.f == FRAME_FORMAT => Ok(frame),
        _ => Err(LogRefusal::UnknownFormat),
    })
}

/// How a log ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Tail {
    Complete,
    /// The bytes from `valid` on are one incomplete frame: no `\n`, or a last line whose
    /// digest fails.
    Torn {
        valid: u64,
    },
}

pub(super) struct Frames {
    pub(super) frames: Vec<Payload>,
    pub(super) tail: Tail,
}

/// Splits a log into frames. A line damaged before the last is corruption; the last
/// line alone may be torn.
pub(super) fn parse_log(bytes: &[u8]) -> Result<Frames, LogRefusal> {
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let torn = |frames| {
            Ok(Frames {
                frames,
                tail: Tail::Torn {
                    valid: offset as u64,
                },
            })
        };
        let Some(length) = bytes[offset..].iter().position(|&b| b == b'\n') else {
            return torn(frames);
        };
        let end = offset + length;
        match decode(&bytes[offset..end]) {
            Some(Ok(frame)) => frames.push(frame),
            Some(Err(refusal)) => return Err(refusal),
            None if end + 1 == bytes.len() => return torn(frames),
            None => return Err(LogRefusal::Corrupt),
        }
        offset = end + 1;
    }
    Ok(Frames {
        frames,
        tail: Tail::Complete,
    })
}

/// A v2 snapshot: `{"v":2,"format":1,"seq":N,"state":<v1 state>}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wrapper {
    v: u8,
    format: u8,
    seq: u64,
    state: State,
}

/// The bytes of a v2 snapshot around the v1 bytes of its state.
pub(super) fn wrap(seq: u64, v1: &[u8]) -> Vec<u8> {
    let head = format!("{{\"v\":2,\"format\":{WRAPPER_FORMAT},\"seq\":{seq},\"state\":");
    let mut bytes = Vec::with_capacity(v1.len() + head.len() + 1);
    bytes.extend_from_slice(head.as_bytes());
    bytes.extend_from_slice(v1);
    bytes.push(b'}');
    bytes
}

enum Snapshot {
    V1(State),
    V2 { seq: u64, state: State },
}

fn parse_snapshot(bytes: &[u8]) -> Result<Snapshot, Error> {
    // A v2 wrapper fails this at its first unknown key.
    if let Ok(state) = serde_json::from_slice::<State>(bytes) {
        return Ok(Snapshot::V1(state));
    }
    match serde_json::from_slice::<Wrapper>(bytes) {
        Ok(w) if w.v == 2 && w.format == WRAPPER_FORMAT && w.state.v == 1 => Ok(Snapshot::V2 {
            seq: w.seq,
            state: w.state,
        }),
        Ok(_) => Err(Error::Log(LogRefusal::UnknownFormat)),
        Err(_) => Err(Error::Persistence),
    }
}

/// Who may own the files of a journal directory.
#[derive(Clone, Copy)]
pub(super) enum Owner {
    /// The writer: the files belong to the caller.
    Caller,
    /// A reader: the files belong to the directory's owner, whoever reads them.
    Directory(u32),
}

impl Owner {
    fn accepts(self, uid: u32) -> bool {
        match self {
            Self::Caller => uid == unsafe { libc::geteuid() },
            Self::Directory(directory) => uid == directory,
        }
    }
}

/// One file of a journal directory, opened without following a link and checked as
/// `read_state_size` checks `journal.json`.
fn read_file(path: &Path, owner: Owner, limit: u64) -> Result<Option<(Vec<u8>, File)>, Error> {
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
    // Replaced by a rename between the open and now.
    if metadata.nlink() == 0 {
        return Err(Error::Log(LogRefusal::Changed));
    }
    if !metadata.is_file()
        || !owner.accepts(metadata.uid())
        || metadata.mode() & 0o777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(Error::Ownership);
    }
    if metadata.len() > limit {
        return Err(Error::Full);
    }
    let mut bytes = Vec::new();
    (&file)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Persistence)?;
    if bytes.len() as u64 > limit {
        return Err(Error::Full);
    }
    Ok(Some((bytes, file)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Layout {
    Fresh,
    V1,
    V2,
}

/// What a journal directory holds once its snapshot and log are read together.
pub(super) struct Recovered {
    /// The state after replay; `None` for a directory with no journal.
    pub(super) state: Option<State>,
    pub(super) layout: Layout,
    /// The `seq` of the last frame replayed, or the snapshot's.
    pub(super) seq: u64,
    pub(super) log_bytes: u64,
    pub(super) tail: Tail,
    /// The snapshot as it was read. Held open, its inode cannot be reused by a replacement
    /// while a reader compares it with the path.
    pub(super) snapshot: Option<File>,
}

/// The ten rows of ADR 0175 in one place. It never writes, truncates or guesses: what it
/// cannot place it refuses. A torn tail is returned, for the caller to refuse or report.
pub(super) fn recover(root: &Path, owner: Owner) -> Result<Recovered, Error> {
    let read = |name: &str, limit| read_file(&root.join(name), owner, limit);
    let snapshot = read(SNAPSHOT, MAX_BYTES + WRAPPER_SLACK)?;
    let log = match read(LOG, LOG_READ_BYTES) {
        Err(Error::Full) => return Err(Error::Log(LogRefusal::LogTooLarge)),
        other => other?.map(|(bytes, _)| bytes),
    };
    let log_bytes = log.as_ref().map_or(0, |bytes| bytes.len() as u64);
    let (snapshot, held) = match snapshot {
        Some((bytes, file)) => (Some(bytes), Some(file)),
        None => (None, None),
    };
    let held = std::cell::RefCell::new(held);
    let settled = |layout, state, seq| Recovered {
        state,
        layout,
        seq,
        log_bytes,
        tail: Tail::Complete,
        snapshot: held.take(),
    };
    let Some(bytes) = snapshot else {
        // Row 10: an archive that moved only the snapshot.
        return match log {
            Some(_) => Err(Error::Log(LogRefusal::LogWithoutSnapshot)),
            None => Ok(settled(Layout::Fresh, None, 0)),
        };
    };
    match parse_snapshot(&bytes)? {
        Snapshot::V1(state) => {
            if bytes.len() as u64 > MAX_BYTES {
                return Err(Error::Full);
            }
            sealed_authority::validate_state(&state)?;
            match log {
                // Row 1: no log, or an empty one (a crash while closing, or before the first
                // v2 snapshot).
                None => Ok(settled(Layout::V1, Some(state), 0)),
                Some(log) if log.is_empty() => Ok(settled(Layout::V1, Some(state), 0)),
                // Row 2.
                Some(_) => Err(Error::Log(LogRefusal::V1WithLog)),
            }
        }
        Snapshot::V2 { seq, mut state } => {
            sealed_authority::validate_state(&state)?;
            // Row 3.
            let log = log.ok_or(Error::Log(LogRefusal::V2WithoutLog))?;
            let Frames { frames, tail } = parse_log(&log).map_err(Error::Log)?;
            let history = frames.iter().take_while(|frame| frame.seq <= seq).count();
            // Row 6: history, then frames above the snapshot. Row 4: history alone.
            if frames.len() > history && history > 0 {
                return Err(Error::Log(LogRefusal::HistoryThenNew));
            }
            let mut last = seq;
            for frame in frames.iter().skip(history) {
                // Row 7: a gap, a frame at or below an earlier one, or another instance.
                if frame.seq != last + 1 {
                    return Err(Error::Log(LogRefusal::Gap));
                }
                if frame.instance != state.instance {
                    return Err(Error::Log(LogRefusal::ForeignInstance));
                }
                last = frame.seq;
            }
            // Row 5: replay.
            for frame in frames.into_iter().skip(history) {
                frame.into_delta().apply(&mut state).map_err(Error::Log)?;
            }
            sealed_authority::validate_state(&state)?;
            Ok(Recovered {
                state: Some(state),
                layout: Layout::V2,
                seq: last,
                log_bytes,
                tail,
                snapshot: held.take(),
            })
        }
    }
}
