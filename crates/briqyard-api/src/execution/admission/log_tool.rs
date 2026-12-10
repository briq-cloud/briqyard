//! What an operator and a script do with a journal directory (ADR 0175): read it as a
//! folded v1 state without taking its writer lock, archive a torn tail, fold a stopped
//! journal back to v1.
use super::log::{self, Layout, Owner, Tail};
use super::log_writer::write_fold;
use super::storage::lock_directory;
use super::*;
use std::{
    fs::OpenOptions,
    io::{Read, Seek, Write},
    os::unix::fs::OpenOptionsExt,
};

/// A journal directory as `briqyard-fleet journal read` reports it.
#[derive(Debug, Serialize)]
pub struct ReadReport {
    /// The format of this report.
    pub format: u8,
    /// The last commit the report holds.
    pub seq: u64,
    pub log_bytes: u64,
    /// The log ends in an incomplete frame: a writer mid-append, or a crash inside one.
    pub incomplete_tail: bool,
    /// The size of the v1 state, credentials included.
    pub bytes: usize,
    /// The v1 state with every credential string replaced by its SHA-256.
    pub state: serde_json::Value,
}

/// The directory of a journal for a reader: the caller is root or its owner, and the files
/// belong to the directory's owner. A reader changes nothing and takes no lock.
fn reader_owner(root: &Path) -> Result<Owner, Error> {
    let metadata = std::fs::symlink_metadata(root).map_err(|_| Error::Ownership)?;
    let caller = unsafe { libc::geteuid() };
    if !metadata.is_dir()
        || metadata.mode() & 0o077 != 0
        || (caller != 0 && metadata.uid() != caller)
    {
        return Err(Error::Ownership);
    }
    Ok(Owner::Directory(metadata.uid()))
}

/// The state of a journal directory and what was read to make it. A torn tail is returned as
/// such.
fn read_recovered(root: &Path) -> Result<(State, log::Recovered), Error> {
    let owner = reader_owner(root)?;
    let identity = || {
        std::fs::symlink_metadata(root.join(log::SNAPSHOT))
            .ok()
            .map(|m| (m.dev(), m.ino()))
    };
    let before = identity();
    // A snapshot or a fold replaced journal.json while its log was read: what was read is
    // two moments, whatever it looks like, and a refusal it produced is a `Changed`.
    let recovered = match log::recover(root, owner) {
        Ok(recovered) => recovered,
        Err(_) if identity() != before => return Err(Error::Log(LogRefusal::Changed)),
        Err(error) => return Err(error),
    };
    // The handle read is still open, so no replacement can have reused its inode.
    if let Some(file) = &recovered.snapshot {
        let held = file.metadata().map_err(|_| Error::Persistence)?;
        if held.nlink() == 0 || identity() != Some((held.dev(), held.ino())) {
            return Err(Error::Log(LogRefusal::Changed));
        }
    }
    let state = recovered
        .state
        .as_ref()
        .cloned()
        .ok_or(Error::Persistence)?;
    Ok((state, recovered))
}

/// The folded v1 state of a directory with its size, for tools that read a journal as a
/// file of v1. A torn tail is refused: what it holds is not known.
pub(super) fn read_folded(root: &Path) -> Result<(State, usize), Error> {
    let (state, recovered) = read_recovered(root)?;
    if matches!(recovered.tail, Tail::Torn { .. }) {
        return Err(Error::Log(LogRefusal::TornTail));
    }
    let bytes = serde_json::to_vec(&state)
        .map_err(|_| Error::Persistence)?
        .len();
    Ok((state, bytes))
}

/// `journal read <dir>`.
pub fn read_directory(root: &Path) -> Result<ReadReport, Error> {
    let (state, recovered) = read_recovered(root)?;
    let bytes = serde_json::to_vec(&state)
        .map_err(|_| Error::Persistence)?
        .len();
    let mut value = serde_json::to_value(&state).map_err(|_| Error::Persistence)?;
    digest_credentials(&mut value);
    Ok(ReadReport {
        format: 1,
        seq: recovered.seq,
        log_bytes: recovered.log_bytes,
        incomplete_tail: matches!(recovered.tail, Tail::Torn { .. }),
        bytes,
        state: value,
    })
}

/// Replaces each grant and allocation token of a delegation intent by its digest, the one
/// `grant_digest` carries. Nothing a reader needs is lost: equality and digests still hold.
fn digest_credentials(state: &mut serde_json::Value) {
    use serde_json::Value;
    let digest = |value: &mut Value| {
        if let Value::String(token) = value {
            *value = Value::String(crate::execution::verify::token_digest(token));
        }
    };
    let Some(intents) = state
        .get_mut("delegation_intents")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    for intent in intents.values_mut() {
        let Some(request) = intent.get_mut("request") else {
            continue;
        };
        if let Some(grant) = request.get_mut("grant") {
            digest(grant);
        }
        if let Some(tokens) = request.get_mut("allocations").and_then(Value::as_array_mut) {
            tokens.iter_mut().for_each(digest);
        }
    }
}

/// What `journal repair-tail` did.
#[derive(Debug, Serialize)]
pub struct RepairReport {
    /// The file the torn bytes went to, in the journal directory.
    pub archive: String,
    pub bytes: u64,
    /// The last commit the journal holds.
    pub seq: u64,
}

/// `journal repair-tail <dir>`: archives the bytes after the last complete frame of a
/// stopped journal, then truncates them. It refuses a journal that has no torn tail, one
/// whose log is damaged anywhere but its end, and one that is running.
pub fn repair_tail(root: &Path, stamp: u64) -> Result<Option<RepairReport>, Error> {
    let locked = lock_directory(root)?;
    let recovered = log::recover(&locked.root, Owner::Caller)?;
    let Tail::Torn { valid } = recovered.tail else {
        return Ok(None);
    };
    let path = locked.root.join(log::LOG);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|_| Error::Persistence)?;
    let mut torn = Vec::new();
    file.seek(std::io::SeekFrom::Start(valid))
        .and_then(|_| file.read_to_end(&mut torn))
        .map_err(|_| Error::Persistence)?;
    let name = format!("journal.tail-{}-{stamp}", recovered.seq);
    let mut archive = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(locked.root.join(&name))
        .map_err(|_| Error::Persistence)?;
    archive
        .write_all(&torn)
        .and_then(|_| archive.sync_all())
        .and_then(|_| locked.directory.sync_all())
        .map_err(|_| Error::Persistence)?;
    file.set_len(valid)
        .and_then(|_| file.sync_all())
        .map_err(|_| Error::Persistence)?;
    Ok(Some(RepairReport {
        archive: name,
        bytes: torn.len() as u64,
        seq: recovered.seq,
    }))
}

/// `journal fold <dir>`: a stopped v2 journal written back as v1, as a close writes it. The
/// state is the one replay gives; its instance and allocations are not touched. Returns
/// whether there was a log to fold.
pub fn fold_directory(root: &Path) -> Result<bool, Error> {
    let locked = lock_directory(root)?;
    match std::fs::symlink_metadata(locked.root.join(log::RETAINED)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err(Error::Persistence),
    }
    let recovered = log::recover(&locked.root, Owner::Caller)?;
    if matches!(recovered.tail, Tail::Torn { .. }) {
        return Err(Error::Log(LogRefusal::TornTail));
    }
    let (Layout::V2, Some(state)) = (recovered.layout, recovered.state) else {
        return Ok(false);
    };
    let v1 = serde_json::to_vec(&state).map_err(|_| Error::Persistence)?;
    write_fold(
        &locked.root,
        &locked.directory,
        recovered.seq,
        &v1,
        &mut CommitStats::default(),
        &mut |_| Ok(()),
    )
    .map_err(|_| Error::Persistence)?;
    Ok(true)
}
