//! How long a journal's durable writes took, summed since it opened. Instrumentation
//! only: nothing reads these to decide anything.
use std::time::Duration;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CommitStats {
    pub count: u64,
    pub total: Duration,
    pub write: Duration,
    pub file_fsync: Duration,
    pub rename: Duration,
    pub directory_fsync: Duration,
    /// Copying the state for a transition and retiring it before the write, outside `total`.
    pub cloning: Duration,
    /// Every serialisation of the state a commit made, the one written included.
    pub serializing: Duration,
    /// Compacting a near-full journal: its copy and its two serialisations are counted here only.
    pub compacting: Duration,
}

impl CommitStats {
    /// What was committed after `earlier`, a snapshot of the same journal.
    pub fn since(self, earlier: Self) -> Self {
        Self {
            count: self.count.saturating_sub(earlier.count),
            total: self.total.saturating_sub(earlier.total),
            write: self.write.saturating_sub(earlier.write),
            file_fsync: self.file_fsync.saturating_sub(earlier.file_fsync),
            rename: self.rename.saturating_sub(earlier.rename),
            directory_fsync: self.directory_fsync.saturating_sub(earlier.directory_fsync),
            cloning: self.cloning.saturating_sub(earlier.cloning),
            serializing: self.serializing.saturating_sub(earlier.serializing),
            compacting: self.compacting.saturating_sub(earlier.compacting),
        }
    }

    pub fn add(&mut self, other: Self) {
        self.count = self.count.saturating_add(other.count);
        self.total = self.total.saturating_add(other.total);
        self.write = self.write.saturating_add(other.write);
        self.file_fsync = self.file_fsync.saturating_add(other.file_fsync);
        self.rename = self.rename.saturating_add(other.rename);
        self.directory_fsync = self.directory_fsync.saturating_add(other.directory_fsync);
        self.cloning = self.cloning.saturating_add(other.cloning);
        self.serializing = self.serializing.saturating_add(other.serializing);
        self.compacting = self.compacting.saturating_add(other.compacting);
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Journal, Role, State};
    use super::*;

    fn open() -> (tempfile::TempDir, Journal) {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(&dir.path().join("j"), Role::Authority("a".into())).unwrap();
        (dir, journal)
    }

    #[test]
    fn every_durable_write_is_counted_and_split_by_stage() {
        let (_dir, mut journal) = open();
        let opened = journal.commit_stats();
        assert_eq!(opened.count, 1);
        journal.persist(State::clone(&journal.state)).unwrap();
        journal.persist(State::clone(&journal.state)).unwrap();
        let spent = journal.commit_stats().since(opened);
        assert_eq!(spent.count, 2);
        assert!(spent.file_fsync > Duration::ZERO);
        assert!(spent.directory_fsync > Duration::ZERO);
        assert!(
            spent.total >= spent.write + spent.file_fsync + spent.rename + spent.directory_fsync
        );
    }

    #[test]
    fn a_failed_write_is_counted_up_to_the_stage_that_failed() {
        let (_dir, mut journal) = open();
        let before = journal.commit_stats();
        let next = State::clone(&journal.state);
        assert!(journal
            .persist_inner(next, &mut |stage| stage == "rename")
            .is_err());
        let spent = journal.commit_stats().since(before);
        assert_eq!(spent.count, 1);
        assert!(spent.write > Duration::ZERO && spent.file_fsync > Duration::ZERO);
        assert_eq!(spent.rename, Duration::ZERO);
        assert_eq!(spent.directory_fsync, Duration::ZERO);
    }

    #[test]
    fn since_never_goes_below_zero() {
        let later = CommitStats {
            count: 3,
            total: Duration::from_millis(3),
            ..Default::default()
        };
        assert_eq!(CommitStats::default().since(later), CommitStats::default());
    }
}
