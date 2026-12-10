//! SYL-761 prototype H1b: the daemon admission fence, per installation.
//!
//! One host-wide `RwLock` made every ownership or delegation install a writer
//! against every exec of every briq, and a legacy exec kept its read guard to the
//! end of the command. Writer preference then queued every later exec behind a
//! stalled install. The fence is now keyed by installation, and a dispatch gives
//! the admission part back at the first guest ACK.
//!
//! Lock order, always: installation `inflight`, installation `admission`, host
//! `admission`, journal mutex. Only `register` (and an id the journal does not
//! know) takes the host lock for write.
//!
//! `inflight` keeps the one guarantee the whole-exec guard gave implicitly:
//! revoke and invalidate of an installation return only after its legacy execs
//! ended, so a drain that treats the revoke ack as quiescent stays right. A
//! legacy dispatch takes it with `try_read` after its checks and before the
//! permit is spent, and refuses (409) rather than wait behind a pending revoke.
use briqyard_api::execution::admission::Journal;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex as StdMutex,
    },
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock};

/// `BRIQYARDD_PROTO_FENCE`: `coarse` is the pre-prototype behaviour (one key, the
/// admission guard held to the end of a legacy exec), `installation` keys the
/// fence per installation and keeps the whole-exec hold, `installation-ack` (the
/// default) also releases the admission guard at the first guest ACK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Coarse,
    Installation,
    InstallationAck,
}

impl Mode {
    pub(crate) fn from_env() -> Self {
        match std::env::var("BRIQYARDD_PROTO_FENCE").as_deref() {
            Ok("coarse") => Self::Coarse,
            Ok("installation") => Self::Installation,
            _ => Self::InstallationAck,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Coarse => "coarse",
            Self::Installation => "installation",
            Self::InstallationAck => "installation-ack",
        }
    }
}

#[derive(Default)]
struct Slot {
    admission: Arc<RwLock<()>>,
    inflight: Arc<RwLock<()>>,
}

enum Guard {
    Read(#[allow(dead_code)] OwnedRwLockReadGuard<()>),
    Write(#[allow(dead_code)] OwnedRwLockWriteGuard<()>),
}

pub(crate) struct Fences {
    mode: Mode,
    host: Arc<RwLock<()>>,
    slots: StdMutex<HashMap<String, Arc<Slot>>>,
    fallbacks: AtomicU64,
}

/// What a handler holds while it works. Dropping it releases every lock.
pub(crate) struct Hold {
    #[allow(dead_code)]
    guards: Vec<Guard>,
    pub(crate) wait: Duration,
    pub(crate) fallback: bool,
    pub(crate) installation: Option<String>,
}

/// A dispatch's holds: the admission part may be given back at the first guest
/// ACK, the `inflight` part lives to the end of the command.
pub struct ExecHold {
    admission: Option<Hold>,
    #[allow(dead_code)]
    inflight: Option<OwnedRwLockReadGuard<()>>,
    release_at_ack: bool,
    path: &'static str,
    installation: String,
    started: Instant,
    released_ms: Option<u64>,
}

impl ExecHold {
    pub(crate) fn new(
        admission: Hold,
        inflight: Option<OwnedRwLockReadGuard<()>>,
        release_at_ack: bool,
        path: &'static str,
        installation: String,
    ) -> Self {
        Self {
            admission: Some(admission),
            inflight,
            release_at_ack,
            path,
            installation,
            started: Instant::now(),
            released_ms: None,
        }
    }

    /// Called once the guest accepted the initial frame, and every check and the
    /// consume fsync that precede it are done.
    pub fn first_ack(&mut self) {
        if self.release_at_ack && self.admission.take().is_some() {
            self.released_ms = Some(self.started.elapsed().as_millis() as u64);
        }
    }

    #[cfg(test)]
    pub(crate) fn detached() -> Self {
        Self::new(
            Hold {
                guards: Vec::new(),
                wait: Duration::ZERO,
                fallback: false,
                installation: None,
            },
            None,
            true,
            "test",
            String::new(),
        )
    }

    #[cfg(test)]
    pub(crate) fn admission_held(&self) -> bool {
        self.admission.is_some()
    }
}

impl Drop for ExecHold {
    fn drop(&mut self) {
        tracing::info!(
            target: "h1b_fence",
            event = "exec_hold",
            path = self.path,
            installation = %self.installation,
            admission_released_ms = self.released_ms,
            held_ms = self.started.elapsed().as_millis() as u64,
            "exec fence released"
        );
    }
}

impl Fences {
    pub(crate) fn new(mode: Mode) -> Self {
        Self {
            mode,
            host: Arc::new(RwLock::new(())),
            slots: StdMutex::new(HashMap::new()),
            fallbacks: AtomicU64::new(0),
        }
    }

    pub(crate) fn mode(&self) -> Mode {
        self.mode
    }

    pub(crate) fn release_legacy_at_ack(&self) -> bool {
        self.mode == Mode::InstallationAck
    }

    #[cfg(test)]
    pub(crate) fn fallbacks(&self) -> u64 {
        self.fallbacks.load(Ordering::Relaxed)
    }

    /// Slots are never removed: a slot dropped while a holder queues would let the
    /// same installation get two locks.
    fn slot(&self, installation: &str) -> Arc<Slot> {
        let key = if self.mode == Mode::Coarse {
            ""
        } else {
            installation
        };
        self.slots
            .lock()
            .unwrap()
            .entry(key.to_owned())
            .or_default()
            .clone()
    }

    pub(crate) async fn read(&self, installation: &str) -> Hold {
        let started = Instant::now();
        let slot = self.slot(installation);
        let a = slot.admission.clone().read_owned().await;
        let h = self.host.clone().read_owned().await;
        Hold {
            guards: vec![Guard::Read(a), Guard::Read(h)],
            wait: started.elapsed(),
            fallback: false,
            installation: Some(installation.to_owned()),
        }
    }

    pub(crate) async fn write(&self, installation: &str) -> Hold {
        let started = Instant::now();
        let slot = self.slot(installation);
        let a = slot.admission.clone().write_owned().await;
        let h = self.host.clone().read_owned().await;
        Hold {
            guards: vec![Guard::Write(a), Guard::Read(h)],
            wait: started.elapsed(),
            fallback: false,
            installation: Some(installation.to_owned()),
        }
    }

    /// Revoke and invalidate: wait for the installation's legacy execs first.
    pub(crate) async fn drain(&self, installation: &str) -> Hold {
        let started = Instant::now();
        let slot = self.slot(installation);
        let i = slot.inflight.clone().write_owned().await;
        let a = slot.admission.clone().write_owned().await;
        let h = self.host.clone().read_owned().await;
        Hold {
            guards: vec![Guard::Write(i), Guard::Write(a), Guard::Read(h)],
            wait: started.elapsed(),
            fallback: false,
            installation: Some(installation.to_owned()),
        }
    }

    /// Excludes every other holder. Counts and logs each use that is not
    /// `register`, so a prototype that silently turned into the old path shows.
    pub(crate) async fn host_write(&self, why: &'static str) -> Hold {
        let started = Instant::now();
        let h = self.host.clone().write_owned().await;
        let fallback = why != "register";
        if fallback {
            let n = self.fallbacks.fetch_add(1, Ordering::Relaxed) + 1;
            tracing::warn!(target: "h1b_fence", event = "host_write_fallback", why, count = n, "fence fell back to host write");
        }
        Hold {
            guards: vec![Guard::Write(h)],
            wait: started.elapsed(),
            fallback,
            installation: None,
        }
    }

    pub(crate) fn try_inflight(&self, installation: &str) -> Option<OwnedRwLockReadGuard<()>> {
        self.slot(installation)
            .inflight
            .clone()
            .try_read_owned()
            .ok()
    }

    /// The id's installation is stable once the journal knows it. An unknown id
    /// takes the host lock: only that excludes a record being installed now.
    pub(crate) async fn resolve(
        &self,
        journal: &Mutex<Journal>,
        why: &'static str,
        drain: bool,
        lookup: impl FnOnce(&Journal) -> Option<String>,
    ) -> Hold {
        let found = lookup(&*journal.lock().await);
        match found {
            Some(installation) if drain => self.drain(&installation).await,
            Some(installation) => self.write(&installation).await,
            None => self.host_write(why).await,
        }
    }
}

/// One log line per request: fence wait, journal wait and commit time.
pub(crate) struct Trace {
    handler: &'static str,
    mode: Mode,
    started: Instant,
    fence_wait: Duration,
    journal_wait: Duration,
    commit: Duration,
    installation: Option<String>,
    fallback: bool,
    path: &'static str,
}

impl Trace {
    pub(crate) fn new(handler: &'static str, mode: Mode) -> Self {
        Self {
            handler,
            mode,
            started: Instant::now(),
            fence_wait: Duration::ZERO,
            journal_wait: Duration::ZERO,
            commit: Duration::ZERO,
            installation: None,
            fallback: false,
            path: "",
        }
    }

    pub(crate) fn fence(&mut self, hold: &Hold) {
        self.fence_wait += hold.wait;
        self.fallback |= hold.fallback;
        if self.installation.is_none() {
            self.installation = hold.installation.clone();
        }
    }

    pub(crate) fn path(&mut self, path: &'static str) {
        self.path = path;
    }

    pub(crate) async fn journal<'a>(
        &mut self,
        journal: &'a Mutex<Journal>,
    ) -> tokio::sync::MutexGuard<'a, Journal> {
        let started = Instant::now();
        let guard = journal.lock().await;
        self.journal_wait += started.elapsed();
        guard
    }

    pub(crate) fn commit<T>(&mut self, f: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let out = f();
        self.commit += started.elapsed();
        out
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        tracing::info!(
            target: "h1b_fence",
            event = "handler",
            handler = self.handler,
            mode = self.mode.name(),
            path = self.path,
            installation = self.installation.as_deref().unwrap_or(""),
            fallback = self.fallback,
            fence_wait_ms = self.fence_wait.as_secs_f64() * 1000.0,
            journal_wait_ms = self.journal_wait.as_secs_f64() * 1000.0,
            commit_ms = self.commit.as_secs_f64() * 1000.0,
            total_ms = self.started.elapsed().as_secs_f64() * 1000.0,
            "execution handler"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    async fn pending<F: std::future::Future>(f: F) -> bool {
        tokio::time::timeout(Duration::from_millis(100), f)
            .await
            .is_err()
    }

    fn dispatch(f: &Fences, hold: Hold, release: bool, name: &str) -> ExecHold {
        let inflight = f.try_inflight(name).expect("no revoke pending");
        ExecHold::new(hold, Some(inflight), release, "legacy", name.into())
    }

    #[tokio::test]
    async fn a_running_exec_does_not_delay_another_installations_install_or_exec() {
        let f = Fences::new(Mode::InstallationAck);
        let long = dispatch(&f, f.read("a").await, false, "a");
        // Even with the whole-exec hold, only "a" is affected.
        assert!(!pending(f.write("b")).await);
        assert!(!pending(f.read("b")).await);
        assert!(!pending(f.drain("b")).await);
        assert!(pending(f.write("a")).await);
        drop(long);
        assert!(!pending(f.write("a")).await);
    }

    #[tokio::test]
    async fn a_queued_install_does_not_stall_other_installations_execs() {
        let f = Fences::new(Mode::InstallationAck);
        let long = dispatch(&f, f.read("a").await, false, "a");
        let queued = f.write("a");
        tokio::pin!(queued);
        assert!(futures::poll!(&mut queued).is_pending());
        // Writer preference queues only "a".
        assert!(!pending(f.read("b")).await);
        drop(long);
        queued.await;
    }

    #[tokio::test]
    async fn the_admission_part_is_released_at_the_first_ack_not_the_end() {
        let f = Fences::new(Mode::InstallationAck);
        let mut long = dispatch(&f, f.read("a").await, f.release_legacy_at_ack(), "a");
        assert!(pending(f.write("a")).await);
        long.first_ack();
        assert!(!long.admission_held());
        assert!(!pending(f.write("a")).await);
    }

    #[tokio::test]
    async fn revoke_and_invalidate_still_wait_for_the_installations_legacy_exec() {
        let f = Fences::new(Mode::InstallationAck);
        let mut long = dispatch(&f, f.read("a").await, true, "a");
        long.first_ack();
        let drain = f.drain("a");
        tokio::pin!(drain);
        assert!(futures::poll!(&mut drain).is_pending());
        // A revoke is pending: a new legacy dispatch is refused, its permit unspent.
        assert!(f.try_inflight("a").is_none());
        assert!(!pending(f.drain("b")).await);
        drop(long);
        drop(drain.await);
        assert!(f.try_inflight("a").is_some());
    }

    #[tokio::test]
    async fn register_waits_only_for_admissions_not_for_the_exec() {
        let f = Fences::new(Mode::InstallationAck);
        let mut long = dispatch(&f, f.read("a").await, true, "a");
        let register = f.host_write("register");
        tokio::pin!(register);
        assert!(futures::poll!(&mut register).is_pending());
        long.first_ack();
        drop(register.await);
        assert_eq!(f.fallbacks(), 0);
    }

    #[tokio::test]
    async fn host_write_fallbacks_are_counted() {
        let f = Fences::new(Mode::InstallationAck);
        drop(f.host_write("revoke_unknown_delegation").await);
        drop(f.host_write("register").await);
        assert_eq!(f.fallbacks(), 1);
    }

    #[tokio::test]
    async fn coarse_mode_is_one_fence_and_holds_to_the_end() {
        let f = Fences::new(Mode::Coarse);
        assert!(!f.release_legacy_at_ack());
        let long = dispatch(&f, f.read("a").await, f.release_legacy_at_ack(), "a");
        assert!(pending(f.write("b")).await);
        drop(long);
        assert!(!pending(f.write("b")).await);
    }

    #[tokio::test]
    async fn installation_mode_isolates_briqs_but_holds_to_the_end() {
        let f = Fences::new(Mode::Installation);
        assert!(!f.release_legacy_at_ack());
        let mut long = dispatch(&f, f.read("a").await, f.release_legacy_at_ack(), "a");
        long.first_ack();
        assert!(long.admission_held());
        assert!(pending(f.write("a")).await);
        assert!(!pending(f.write("b")).await);
    }

    #[tokio::test]
    async fn an_unknown_id_excludes_every_installation() {
        let f = Fences::new(Mode::InstallationAck);
        let read = f.read("a").await;
        let unknown = f.host_write("revoke_unknown_delegation");
        tokio::pin!(unknown);
        assert!(futures::poll!(&mut unknown).is_pending());
        drop(read);
        let held = unknown.await;
        assert!(pending(f.read("b")).await);
        drop(held);
    }
}
