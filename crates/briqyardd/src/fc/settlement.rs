//! Factory-owned launch settlement. Unknown outcomes never become death receipts.

use super::*;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};

#[derive(Default)]
pub(crate) struct Launches {
    entries: Mutex<HashMap<String, Epoch>>,
    open: AtomicBool,
    initialized: AtomicBool,
    #[cfg(target_os = "linux")]
    domain: Mutex<Option<Arc<super::recovery::lock::DomainLock>>>,
    #[cfg(target_os = "linux")]
    jailer: Mutex<Option<Arc<super::recovery::provenance::Jailer>>>,
    #[cfg(target_os = "linux")]
    namespace: Mutex<Option<Arc<super::recovery::namespace::Namespace>>>,
}
struct Epoch {
    done: watch::Receiver<bool>,
    #[cfg(target_os = "linux")]
    live: Option<Arc<super::memory::ProcessIdentity>>,
    pid: Option<u32>,
    exiting: bool,
}
impl Epoch {
    fn empty() -> Self {
        let (_, done) = watch::channel(true);
        Self {
            done,
            pid: None,
            exiting: false,
            #[cfg(target_os = "linux")]
            live: None,
        }
    }
}

impl Launches {
    pub(super) fn initialize(&self, recovered: super::recovery::Recovered) -> Result<()> {
        if self.open.load(Ordering::SeqCst) || self.initialized.load(Ordering::SeqCst) {
            return Err(anyhow!("VMM recovery epoch already initialized"));
        }
        let mut entries = self.entries.lock().unwrap();
        if !entries.is_empty() {
            return Err(anyhow!("launches preceded recovery barrier"));
        }
        for entry in recovered.entries {
            let mut epoch = Epoch::empty();
            epoch.pid = entry.pid;
            if entry.exiting {
                epoch.done = watch::channel(false).1;
                epoch.exiting = true;
            }
            #[cfg(target_os = "linux")]
            {
                if entry.live.is_some() {
                    let (_, done) = watch::channel(false);
                    epoch.done = done;
                }
                epoch.live = entry.live;
            }
            #[cfg(not(target_os = "linux"))]
            if entry.pid.is_some() {
                return Err(anyhow!("native process proof requires Linux"));
            }
            if entries.insert(entry.id, epoch).is_some() {
                return Err(anyhow!("duplicate recovery identity"));
            }
        }
        #[cfg(target_os = "linux")]
        {
            *self.domain.lock().unwrap() = Some(recovered.lock);
            *self.jailer.lock().unwrap() = Some(Arc::new(recovered.jailer));
            *self.namespace.lock().unwrap() = Some(recovered.namespace);
        }
        self.initialized.store(true, Ordering::SeqCst);
        Ok(())
    }
    pub(super) fn open(&self) -> Result<()> {
        if !self.initialized.load(Ordering::SeqCst) {
            return Err(anyhow!("VMM startup barrier unavailable"));
        }
        #[cfg(target_os = "linux")]
        if let Some(domain) = self.domain.lock().unwrap().as_ref() {
            domain.check()?;
        } else {
            return Err(anyhow!("VMM lifetime domain ownership unavailable"));
        }
        self.open.store(true, Ordering::SeqCst);
        Ok(())
    }
    #[cfg(test)]
    fn testing() -> Self {
        Self {
            open: AtomicBool::new(true),
            initialized: AtomicBool::new(true),
            ..Self::default()
        }
    }
    pub(super) fn ids(&self) -> Vec<String> {
        self.entries.lock().unwrap().keys().cloned().collect()
    }
    #[cfg(target_os = "linux")]
    pub(super) fn recovered_identity(
        &self,
        id: &str,
        pid: u32,
    ) -> Result<Arc<super::memory::ProcessIdentity>> {
        if self.open.load(Ordering::SeqCst) {
            return Err(anyhow!("recovery authority is startup-only"));
        }
        self.owner_check()?;
        let entries = self.entries.lock().unwrap();
        let entry = entries
            .get(id)
            .context("recovered process identity unavailable")?;
        if entry.pid != Some(pid) {
            return Err(anyhow!("recorded and recovered VMM identities differ"));
        }
        entry
            .live
            .clone()
            .context("recovered VMM handle unavailable")
    }
    #[cfg(target_os = "linux")]
    pub(super) fn adopt(&self, id: &str, pid: u32) -> Result<Attempt> {
        if self.open.load(Ordering::SeqCst) {
            return Err(anyhow!("recovery authority is startup-only"));
        }
        self.owner_check()?;
        let mut entries = self.entries.lock().unwrap();
        let entry = entries
            .get_mut(id)
            .context("recovered launch unavailable")?;
        if entry.pid != Some(pid) || entry.live.is_none() {
            return Err(anyhow!("recovered VMM identity mismatch"));
        }
        let (done, receiver) = watch::channel(false);
        entry.done = receiver;
        // Keep the exact handle for checked settlement if adoption later fails.
        Ok(Attempt {
            done,
            spawned: true,
            #[cfg(target_os = "linux")]
            jailer: None,
            namespace: self.namespace.lock().unwrap().clone(),
        })
    }
    #[cfg(target_os = "linux")]
    pub(super) async fn settle_recovered(&self, id: &str) -> Result<()> {
        if self.open.load(Ordering::SeqCst) {
            return Err(anyhow!("recovery settlement is startup-only"));
        }
        let (live, pid) = {
            let entries = self.entries.lock().unwrap();
            let entry = entries.get(id).context("recovery epoch unavailable")?;
            (entry.live.clone(), entry.pid)
        };
        // Empty epochs were positively checked by the complete recovery barrier. They
        // cannot launch while recovery is closed, and remain registered until retirement.
        // Do not rehash the jailer twice per empty epoch before listening.
        if live.is_none() && pid.is_none() {
            return self.check_epoch(id);
        }
        self.owner_check()?;
        if let (Some(live), Some(pid)) = (live, pid) {
            let evidence = super::memory::OomEvidence::capture(id, pid);
            match live.signal_kill() {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
                Err(e) => return Err(e.into()),
            }
            tokio::time::timeout(Duration::from_secs(10), live.wait_dead())
                .await
                .context("recovered VMM death deadline")??;
            if let Some(evidence) = evidence {
                evidence.record(id);
            } else {
                tracing::warn!(
                    machine = id,
                    reason = "vmm_oom_evidence_unavailable",
                    "VMM local memory events baseline unavailable"
                );
            }
            self.owner_check()?;
            if let Some(leaf) = super::retirement::Leaf::capture(id)? {
                leaf.check(id)?;
            }
            let mut entries = self.entries.lock().unwrap();
            let entry = entries.get_mut(id).context("recovery epoch disappeared")?;
            if entry.pid != Some(pid)
                || !entry
                    .live
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, &live))
                || self.open.load(Ordering::SeqCst)
            {
                return Err(anyhow!("recovery launch epoch changed"));
            }
            *entry = Epoch::empty();
        }
        self.check(id)
    }
    pub(super) fn owner_check(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            if let Some(domain) = self.domain.lock().unwrap().as_ref() {
                domain.check()?;
            }
            if let Some(namespace) = self.namespace.lock().unwrap().as_ref() {
                namespace.check()?;
            }
            // Hashing uses positional reads. Hold the lease, not the registry mutex,
            // through the full digest check so independent retirements can overlap.
            let jailer = self.jailer.lock().unwrap().clone();
            if let Some(jailer) = jailer {
                jailer.check()?;
            }
        }
        Ok(())
    }
    /// Called only when a new original machine identity is registered, before any spawn.
    pub(super) fn new_machine(&self, id: &str) -> Result<()> {
        if !self.open.load(Ordering::SeqCst) {
            return Err(anyhow!("managed spawning is closed during recovery"));
        }
        self.owner_check()?;
        let mut entries = self.entries.lock().unwrap();
        if entries.contains_key(id) {
            return Err(anyhow!("machine launch identity already registered"));
        }
        entries.insert(id.into(), Epoch::empty());
        Ok(())
    }

    pub(super) fn begin(&self, id: &str) -> Result<Attempt> {
        if !self.open.load(Ordering::SeqCst) {
            return Err(anyhow!("managed spawning is closed during recovery"));
        }
        self.owner_check()?;
        self.settle_exited(id);
        let mut entries = self.entries.lock().unwrap();
        if !entries.get(id).is_some_and(|entry| *entry.done.borrow()) {
            return Err(anyhow!(
                "registered VMM launch epoch is unavailable or unsettled"
            ));
        }
        #[cfg(target_os = "linux")]
        let jailer = self
            .jailer
            .lock()
            .unwrap()
            .as_ref()
            .map(|jailer| jailer.lease())
            .transpose()?;
        let (done, receiver) = watch::channel(false);
        entries.insert(
            id.into(),
            Epoch {
                done: receiver,
                pid: None,
                exiting: false,
                #[cfg(target_os = "linux")]
                live: None,
            },
        );
        Ok(Attempt {
            done,
            spawned: false,
            #[cfg(target_os = "linux")]
            jailer,
            #[cfg(target_os = "linux")]
            namespace: self.namespace.lock().unwrap().clone(),
        })
    }

    pub(super) fn check(&self, id: &str) -> Result<()> {
        self.owner_check()?;
        self.check_epoch(id)
    }

    /// For a VMM the barrier found still exiting, its leaf adding up again, empty, is the
    /// proof of death.
    fn settle_exited(&self, id: &str) {
        #[cfg(target_os = "linux")]
        {
            let mut entries = self.entries.lock().unwrap();
            if let Some(entry) = entries.get_mut(id).filter(|entry| entry.exiting) {
                let gone = super::retirement::Leaf::capture(id)
                    .is_ok_and(|leaf| leaf.is_none_or(|leaf| leaf.check(id).is_ok()));
                if gone {
                    *entry = Epoch::empty();
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = id;
    }

    fn check_epoch(&self, id: &str) -> Result<()> {
        self.settle_exited(id);
        if self
            .entries
            .lock()
            .unwrap()
            .get(id)
            .is_some_and(|entry| *entry.done.borrow())
        {
            Ok(())
        } else {
            Err(anyhow!(
                "VMM death proof unavailable; retain machine for recovery"
            ))
        }
    }

    pub(super) fn forget(&self, id: &str) {
        self.entries.lock().unwrap().remove(id);
    }
}

pub(super) struct Attempt {
    done: watch::Sender<bool>,
    spawned: bool,
    #[cfg(target_os = "linux")]
    jailer: Option<super::recovery::provenance::LaunchExecutable>,
    #[cfg(target_os = "linux")]
    namespace: Option<Arc<super::recovery::namespace::Namespace>>,
}
impl Attempt {
    #[cfg(target_os = "linux")]
    pub(super) fn confirm_empty_scope(&self, id: &str) -> Result<()> {
        let namespace = self
            .namespace
            .as_ref()
            .context("launch namespace ownership unavailable")?;
        namespace.check()?;
        if let Some(leaf) = super::retirement::Leaf::capture(id)? {
            leaf.check(id)?;
        }
        namespace.check()?;
        Ok(())
    }
    /// `confirm_empty_scope` for a process already seen dead. Its zombie stays in the leaf's
    /// `cgroup.procs` until it is reaped, a moment after the exit is visible, so a single look
    /// can fail on a death that is real: wait for the leaf to empty, up to a deadline.
    #[cfg(target_os = "linux")]
    pub(super) async fn confirm_empty_scope_after_death(&self, id: &str) -> Result<()> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match self.confirm_empty_scope(id) {
                Ok(()) => return Ok(()),
                Err(error) if tokio::time::Instant::now() >= deadline => return Err(error),
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
            }
        }
    }
    #[cfg(target_os = "linux")]
    pub(super) fn jailer_program(&self, configured: &Path) -> Result<PathBuf> {
        self.jailer
            .as_ref()
            .context("approved jailer executable lease unavailable")?
            .program(configured)
            .map_err(Into::into)
    }
    pub(super) fn spawned(&mut self) {
        self.spawned = true;
    }
    pub(super) fn complete(&self) {
        self.done.send_replace(true);
    }
    pub(super) fn receiver(&self) -> watch::Receiver<bool> {
        self.done.subscribe()
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if !self.spawned {
            self.complete();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    #[test]
    fn empty_recovered_epochs_do_not_recheck_the_launch_executable() {
        let launches = Arc::new(Launches::default());
        launches
            .entries
            .lock()
            .unwrap()
            .insert("m_idle".into(), Epoch::empty());
        // A digest check takes this mutex. Empty epochs already have the barrier's
        // death proof, so settlement must not wait for launch executable validation.
        let guard = launches.jailer.lock().unwrap();
        let (send, recv) = std::sync::mpsc::channel();
        let worker = launches.clone();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let result = rt.block_on(worker.settle_recovered("m_idle"));
            send.send(result.is_ok()).unwrap();
        });
        let result = recv.recv_timeout(Duration::from_secs(2));
        drop(guard);
        thread.join().unwrap();
        assert!(result.unwrap());
        // Neither a missing epoch nor a new launch receives authority from this path.
        assert!(launches.check_epoch("m_missing").is_err());
        assert!(launches.new_machine("m_idle").is_err());
        launches.open.store(true, Ordering::SeqCst);
        assert!(launches.new_machine("m_idle").is_err());
    }
    #[test]
    fn production_factory_is_closed_until_a_recovery_authority_is_installed() {
        let launches = Launches::default();
        assert!(launches.new_machine("m_owned").is_err());
        assert!(launches.begin("m_owned").is_err());
        assert!(launches.open().is_err());
        assert!(launches.check("m_owned").is_err());
    }
    #[test]
    fn a_settled_orphan_reserves_its_name_until_retirement_finishes() {
        let launches = Launches::testing();
        launches.new_machine("m_orphan").unwrap();
        launches.check("m_orphan").unwrap();
        // Empty/dead is not permission for a new record to claim a queued orphan.
        assert!(launches.new_machine("m_orphan").is_err());
        launches.forget("m_orphan");
        launches.new_machine("m_orphan").unwrap();
        let attempt = launches.begin("m_orphan").unwrap();
        assert!(launches.check("m_orphan").is_err());
        drop(attempt);
    }
    #[test]
    fn unresolved_launches_survive_drop_and_cannot_be_replaced() {
        let launches = Launches::testing();
        launches.new_machine("m_owned").unwrap();
        launches.check("m_owned").unwrap();
        let mut attempt = launches.begin("m_owned").unwrap();
        attempt.spawned();
        drop(attempt);
        assert!(launches.check("m_owned").is_err());
        assert!(launches.begin("m_owned").is_err());
        assert!(launches.new_machine("m_owned").is_err());
        assert!(launches.check("m_recovered").is_err());
    }
    #[test]
    fn never_spawned_and_positive_completion_are_distinct() {
        let launches = Launches::testing();
        assert!(launches.begin("m_recovered").is_err());
        launches.new_machine("m_owned").unwrap();
        drop(launches.begin("m_owned").unwrap());
        launches.check("m_owned").unwrap();
        let mut attempt = launches.begin("m_owned").unwrap();
        attempt.spawned();
        assert!(launches.check("m_owned").is_err());
        attempt.complete();
        launches.check("m_owned").unwrap();
    }
}

#[cfg(test)]
mod epoch_tests {
    use super::*;
    #[test]
    fn old_receipt_cannot_settle_a_new_incarnation() {
        let launches = Launches::testing();
        launches.new_machine("m_owned").unwrap();
        let mut old = launches.begin("m_owned").unwrap();
        old.spawned();
        old.complete();
        let mut next = launches.begin("m_owned").unwrap();
        next.spawned();
        old.complete();
        drop(old);
        assert!(launches.check("m_owned").is_err());
        next.complete();
        launches.check("m_owned").unwrap();
    }
}
