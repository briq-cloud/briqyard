use super::*;
use crate::profile::suspend_cut;

/// A resume takes milliseconds. The VMM's API has no deadline of its own, and the recovery of
/// every other machine waits behind this one.
const RESUME_WAIT: Duration = Duration::from_secs(30);

impl Manager {
    pub(super) fn can_resuspend(&self, record: &Record, vm: &fc::Vm) -> bool {
        self.inner.cfg.resuspend_diff
            && record.resuspend_scope()
            && !record.suspended
            && self.jail_for(record).is_some()
            && record.pid == vm.pid
            && record.boot_incarnation.is_some()
            && record.boot_incarnation == vm.incarnation
            && vm.has_diff_epoch()
    }

    fn suspended_paths(&self, record: &Record) -> [PathBuf; 2] {
        let dir = self.inner.cfg.run_dir().join(&record.id);
        let jail = self.jail_for(record);
        fc::snapshot_files(&dir, jail.as_ref().map(|j| j.base.as_path()), &record.id)
    }

    pub(super) fn confirm_suspend_record(&self, e: &Entry) -> Result<()> {
        if e.resuspend_unsynced.load(Relaxed) {
            self.inner.store.sync_dir("machines")?;
            e.resuspend_unsynced.store(false, Relaxed);
        }
        Ok(())
    }

    pub(super) fn commit_resuspend(
        &self,
        e: &Entry,
        synced: bool,
        identity: Option<fc::BootIdentity>,
    ) -> Result<()> {
        let removed = e.removed.lock().unwrap();
        anyhow::ensure!(!*removed, "suspend record was removed");
        let mut record = e.rec.lock().unwrap();
        anyhow::ensure!(
            record.state == state::STOPPING
                && record.resuspend_intent.is_some()
                && !record.suspended,
            "suspend intent was not held"
        );
        let [state, _] = self.suspended_paths(&record);
        std::fs::File::open(state.parent().context("suspend pair directory")?)?
            .sync_all()
            .context("sync suspend pair directory")?;
        let mut next = record.clone();
        next.suspended = true;
        next.suspend_synced = synced;
        next.boot_identity = identity;
        next.updated_at = Utc::now();
        self.inner
            .store
            .put_durable_published("machines", &next.id, &next, || {
                *record = next.clone();
                e.resuspend_unsynced.store(true, Relaxed);
                suspend_cut(&next.id, "record_renamed");
            })?;
        e.resuspend_unsynced.store(false, Relaxed);
        Ok(())
    }

    async fn discard_uncommitted_suspend(&self, record: &Record) -> Result<()> {
        anyhow::ensure!(!record.suspended, "cannot discard a committed suspend");
        let paths = self.suspended_paths(record);
        // A daemon that died while writing a Diff never dropped its scratch copy.
        let scratch = paths[1].with_file_name(fc::DIFF_SCRATCH);
        match tokio::fs::remove_dir_all(&scratch).await {
            Ok(()) => (),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => (),
            Err(err) => return Err(err).with_context(|| format!("discard {}", scratch.display())),
        }
        for path in paths {
            match tokio::fs::remove_file(&path).await {
                Ok(()) => (),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => (),
                Err(err) => return Err(err).with_context(|| format!("discard {}", path.display())),
            }
        }
        Ok(())
    }

    /// Undoes a suspend before its record commits. A guest that cannot run on is ended, as
    /// after any failed stop, and the watcher settles it.
    pub(super) async fn abort_resuspend(&self, e: &Arc<Entry>, vm: &fc::Vm) -> Result<()> {
        if let Err(error) = self.revert_resuspend(e, vm).await {
            if let Err(err) = self.inner.vmm.kill_checked(vm) {
                tracing::warn!(machine = e.snapshot().id, err = %err, "end unresumable guest");
            }
            return Err(error);
        }
        self.record_resumed(e)
    }

    async fn revert_resuspend(&self, e: &Entry, vm: &fc::Vm) -> Result<()> {
        self.discard_uncommitted_suspend(&e.snapshot()).await?;
        tokio::time::timeout(RESUME_WAIT, self.inner.vmm.resume_assigned(vm))
            .await
            .context("the VMM did not answer the resume")?
    }

    fn record_resumed(&self, e: &Entry) -> Result<()> {
        *e.stop_req.lock().unwrap() = None;
        *e.stop_deadline.lock().unwrap() = None;
        e.set_state(state::RUNNING, |r| {
            r.resuspend_intent = None;
            Some(Ev::warning(
                reason::ADOPTED,
                "suspend interrupted; original guest resumed",
            ))
        });
        self.save_execution_publication(e)
    }

    /// A suspend the previous daemon did not finish. Before the record says `suspended` the
    /// original guest runs on; after it, or once its process is gone, the stop settles. A
    /// guest that cannot be resumed ends alone, as one a start cannot adopt does.
    pub(super) async fn recover_resuspend(&self, e: &Arc<Entry>, ready: bool) -> Result<bool> {
        let record = e.snapshot();
        let mut why = record
            .resuspend_intent
            .clone()
            .context("suspend intent missing")?;
        self.inner.store.sync_dir("machines")?;
        let gone = self.inner.vmm.launch_settlement(&record.id) == fc::LaunchSettlement::Settled;
        if !record.suspended && !gone {
            match self.resume_interrupted(e, &record).await {
                Ok(vm) => {
                    self.record_resumed(e)?;
                    self.finish_adoption(e, vm, ready).await?;
                    return Ok(true);
                }
                Err(err) => {
                    tracing::warn!(
                        machine = record.id,
                        err = %format!("{err:#}"),
                        "interrupted suspend: guest not resumable, ended"
                    );
                    why = stop::HOST.into();
                }
            }
        }
        self.inner.vmm.recover_stopped(&record.id).await?;
        if let Some(origin) = e.rec.lock().unwrap().clone_origin.as_mut() {
            origin.mapping_exited = true;
        }
        let _ = self.unplug(&record.id, &record.ip).await;
        if !record.suspended {
            self.discard_uncommitted_suspend(&record).await?;
        }
        self.settle_stopped_record(e, &why)?;
        Ok(false)
    }

    async fn resume_interrupted(&self, e: &Entry, record: &Record) -> Result<fc::Vm> {
        let jail = self
            .jail_for(record)
            .context("interrupted suspend jail missing")?;
        let saved = record
            .boot_incarnation
            .as_ref()
            .filter(|saved| saved.pid == record.pid && saved.pid != 0)
            .context("interrupted suspend incarnation missing")?;
        let dir = self.inner.cfg.run_dir().join(&record.id);
        let vm = self
            .inner
            .vmm
            .adopt_suspending(&record.id, &dir, &jail, saved, e.disk_io.clone())
            .await?;
        self.revert_resuspend(e, &vm).await?;
        Ok(vm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::tests::harness;

    #[tokio::test]
    async fn resuspend_save_failure_distinguishes_before_and_after_record_rename() {
        let h = harness("10.64.0.0/22", 4096).await;
        let e = h.add("m_suspend", state::STOPPING, 256);
        e.rec.lock().unwrap().resuspend_intent = Some(stop::USER.into());
        let store = &h.m.inner.store;
        h.m.save_execution_publication(&e).unwrap();
        let paths = h.m.suspended_paths(&e.snapshot());
        std::fs::create_dir_all(paths[0].parent().unwrap()).unwrap();
        for path in paths {
            std::fs::write(path, b"candidate").unwrap();
        }
        let temp = store.dir("machines").join("m_suspend.json.tmp");
        std::fs::create_dir(&temp).unwrap();
        h.m.commit_resuspend(&e, true, None).unwrap_err();
        assert!(!e.snapshot().suspended);
        assert!(!e.resuspend_unsynced.load(Relaxed));
        assert!(
            !store
                .get::<Record>("machines", "m_suspend")
                .unwrap()
                .unwrap()
                .suspended
        );
        std::fs::remove_dir(temp).unwrap();

        store.fail_next_sync.store(true, Relaxed);
        h.m.commit_resuspend(&e, true, None).unwrap_err();
        assert!(e.snapshot().suspended);
        assert!(e.resuspend_unsynced.load(Relaxed));
        assert!(
            store
                .get::<Record>("machines", "m_suspend")
                .unwrap()
                .unwrap()
                .suspended
        );
        h.m.confirm_suspend_record(&e).unwrap();
        assert!(!e.resuspend_unsynced.load(Relaxed));
        h.m.settle_stopped_record(&e, stop::USER).unwrap();
        let record = store
            .get::<serde_json::Value>("machines", "m_suspend")
            .unwrap()
            .unwrap();
        assert_eq!(record["suspended"], true);
        assert_eq!(record["state"], state::STOPPED);
        assert!(record.get("resuspend_intent").is_none());
    }
}
