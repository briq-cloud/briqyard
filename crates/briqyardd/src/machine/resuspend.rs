use super::*;
use crate::profile::suspend_cut;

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
        for path in self.suspended_paths(record) {
            match tokio::fs::remove_file(&path).await {
                Ok(()) => (),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => (),
                Err(err) => return Err(err).with_context(|| format!("discard {}", path.display())),
            }
        }
        Ok(())
    }

    pub(super) async fn abort_resuspend(&self, e: &Arc<Entry>, vm: &fc::Vm) -> Result<()> {
        self.discard_uncommitted_suspend(&e.snapshot()).await?;
        self.inner.vmm.resume_assigned(vm).await?;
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

    pub(super) async fn recover_resuspend(&self, e: &Arc<Entry>, ready: bool) -> Result<bool> {
        let record = e.snapshot();
        let why = record
            .resuspend_intent
            .as_deref()
            .context("suspend intent missing")?;
        anyhow::ensure!(
            record.resuspend_scope() && record.state == state::STOPPING,
            "invalid interrupted suspend scope"
        );
        let jail = self
            .jail_for(&record)
            .context("interrupted suspend jail missing")?;
        let saved = record
            .boot_incarnation
            .as_ref()
            .filter(|saved| saved.pid == record.pid && saved.pid != 0)
            .context("interrupted suspend incarnation missing")?;
        self.inner.store.sync_dir("machines")?;
        let gone = self.inner.vmm.launch_settlement(&record.id) == fc::LaunchSettlement::Settled;
        if record.suspended || gone {
            anyhow::ensure!(
                gone || self
                    .inner
                    .vmm
                    .verify_process(&record.id, saved, jail.uid, jail.gid),
                "interrupted suspend exit ownership is unconfirmed"
            );
            self.inner.vmm.recover_stopped(&record.id).await?;
            self.unplug(&record.id, &record.ip).await?;
            if !record.suspended {
                self.discard_uncommitted_suspend(&record).await?;
                tracing::warn!(
                    machine = record.id,
                    "guest already exited before suspend commit"
                );
            }
            self.settle_stopped_record(e, why)?;
            return Ok(false);
        }
        let dir = self.inner.cfg.run_dir().join(&record.id);
        let vm = self
            .inner
            .vmm
            .adopt_suspending(&record.id, &dir, &jail, saved, e.disk_io.clone())
            .await?;
        self.abort_resuspend(e, &vm).await?;
        self.finish_adoption(e, vm, ready).await?;
        Ok(true)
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
