//! Writing a machine's record and its use down, closing the manager and handing machines over to the next daemon.

use super::*;

impl Manager {
    /// Writes the record: something about the machine changed.
    pub(super) fn save(&self, e: &Entry) -> Result<()> {
        self.put_record(e, |r| {
            r.updated_at = Utc::now();
            e.unsaved_use.store(false, Relaxed);
            true
        })
    }

    /// Publication tickets retire only after the record's rename is crash durable.
    pub(super) fn save_execution_publication(&self, e: &Entry) -> Result<()> {
        self.save(e)?;
        self.inner.store.sync_dir("machines")
    }

    /// A gateway's put generation, on disk before it is the record's (ADR 0180).
    pub(super) fn save_gateway_generation(&self, e: &Entry, generation: u64) -> Result<()> {
        self.save_first(e, |next| {
            next.gateway_generation = generation;
            Ok(())
        })
    }

    /// An edit on disk before it is the record's: the record as it would be is written, and
    /// replaces the one in memory only once it is, under the locks of every other writer of the
    /// record. A write that fails leaves the record as it was.
    pub(super) fn save_first(
        &self,
        e: &Entry,
        edit: impl FnOnce(&mut Record) -> Result<()>,
    ) -> Result<()> {
        let removed = e.removed.lock().unwrap();
        if *removed {
            return Ok(());
        }
        self.sync_stopped_update(e)?;
        {
            let mut r = e.rec.lock().unwrap();
            let mut next = r.clone();
            edit(&mut next)?;
            next.updated_at = Utc::now();
            self.inner.store.put("machines", &next.id, &next)?;
            *r = next;
        }
        e.unsaved_use.store(false, Relaxed);
        self.inner.store.sync_dir("machines")
    }

    /// Every write of a machine's record: the record as `edit` leaves it (nothing when it says
    /// false), unless the machine is out of the manager. Checked and written under `removed`'s
    /// lock, which [`Self::forget`] holds to delete the record: a write from a task that took
    /// the entry before a destroy (a request waiting on its lock, a backup, the exit watcher)
    /// lands before the deletion or not at all, and never brings the record back.
    fn put_record(&self, e: &Entry, edit: impl FnOnce(&mut Record) -> bool) -> Result<()> {
        let removed = e.removed.lock().unwrap();
        if *removed {
            return Ok(());
        }
        self.sync_stopped_update(e)?;
        let rec = {
            let mut r = e.rec.lock().unwrap();
            if !edit(&mut r) {
                return Ok(());
            }
            r.clone()
        };
        self.inner.store.put("machines", &rec.id, &rec)
    }

    /// [`Self::save`] of an edit whose result must be on disk before anyone reads it (a
    /// version no line carries, ADR 0047): `edit` runs under the record's lock and the record
    /// is written before that lock is released, all under `removed`'s lock as in
    /// [`Self::put_record`]. Nothing when the record is gone or `edit` says false.
    pub(super) fn save_edit(
        &self,
        e: &Entry,
        edit: impl FnOnce(&mut Record) -> bool,
    ) -> Result<()> {
        let removed = e.removed.lock().unwrap();
        if *removed {
            return Ok(());
        }
        self.sync_stopped_update(e)?;
        let mut r = e.rec.lock().unwrap();
        if !edit(&mut r) {
            return Ok(());
        }
        r.updated_at = Utc::now();
        e.unsaved_use.store(false, Relaxed);
        self.inner.store.put("machines", &r.id, &*r)
    }

    /// Under `removed`, finish the already-renamed acceptance before another writer
    /// captures or edits a record. Never rewrite possibly newer memory to repair sync.
    fn sync_stopped_update(&self, e: &Entry) -> Result<()> {
        self.confirm_suspend_record(e)?;
        if e.stopped_update_unsynced.load(Relaxed) {
            self.inner.store.sync_dir("machines")?;
            e.stopped_update_unsynced.store(false, Relaxed);
        }
        Ok(())
    }

    /// Lifecycle checks must finish uncertain acceptance before making further effects.
    pub(super) fn settle_stopped_update(&self, e: &Entry) -> Result<()> {
        if !e.stopped_update_unsynced.load(Relaxed) {
            return Ok(());
        }
        let removed = e.removed.lock().unwrap();
        anyhow::ensure!(!*removed, "machine removed during stopped acceptance");
        self.sync_stopped_update(e)
    }

    /// Deletes the record for good, under the lock every write of it checks.
    pub(super) fn forget(&self, e: &Entry) -> Result<()> {
        let mut removed = e.removed.lock().unwrap();
        let record = e.snapshot();
        if record.launch_identity.is_some() {
            // The record unlink must survive a crash before its source hold is released.
            self.inner.store.delete_durable("machines", &record.id)?;
        } else {
            self.inner.store.delete("machines", &record.id)?;
        }
        *removed = true;
        Ok(())
    }

    /// Writes a record whose last use moved since it was last written, as it is: nothing
    /// about the machine changed, so `updated_at` stays. Under the machine's lock, and only
    /// while the manager still holds the machine: a destroy removes it under that lock, so a
    /// late write never brings a destroyed record back. A machine in a transition is skipped;
    /// the transition writes the record itself.
    pub(super) fn flush_use(&self, e: &Arc<Entry>) -> Result<()> {
        let Ok(_turn) = e.lock.try_lock() else {
            return Ok(());
        };
        self.write_use(e)
    }

    /// [`Self::flush_use`]'s write, for a caller that holds the machine's lock.
    fn write_use(&self, e: &Arc<Entry>) -> Result<()> {
        if !self.holds(e) {
            return Ok(());
        }
        self.put_record(e, |_| e.unsaved_use.swap(false, Relaxed))
    }

    /// Whether the manager still holds this entry: a destroy removes it under its lock.
    pub(super) fn holds(&self, e: &Entry) -> bool {
        let id = e.snapshot().id;
        self.inner
            .machines
            .lock()
            .unwrap()
            .get(&id)
            .is_some_and(|m| std::ptr::eq(m.as_ref(), e))
    }

    /// Preservation is deliberately weaker than ownership: incomplete or unreadable
    /// assignment authority must never become permission to suspend an original VMM.
    fn preserve_assignment_on_close(&self, record: &Record) -> bool {
        if record.launch_identity.is_some()
            || self
                .inner
                .launch_holds
                .lock()
                .unwrap()
                .contains_key(&record.id)
        {
            return true;
        }
        match self.destination_assignment_owns(&record.id) {
            Ok(assigned) => assigned,
            Err(error) => {
                tracing::warn!(machine = record.id, err = %error,
                    "assignment authority unconfirmed; process and reservations preserved");
                true
            }
        }
    }

    /// Suspends every ordinary running machine (a stop when Firecracker refuses): the daemon is going
    /// down, the host perhaps with it (a reboot). Stopped by the host, not idle: the next
    /// daemon starts each one again (ADR 0027), resumed when nothing under it changed. Each
    /// machine takes its own turn, so one held by a long operation delays only itself. Then
    /// what the next daemon goes on from is written, and the machines left running are said.
    pub async fn close(&self) {
        self.close_backup_admission();
        self.drain_backups().await;
        let entries: Vec<Arc<Entry>> = self
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        let tasks: Vec<_> = entries
            .into_iter()
            .map(|e| {
                let m = self.clone();
                tokio::spawn(async move { m.close_machine(e).await })
            })
            .collect();
        let mut preserved = Vec::new();
        for t in tasks {
            preserved.extend(t.await.ok().flatten());
        }
        self.write_down().await;
        self.report_left_running();
    }

    /// One machine's part of [`Self::close`]: the turn it keeps when its process is
    /// preserved, none otherwise.
    async fn close_machine(&self, e: Arc<Entry>) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        let turn = e.settled_lock().await;
        let record = e.snapshot();
        let verified_assigned = self.assigned_lifecycle(&record)
            && self.assignment_publication_allowed(&record, e.identity_trusted.load(Relaxed));
        if self.preserve_assignment_on_close(&record) && !verified_assigned {
            // No stop, suspend, reconciliation or readiness interpretation. Keep
            // transitions fenced until the last usage write has finished.
            if e.unsaved_use.load(Relaxed) {
                if let Err(err) = self.write_use(&e) {
                    tracing::warn!(machine = record.id, err = %err, "last use not written");
                }
            }
            self.left_at_close(&record.id, "assignment or launch identity preserved");
            return Some(turn);
        }
        // Already paused, durably owned slots survive a same-version restart. New
        // claims/refills are closed and drained by the existing owned scope gate.
        if warm::ready_slot(&record)
            && record
                .warm_slot
                .as_ref()
                .is_some_and(|s| s.claimed.is_none())
        {
            return None;
        }
        drop(turn);
        if record.state == state::RUNNING || record.state == state::STARTING {
            if let Err(err) = self
                .stop_entry(&e, stop::HOST, Duration::from_secs(10), true, None)
                .await
            {
                tracing::warn!(machine = record.id, err = %err, "stop on shutdown");
                self.left_at_close(&record.id, &format!("stop refused: {err}"));
            }
        }
        None
    }

    fn left_at_close(&self, id: &str, why: &str) {
        self.inner
            .left_at_close
            .lock()
            .unwrap()
            .insert(id.into(), why.into());
    }

    /// Says, in one log line and one `host_stopped` event, which machines are still running
    /// (or stopping) and why: what the daemon's stop could not or would not end. Called when
    /// [`Self::close`] is done and when the shutdown's cap cut it short, and nothing when no
    /// machine is left.
    pub fn report_left_running(&self) {
        let reasons = self.inner.left_at_close.lock().unwrap().clone();
        let mut left: Vec<(String, String)> = self
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .map(|e| e.snapshot())
            .filter(|r| {
                matches!(
                    r.state.as_str(),
                    state::RUNNING | state::STARTING | state::STOPPING
                ) && !warm::ready_slot(r)
            })
            .map(|r| {
                let why = reasons
                    .get(&r.id)
                    .cloned()
                    .unwrap_or_else(|| match r.state.as_str() {
                        state::STOPPING => "its stop had not settled".into(),
                        _ => "not reached before the shutdown ended".into(),
                    });
                (r.id, why)
            })
            .collect();
        if left.is_empty() {
            return;
        }
        left.sort();
        let machines: Vec<serde_json::Value> = left
            .iter()
            .map(|(id, why)| json!({ "id": id, "reason": why }))
            .collect();
        tracing::warn!(
            count = machines.len(),
            machines = %serde_json::Value::from(machines.clone()),
            "machines left running at shutdown"
        );
        self.inner.events.emit(
            Ev::warning(
                reason::HOST_STOPPED,
                format!(
                    "daemon stopped with {} machines left running",
                    machines.len()
                ),
            )
            .data(json!({ "machines": machines })),
        );
    }

    /// Leaves every machine as it is for the next daemon to adopt (ADR 0027: an upgrade).
    /// Takes each machine's lock first, once a stop under way has settled, the namespaces'
    /// machines before the gateways (a start holds its machine's, then its gateway's): a
    /// transition under way ends before, and none begins while the caller holds what this
    /// answers, until the process ends. Then the last
    /// uses the records lack and the usage up to now are written, and nothing else.
    pub async fn hand_over(&self) -> Vec<tokio::sync::OwnedMutexGuard<()>> {
        self.close_backup_admission();
        self.drain_backups().await;
        let mut entries: Vec<Arc<Entry>> = self
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        entries.sort_by_key(|e| e.rec.lock().unwrap().is_gateway());
        let mut held = Vec::with_capacity(entries.len());
        for e in &entries {
            held.push(e.settled_lock().await);
        }
        let running = self.usage().1;
        tracing::info!(running, "handing the machines over to the next daemon");
        self.write_handed_ready(&entries);
        for e in entries.iter().filter(|e| e.unsaved_use.load(Relaxed)) {
            if let Err(err) = self.write_use(e) {
                tracing::warn!(machine = e.snapshot().id, err = %err, "last use not written");
            }
        }
        self.write_usage().await;
        held
    }

    /// Where a hand-over leaves the machines that were ready, for the next daemon's adoption.
    fn handed_ready_path(&self) -> PathBuf {
        self.inner.cfg.run_dir().join("handed-over-ready")
    }

    /// Readiness crosses a hand-over (ADR 0051), as the kubelet keeps it across its restart
    /// (KEP-4781): the machines running and ready now. Their probes start over in the next
    /// daemon, and a machine not ready until its first probe passed would hold the ingress for
    /// up to a probe period. Only a hand-over writes it, so a crash never carries a stale one.
    fn write_handed_ready(&self, entries: &[Arc<Entry>]) {
        let ready: Vec<String> = entries
            .iter()
            .filter(|e| {
                let record = e.snapshot();
                !self.preserve_assignment_on_close(&record)
                    && record.state == state::RUNNING
                    && e.probe.lock().unwrap().ready
            })
            .map(|e| e.snapshot().id)
            .collect();
        let path = self.handed_ready_path();
        let written = std::fs::create_dir_all(self.inner.cfg.run_dir())
            .and_then(|()| std::fs::write(&path, ready.join("\n")));
        if let Err(err) = written {
            tracing::warn!(err = %err, "the machines ready at the hand-over not written");
        }
    }

    /// The machines the last hand-over left ready, read once: the file goes with the read.
    pub(super) fn take_handed_ready(&self) -> std::collections::HashSet<String> {
        let path = self.handed_ready_path();
        let read = std::fs::read_to_string(&path).unwrap_or_default();
        let _ = std::fs::remove_file(&path);
        read.lines().map(str::to_string).collect()
    }

    /// What the next daemon goes on from: the last uses not on the records yet, and the
    /// usage measured up to now.
    async fn write_down(&self) {
        let used: Vec<Arc<Entry>> = self
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .filter(|e| e.unsaved_use.load(Relaxed))
            .cloned()
            .collect();
        for e in used {
            if let Err(err) = self.flush_use(&e) {
                tracing::warn!(machine = e.snapshot().id, err = %err, "last use not written");
            }
        }
        self.write_usage().await;
    }

    /// The usage measured up to now, written.
    pub async fn write_usage(&self) {
        let now = Utc::now();
        self.measure(now).await;
        if let Err(err) = self
            .inner
            .usage
            .lock()
            .unwrap()
            .write(&self.inner.store, now)
        {
            tracing::warn!(err = %err, "usage not written");
        }
    }
}
