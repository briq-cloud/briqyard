use super::start_admission::quiet_stopped_record;
use super::*;
use briqyard_api::move_writer::{DestinationBoot, DestinationBootOutcome, Intent};

const TARGET_BOOTS: &str = "stopped-move-target-boots";
const FIRST_BOOT: &str = "stopped_move_boot_v1";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BootJournal {
    intent: Intent,
    before: u64,
    attempted: bool,
    reply: Option<DestinationBoot>,
}

impl Manager {
    pub(in crate::machine) fn record_stopped_move_boot(
        &self,
        entry: &Entry,
        intent: &Intent,
    ) -> Result<(), MError> {
        let reply = DestinationBoot {
            intent: intent.clone(),
            outcome: DestinationBootOutcome::RelocatedColdBoot,
            machine: self.view(entry),
        };
        let value = serde_json::to_value(reply).map_err(anyhow::Error::from)?;
        let record = {
            let mut record = entry.rec.lock().unwrap();
            record.rest.insert(FIRST_BOOT.into(), value);
            record.clone()
        };
        self.inner
            .store
            .put_durable("machines", &record.id, &record)?;
        Ok(())
    }

    pub(in crate::machine) fn check_first_move_boot(&self, entry: &Entry) -> Result<(), MError> {
        let id = entry.rec.lock().unwrap().id.clone();
        let published = self
            .inner
            .stopped_moves
            .lock()
            .unwrap()
            .records
            .get(&id)
            .filter(|move_rec| move_rec.phase == HostPhase::TargetPublished)
            .cloned();
        if let Some(published) = published {
            if let Some(journal) = self.inner.store.get::<BootJournal>(TARGET_BOOTS, &id)? {
                if journal.intent.identity != published.identity || journal.reply.is_none() {
                    return Err(MError::MoveUnresolved);
                }
                self.inner.store.sync_dir(TARGET_BOOTS)?;
            }
        }
        Ok(())
    }

    pub(super) fn prepare_stopped_move_boot(
        &self,
        intent: &Intent,
        record: &Record,
    ) -> Result<(), MError> {
        let store = &self.inner.store;
        if let Some(journal) = store.get::<BootJournal>(TARGET_BOOTS, &record.id)? {
            if journal.intent != *intent || journal.before != record.version || journal.attempted {
                return Err(MError::MoveUnresolved);
            }
            store.sync_dir(TARGET_BOOTS)?;
        } else {
            store.put_durable(
                TARGET_BOOTS,
                &record.id,
                &BootJournal {
                    intent: intent.clone(),
                    before: record.version,
                    attempted: false,
                    reply: None,
                },
            )?;
        }
        Ok(())
    }

    pub async fn boot_stopped_move_destination(
        &self,
        intent: Intent,
    ) -> Result<DestinationBoot, MError> {
        if !intent.valid()
            || intent.target.daemon != self.inner.host_id
            || !self.stopped_move_writer_armed()?
            || self.recovery_fault().is_some()
        {
            return Err(MError::MoveUnresolved);
        }
        let turn = self.stopped_move_turn(&intent.identity.machine)?;
        let manager = self.clone();
        tokio::spawn(async move {
            let _turn = turn;
            manager.boot_stopped_move_once(intent).await
        })
        .await
        .map_err(anyhow::Error::from)?
    }

    pub(super) fn move_boot_reservation_pending(&self, stage: &HostMove) -> Result<bool> {
        let journal = self
            .inner
            .store
            .get::<BootJournal>(TARGET_BOOTS, &stage.identity.machine)?;
        match journal {
            None => Ok(false),
            Some(journal) => {
                anyhow::ensure!(
                    journal.intent.identity == stage.identity
                        && journal.intent.target.daemon == stage.daemon,
                    "stopped-move boot does not match target custody"
                );
                Ok(!journal.attempted)
            }
        }
    }

    async fn boot_stopped_move_once(&self, intent: Intent) -> Result<DestinationBoot, MError> {
        let store = &self.inner.store;
        let id = &intent.identity.machine;
        let published = store
            .get::<HostMove>(RECORDS, id)?
            .ok_or(MError::MoveUnresolved)?;
        let mut journal = store
            .get::<BootJournal>(TARGET_BOOTS, id)?
            .ok_or(MError::MoveUnresolved)?;
        if published.phase != HostPhase::TargetPublished
            || published.identity != intent.identity
            || published.daemon != intent.target.daemon
            || journal.intent != intent
        {
            return Err(MError::MoveUnresolved);
        }
        store.sync_dir(RECORDS)?;
        if let Some(reply) = journal.reply {
            store.sync_dir(TARGET_BOOTS)?;
            if !journal.attempted || reply.intent != intent {
                return Err(MError::MoveUnresolved);
            }
            return Ok(reply);
        }
        let entry = self.own_entry(id)?;
        let _turns = entry.lock_once_stopped(false).await;
        self.check_move_custody(&entry)?;
        let before = entry.snapshot();
        if journal.attempted {
            if let Some(reply) = self.read_stopped_move_boot(&intent)? {
                return self.finish_stopped_move_boot(journal, reply);
            }
            if before.state == state::RUNNING && before.pid != 0 && before.started_at.is_some() {
                self.record_stopped_move_boot(&entry, &intent)?;
                let reply = self
                    .read_stopped_move_boot(&intent)?
                    .ok_or(MError::MoveUnresolved)?;
                return self.finish_stopped_move_boot(journal, reply);
            }
            if !self.proven_stopped_after_move_boot(&before) || before.version < journal.before {
                return Err(MError::MoveUnresolved);
            }
            let stopped = {
                let mut record = entry.rec.lock().unwrap();
                record.restarting_at = None;
                if let Some(exit) = &mut record.exit {
                    exit.restarting = false;
                }
                record.clone()
            };
            store.put_durable("machines", id, &stopped)?;
            let reply = self.failed_move_boot(intent, &entry);
            return self.finish_stopped_move_boot(journal, reply);
        }
        if !quiet_stopped_record(&before)
            || before.suspended
            || before.started_at.is_some()
            || before.version != journal.before
            || before.namespace != intent.identity.namespace
        {
            return Err(MError::MoveUnresolved);
        }
        journal.attempted = true;
        store.put_durable(TARGET_BOOTS, id, &journal)?;
        let started = self
            .start_entry_inner(&entry, true, false, Some(&intent))
            .await;
        if let Some(reply) = self.read_stopped_move_boot(&intent)? {
            return self.finish_stopped_move_boot(journal, reply);
        }
        let current = entry.snapshot();
        if started.is_ok() || !self.proven_stopped_after_move_boot(&current) {
            return Err(MError::MoveUnresolved);
        }
        store.put_durable("machines", id, &current)?;
        let reply = self.failed_move_boot(intent, &entry);
        self.finish_stopped_move_boot(journal, reply)
    }

    fn failed_move_boot(&self, intent: Intent, entry: &Entry) -> DestinationBoot {
        let mut machine = self.view(entry);
        machine.started_at = None;
        machine.suspended = false;
        DestinationBoot {
            intent,
            outcome: DestinationBootOutcome::RelocatedBootFailed,
            machine,
        }
    }

    fn read_stopped_move_boot(&self, intent: &Intent) -> Result<Option<DestinationBoot>, MError> {
        let store = &self.inner.store;
        let id = &intent.identity.machine;
        let durable: Record = store.get("machines", id)?.ok_or(MError::MoveUnresolved)?;
        let Some(value) = durable.rest.get(FIRST_BOOT) else {
            return Ok(None);
        };
        let reply: DestinationBoot =
            serde_json::from_value(value.clone()).map_err(anyhow::Error::from)?;
        if reply.intent != *intent
            || reply.outcome != DestinationBootOutcome::RelocatedColdBoot
            || reply.machine.id != *id
            || reply.machine.namespace != intent.identity.namespace
            || reply.machine.state != state::RUNNING
            || reply.machine.started_at.is_none()
            || reply.machine.suspended
        {
            return Err(MError::MoveUnresolved);
        }
        store.sync_dir("machines")?;
        Ok(Some(reply))
    }

    fn proven_stopped_after_move_boot(&self, r: &Record) -> bool {
        r.pid == 0
            && matches!(r.state.as_str(), state::STOPPED | state::ERROR)
            && self.inner.vmm.launch_settlement(&r.id) == fc::LaunchSettlement::Settled
    }

    fn finish_stopped_move_boot(
        &self,
        mut journal: BootJournal,
        reply: DestinationBoot,
    ) -> Result<DestinationBoot, MError> {
        let id = &reply.machine.id;
        journal.reply = Some(reply.clone());
        self.inner.store.put_durable(TARGET_BOOTS, id, &journal)?;
        self.inner.stopped_move_compute.lock().unwrap().remove(id);
        Ok(reply)
    }
}
