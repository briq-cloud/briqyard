use super::*;
use crate::machine::views::ReserveError;

#[derive(Debug)]
pub struct StoppedMoveStartRefusal {
    pub version: u64,
    pub cause: MError,
}

impl Manager {
    pub fn stopped_move_start_refusal(
        &self,
        id: &str,
        version: u64,
    ) -> Result<Option<StoppedMoveStartRefusal>, MError> {
        let Ok(_namespace_turn) = self.inner.namespace_lifecycle.try_write() else {
            return Ok(None);
        };
        let e = self.own_entry(id)?;
        let Ok(_backup_turn) = e.backup_turn.try_lock() else {
            return Ok(None);
        };
        let Ok(_entry_turn) = e.lock.try_lock() else {
            return Ok(None);
        };
        let r = e.snapshot();
        if r.version != version {
            return Err(MError::Moved(Box::new(self.view(&e))));
        }
        self.check_move_machine(id)?;
        self.check_move_namespace(&r.namespace)?;
        if !self.quiet_stopped_move_source(&e, &r)
            || self
                .inner
                .stopped_moves
                .lock()
                .unwrap()
                .records
                .contains_key(id)
        {
            return Ok(None);
        }
        let Some(namespace) = self.namespace_of(&r.namespace) else {
            return Ok(None);
        };
        if namespace.rec.quota != api::Quota::default()
            || namespace.rec.subnet_index != r.subnet_index
        {
            return Ok(None);
        }

        if self
            .inner
            .execution_fence
            .lock()
            .unwrap()
            .ensure_never_tracked(&r.namespace)
            .is_err()
        {
            return Ok(None);
        }
        self.check_host_size(&r.size)?;
        let machines = self.inner.machines.lock().unwrap();
        if !machines
            .get(id)
            .is_some_and(|current| Arc::ptr_eq(current, &e))
        {
            return Err(MError::NotFound);
        }
        if machines
            .iter()
            .any(|(other, entry)| other != id && entry.rec.lock().unwrap().namespace == r.namespace)
        {
            return Ok(None);
        }
        match self.start_admission(&machines, &e, false) {
            Err(ReserveError::Compute(cause)) => {
                Ok(Some(StoppedMoveStartRefusal { version, cause }))
            }
            Err(ReserveError::Other(error)) => Err(error),
            Ok(Some(exceeded)) => Err(MError::Quota(exceeded.to_string())),
            Ok(None) => Ok(None),
        }
    }

    pub(in crate::machine::stopped_moves) fn quiet_stopped_move_source(
        &self,
        e: &Entry,
        r: &Record,
    ) -> bool {
        quiet_stopped_record(r)
            && !e.stopped_update_unsynced.load(Relaxed)
            && !e.resuspend_unsynced.load(Relaxed)
            && !e.commits_memory(r)
            && e.pending_adoption.lock().unwrap().is_none()
            && !e.boot_queued.load(Relaxed)
            && self.inner.vmm.launch_settlement(&r.id) == fc::LaunchSettlement::Settled
            && *e.egress_attachment.lock().unwrap() == egress::Attachment::None
            && !self.inner.policies.lock().unwrap().contains_key(&r.id)
    }
}

pub(super) fn quiet_stopped_record(r: &Record) -> bool {
    r.state == state::STOPPED
        && r.pid == 0
        && !r.start
        && r.restarting_at.is_none()
        && r.role.is_none()
        && matches!(r.runtime_class.as_str(), "" | "default")
        && r.egress == api::Egress::default()
        && r.egress_tag.is_none()
        && r.gateway_policy.is_none()
        && r.pending.is_none()
        && !r.remakes_root()
        && r.restoring.is_none()
        && r.resuspend_intent.is_none()
        && !r.from_source
        && r.fork.is_none()
        && r.policy_fork.is_none()
        && r.template_birth.is_none()
        && r.clone_origin.is_none()
        && r.warm_slot.is_none()
        && r.launch_identity.is_none()
        && r.assigned_run.is_none()
        && r.snapshots.is_empty()
        && r.volume_from.is_none()
        && r.volume.as_ref().is_none_or(|volume| volume.from.is_none())
        && r.publishing.is_none()
        && r.backup_bytes == 0
        && r.rest.is_empty()
}
