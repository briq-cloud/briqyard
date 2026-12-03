use super::*;
use std::collections::BTreeSet;

const SWEEP_EVERY: usize = 128;
const MACHINES: &str = "machines";

impl Protection {
    pub(super) fn exceeds_byte_capacity(&self, new_bytes: usize) -> bool {
        self.bytes
            .checked_add(new_bytes)
            .is_none_or(|total| total > MAX_TOTAL_BYTES)
    }

    pub(super) fn sweep_if_due(
        &mut self,
        store: &Store,
        new_bytes: usize,
        proof: Retirement<'_>,
    ) -> Result<()> {
        if self.accepted_since_sweep < SWEEP_EVERY
            && self.receipts.len() < MAX_RECEIPTS
            && !self.exceeds_byte_capacity(new_bytes)
        {
            return Ok(());
        }
        if let Err(err) = self.retire(store, proof, Instant::now()) {
            self.poisoned = true;
            return Err(err);
        }
        self.accepted_since_sweep = 0;
        Ok(())
    }

    fn retire(&mut self, store: &Store, proof: Retirement<'_>, now: Instant) -> Result<()> {
        let margin = Duration::from_millis(CLOCK_UNCERTAINTY_MS);
        let mut retained = BTreeSet::new();
        let mut maxima = BTreeMap::new();
        let mut schema = None;
        for (admission, receipt) in &self.receipts {
            let admission = admission.as_str();
            let envelope = receipt.operation_envelope_ms;
            if schema.is_none_or(|(_, old)| envelope > old) {
                schema = Some((admission, envelope));
            }
            for target in &receipt.targets {
                let best = maxima
                    .entry(target.machine.as_str())
                    .or_insert((admission, receipt.expires_at_ms));
                if receipt.expires_at_ms > best.1 {
                    *best = (admission, receipt.expires_at_ms);
                }
            }
            let past_lifetime = self.monotonic.get(admission).is_some_and(|end| {
                self.drained_through.is_some_and(|drained| *end <= drained)
                    || end.checked_add(margin).is_some_and(|safe| now > safe)
            });
            let past_rollback = receipt
                .expires_at_ms
                .checked_add(CLOCK_UNCERTAINTY_MS)
                .is_some_and(|safe| safe < proof.committed_lower_ms);
            if !past_lifetime || !past_rollback || self.receipt_is_pinned(admission) {
                retained.insert(admission);
            }
        }
        if let Some((witness, _)) = schema {
            retained.insert(witness);
        }
        if retained.len() == self.receipts.len() {
            return Ok(());
        }

        let live = (proof.live_machines)();
        let machines = store.dir(MACHINES);
        let mut sync_machines = false;
        for (machine, (admission, _)) in maxima {
            if retained.contains(admission) {
                continue;
            }
            if live.as_ref().is_some_and(|ids| !ids.contains(machine)) {
                let path = machines.join(format!("{machine}.json"));
                match std::fs::symlink_metadata(&path) {
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        sync_machines = true;
                        continue;
                    }
                    Err(err) => {
                        return Err(err).with_context(|| format!("inspect {}", path.display()));
                    }
                }
            }
            retained.insert(admission);
        }
        if retained.len() == self.receipts.len() {
            return Ok(());
        }

        let (ends, bytes) = receipt_summary(retained.iter().map(|id| &self.receipts[*id]))?;
        let retiring: Vec<_> = self
            .receipts
            .keys()
            .filter(|id| !retained.contains(id.as_str()))
            .cloned()
            .collect();
        if sync_machines {
            anyhow::ensure!(
                std::fs::symlink_metadata(&machines)?.file_type().is_dir(),
                "execution protection requires a machines directory"
            );
            store.sync_dir(MACHINES)?;
        }
        store.sync_dir(KIND)?;
        let receipts = store.dir(KIND);
        for admission in &retiring {
            let path = receipts.join(format!("{admission}.json"));
            std::fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
        }
        store.sync_dir(KIND)?;

        for admission in retiring {
            self.receipts.remove(&admission);
            self.pins.receipts.remove(&admission);
        }
        self.monotonic
            .retain(|id, _| self.receipts.contains_key(id));
        self.ends = ends;
        self.bytes = bytes;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
