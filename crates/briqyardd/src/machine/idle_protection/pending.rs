use super::*;
use std::sync::Weak;

#[derive(Default)]
pub(super) struct Pins {
    pub(super) receipts: HashMap<String, Weak<()>>,
    operations: HashMap<String, Vec<Arc<()>>>,
}

impl Pins {
    pub(super) fn hold(&mut self, admission: &str) -> Arc<()> {
        let weak = self.receipts.entry(admission.to_owned()).or_default();
        weak.upgrade().unwrap_or_else(|| {
            let pin = Arc::new(());
            *weak = Arc::downgrade(&pin);
            pin
        })
    }
}

impl Protection {
    pub(in crate::machine) fn receipt_is_pinned(&self, admission: &str) -> bool {
        self.pins
            .receipts
            .get(admission)
            .is_some_and(|weak| weak.strong_count() != 0)
    }
}

pub(in crate::machine) struct OperationPins<'a> {
    manager: &'a Manager,
    operation: &'a str,
}

impl Drop for OperationPins<'_> {
    fn drop(&mut self) {
        self.manager
            .inner
            .idle_protection
            .lock()
            .unwrap()
            .pins
            .operations
            .remove(self.operation);
    }
}

impl Manager {
    pub(in crate::machine) fn pin_execution_receipt<'a>(
        &'a self,
        operation: &'a str,
        receipt: &str,
    ) -> Result<OperationPins<'a>, MError> {
        let mut idle = self.inner.idle_protection.lock().unwrap();
        if idle.poisoned
            || !idle.receipts.contains_key(receipt)
            || idle.pins.operations.contains_key(operation)
        {
            return Err(MError::Conflict("execution protection unavailable".into()));
        }
        let pin = idle.pins.hold(receipt);
        idle.pins.operations.insert(operation.to_owned(), vec![pin]);
        Ok(OperationPins {
            manager: self,
            operation,
        })
    }

    pub(crate) fn pin_continuation_receipt(&self, operation: &str, receipt: &str) -> Result<()> {
        let mut idle = self.inner.idle_protection.lock().unwrap();
        anyhow::ensure!(
            !idle.poisoned && idle.receipts.contains_key(receipt),
            "continuation protection unavailable"
        );
        let pin = idle.pins.hold(receipt);
        let pins = idle
            .pins
            .operations
            .get_mut(operation)
            .context("operation owner gone")?;
        if !pins.iter().any(|old| Arc::ptr_eq(old, &pin)) {
            pins.push(pin);
        }
        Ok(())
    }
}
