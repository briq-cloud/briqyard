use super::{fc, idle_protection};
use crate::config::{Config, LoadedConfigIdentity};
use crate::store::Store;
use anyhow::{ensure, Result};
use serde::Serialize;

#[derive(Serialize)]
pub struct ReceiptMaintenanceObservation {
    schema: u8,
    kind: &'static str,
    host_id: String,
    boot_id: String,
    config_sha256: String,
    store: idle_protection::MaintenanceStore,
}

/// Inspect committed idle-protection receipts under the local machine domain lock.
/// This observation is not writer exclusion, custody, a retirement grant or proof of drain.
pub fn inspect_receipt_maintenance(
    config: &Config,
    expected_host: &str,
    expected_boot: &str,
    expected_config_sha256: &str,
) -> Result<ReceiptMaintenanceObservation> {
    ensure!(
        matches!(&config.loaded_identity, LoadedConfigIdentity::File { sha256 }
            if sha256 == expected_config_sha256),
        "receipt maintenance configuration mismatch"
    );
    ensure!(
        fc::host_boot_id().as_deref() == Some(expected_boot),
        "receipt maintenance boot mismatch"
    );
    let store = fc::inspect_with_domain_lock(|| {
        let store = Store::existing(&config.state_dir())?;
        ensure!(
            store.inspect_host_id()? == expected_host,
            "receipt maintenance host mismatch"
        );
        let observed = idle_protection::inspect_maintenance(&store)?;
        ensure!(
            fc::host_boot_id().as_deref() == Some(expected_boot)
                && store.inspect_host_id()? == expected_host,
            "receipt maintenance host or boot changed"
        );
        Ok(observed)
    })?;
    Ok(ReceiptMaintenanceObservation {
        schema: 1,
        kind: "receipt-maintenance-observation",
        host_id: expected_host.into(),
        boot_id: expected_boot.into(),
        config_sha256: expected_config_sha256.into(),
        store,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpinned_config_and_wrong_boot_refuse_before_domain_access() {
        let config = Config::default();
        let wrong_boot = "00000000-0000-0000-0000-000000000000";
        let digest = "c".repeat(64);
        let reason = |config: &Config| {
            inspect_receipt_maintenance(config, "h_test", wrong_boot, &digest)
                .err()
                .unwrap()
                .to_string()
        };
        assert_eq!(
            reason(&config),
            "receipt maintenance configuration mismatch"
        );
        let config = Config {
            loaded_identity: LoadedConfigIdentity::File {
                sha256: digest.clone(),
            },
            ..config
        };
        assert_eq!(reason(&config), "receipt maintenance boot mismatch");
    }
}
