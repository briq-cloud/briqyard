//! What the registry's backup holds and may lag (ADR 0032, ADR 0151, ADR 0205). Every field of a
//! `Registry` and of a `HostRec` is named here, without `..`: a new one does not build until it is
//! put on a side.

use super::*;

impl Registry {
    /// What the backup holds: all but the first-create records. One only permits a vacate, and a
    /// copy that lags could permit it for a namespace created in again since, whatever release
    /// restores it (ADR 0205).
    pub fn archived(&self) -> Registry {
        let mut archived = self.clone();
        archived.first_creates.clear();
        archived
    }

    /// `archived` without what each heartbeat rewrites (`last_seen`, `used`, free disk,
    /// conditions, the machine count, the boot queue).
    pub fn without_telemetry(&self) -> Registry {
        let mut stable = self.archived();
        for h in stable.hosts.values_mut() {
            let HostRec {
                // Telemetry: written again after an hour.
                last_seen,
                used,
                disk_free_mb,
                conditions,
                machines,
                boots_at_once,
                boot_queue,
                // Churn: `without_churn` clears it.
                namespaces: _,
                // Only the fleet knows these, or they change rarely: written at once.
                egress_siblings_v1: _,
                named_memory_fork_v1: _,
                volume_lineage_v1: _,
                named_memory_profiles: _,
                warm_pool_profiles: _,
                runtime_classes: _,
                id: _,
                url: _,
                ssh: _,
                token: _,
                tls_fingerprint: _,
                region: _,
                provider: _,
                enrollment: _,
                state: _,
                capacity: _,
                memory_policy: _,
                stopped_move_custody: _,
                version: _,
                note: _,
                bootstrap_attempts: _,
                public_tcp_ports: _,
                labels: _,
                join_token: _,
                pool_key: _,
                unknown: _,
                started: _,
                // Never written.
                peer_replies: _,
                retirement_observation: _,
                holds: _,
                suspect: _,
                cpu: _,
                just_placed: _,
                counted: _,
                counted_at: _,
                whole_report: _,
            } = h;
            *last_seen = DateTime::UNIX_EPOCH;
            *used = Default::default();
            *disk_free_mb = None;
            conditions.clear();
            *machines = 0;
            *boots_at_once = None;
            *boot_queue = None;
        }
        stable
    }

    /// `without_telemetry` without what creates and deletes move, which a restored fleet learns
    /// again from its hosts or can lose for ten minutes. What stays is what only the fleet knows.
    pub fn without_churn(&self) -> Registry {
        let mut settled = self.without_telemetry();
        let Registry {
            hosts,
            // Churn: written again after ten minutes.
            namespaces,
            pinned_at,
            machines,
            endpoints,
            namespace_versions,
            namespace_version_floor,
            sandbox_requests,
            sandbox_admissions,
            // Only the fleet knows these: written at once.
            namespace_moves: _,
            retired_keys: _,
            retirements: _,
            peer_losses: _,
            join_tokens: _,
            vacated: _,
            fenced_moves: _,
            stopped_move_decisions: _,
            unknown: _,
            // Never written.
            first_creates: _,
            last_hold: _,
            run: _,
            suspect_transitions: _,
            probes: _,
            probing: _,
            reclaiming: _,
            reclaim_started: _,
        } = &mut settled;
        hosts.values_mut().for_each(|h| h.namespaces.clear());
        namespaces.clear();
        pinned_at.clear();
        machines.clear();
        endpoints.clear();
        namespace_versions.clear();
        *namespace_version_floor = 0;
        sandbox_requests.clear();
        sandbox_admissions.clear();
        settled
    }
}
