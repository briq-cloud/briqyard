//! What an external scaler reads (ADR 0042), as the Cluster Autoscaler reads the scheduler's
//! unschedulable pods: each region's room, and every create refused for want of room, counted
//! by what ran out. On `/metrics` and in `/v1/status`.

use crate::registry::{Policy, Registry, Resource};
use briqyard_api::metrics::{family, label_value};
use briqyard_api::{RegionRoom, Room, Unschedulable};
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Placements that left a region for its queue of boots (ADR 0130), by the first region passed
/// over and the one placed in.
#[derive(Default)]
pub struct Spills(Mutex<BTreeMap<(String, String), u64>>);

impl Spills {
    pub fn count(&self, from: &str, to: &str) {
        *self
            .0
            .lock()
            .unwrap()
            .entry((from.to_string(), to.to_string()))
            .or_default() += 1;
    }

    /// The counter, a series per pair seen: none before the first spill.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let rows = self
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|((from, to), n)| {
                let labels = format!("from=\"{}\",to=\"{}\"", label_value(from), label_value(to));
                (labels, n.to_string())
            })
            .collect();
        family(
            &mut out,
            "briqyard_fleet_placement_spills_total",
            "counter",
            "Placements that left a region busy with boots for a later one, since the fleet started.",
            rows,
        );
        out
    }
}

/// The region a refusal is counted in when no host is in the region it asked: a caller's typo
/// never makes a new series.
pub const OTHER: &str = "other";

/// Creates refused 503 `capacity` since the fleet started, by region and what ran out.
#[derive(Default)]
pub struct Refusals(Mutex<BTreeMap<(String, Resource), u64>>);

impl Refusals {
    /// Counts one refusal in `region` (a host's, empty, or `OTHER`).
    pub fn count(&self, region: &str, resource: Resource) {
        *self
            .0
            .lock()
            .unwrap()
            .entry((region.to_string(), resource))
            .or_default() += 1;
    }
}

/// The region a refusal is counted in: the one asked when a host is in it or none was asked,
/// else `OTHER`.
pub fn counted_region<'a>(reg: &Registry, asked: &'a str) -> &'a str {
    match asked.is_empty() || reg.hosts.values().any(|h| h.region == asked) {
        true => asked,
        false => OTHER,
    }
}

/// Each region a host is in, with its room, and each a refusal was counted in, by name. A
/// region no host is in has no room: it would read as a region with none.
pub fn regions(reg: &Registry, policy: &Policy, refusals: &Refusals) -> Vec<RegionRoom> {
    let mut out: BTreeMap<String, RegionRoom> = reg
        .room(policy)
        .into_iter()
        .map(|(region, (free, largest_slot))| {
            let room = RegionRoom {
                region: region.clone(),
                free: Some(free),
                largest_slot: Some(largest_slot),
                unschedulable: Unschedulable::default(),
            };
            (region, room)
        })
        .collect();
    for ((region, resource), n) in refusals.0.lock().unwrap().iter() {
        let room = out.entry(region.clone()).or_insert_with(|| RegionRoom {
            region: region.clone(),
            ..Default::default()
        });
        let u = &mut room.unschedulable;
        match resource {
            Resource::Memory => u.memory = *n,
            Resource::Cpu => u.cpu = *n,
            Resource::Disk => u.disk = *n,
            Resource::Pressure => u.pressure = *n,
        }
    }
    out.into_values().collect()
}

/// The fleet's `/metrics`: hosts by state and each host's, then each region's room and refusals. A region a
/// host is in has every series, zeros included, so a rate is defined from the first scrape; a
/// region with refusals only has the counter alone. The refusal counter is also there at zero for
/// `""` and `OTHER` from the start, so the first refusal of an ask without a region, or of a
/// region no host is in, is an increase and not a series born at 1.
pub fn render(reg: &Registry, regions: &[RegionRoom]) -> String {
    let mut out = String::new();
    let o = &mut out;
    let mut states: BTreeMap<&str, usize> = BTreeMap::from([("ready", 0)]);
    for h in reg.hosts.values() {
        *states.entry(h.placement_state()).or_default() += 1;
    }
    let states = states
        .into_iter()
        .map(|(s, n)| (format!("state=\"{}\"", label_value(s)), n.to_string()))
        .collect();
    family(
        o,
        "briqyard_fleet_hosts",
        "gauge",
        "Hosts in the registry, by state.",
        states,
    );
    let transitions = reg
        .suspect_transitions
        .iter()
        .map(|((to, cause), n)| {
            (
                format!(
                    "to=\"{}\",cause=\"{}\"",
                    label_value(to),
                    label_value(cause)
                ),
                n.to_string(),
            )
        })
        .collect();
    family(
        o,
        "briqyard_fleet_host_suspect_transitions_total",
        "counter",
        "Hosts that became suspects (to=suspect) or stopped being one (to=clear) since the fleet started, by what showed it: a read, a probe, a forward or a heartbeat.",
        transitions,
    );
    let probes = reg
        .probes
        .iter()
        .map(|(result, n)| (format!("result=\"{}\"", label_value(result)), n.to_string()))
        .collect();
    family(
        o,
        "briqyard_fleet_host_probes_total",
        "counter",
        "Reads of every host by the probe since the fleet started (ADR 0173), by result: answered, or failed (no connection, or no answer within placement.suspect_read_ms).",
        probes,
    );
    // One series per host, its state now (kube-state-metrics' node shape): a scrape target's
    // labels stay what does not change, so a drain never starts a host's series over.
    let mut each: Vec<_> = reg.hosts.values().collect();
    each.sort_by(|a, b| a.id.cmp(&b.id));
    let each = each
        .into_iter()
        .map(|h| {
            let labels = format!(
                "host=\"{}\",region=\"{}\",state=\"{}\"",
                label_value(&h.id),
                label_value(&h.region),
                label_value(h.placement_state())
            );
            (labels, "1".to_string())
        })
        .collect();
    family(
        o,
        "briqyard_fleet_host_state",
        "gauge",
        "1 for the state each host is in: one series per host.",
        each,
    );
    let per_resource = |pick: fn(&RegionRoom) -> Option<Room>| {
        regions
            .iter()
            .filter_map(|r| pick(r).map(|room| (label_value(&r.region), room)))
            .flat_map(|(region, room)| {
                [("memory", room.memory_mb), ("disk", room.disk_mb)].map(|(resource, v)| {
                    (
                        format!("resource=\"{resource}\",region=\"{region}\""),
                        v.to_string(),
                    )
                })
            })
            .collect()
    };
    family(
        o,
        "briqyard_fleet_free_mb",
        "gauge",
        "Free memory and disk, in MB, summed over the region's hosts that take a new namespace.",
        per_resource(|r| r.free),
    );
    family(
        o,
        "briqyard_fleet_largest_slot_mb",
        "gauge",
        "The most free memory and disk, in MB, on one of the region's hosts that take a new namespace.",
        per_resource(|r| r.largest_slot),
    );
    // Every region a host is in, and the two a refusal can be counted in without one: no region
    // asked (`""`) and a region no host is in (`OTHER`). All start at zero, so `increase()` sees
    // the first refusal; the labels stay the fixed set, never a caller's string.
    let mut counted: Vec<(&str, Unschedulable)> = regions
        .iter()
        .map(|r| (r.region.as_str(), r.unschedulable))
        .collect();
    for fixed in ["", OTHER] {
        if !counted.iter().any(|(region, _)| *region == fixed) {
            counted.push((fixed, Unschedulable::default()));
        }
    }
    let refused = counted
        .into_iter()
        .flat_map(|(region, u)| {
            Resource::ALL.map(|resource| {
                let n = match resource {
                    Resource::Memory => u.memory,
                    Resource::Cpu => u.cpu,
                    Resource::Disk => u.disk,
                    Resource::Pressure => u.pressure,
                };
                (
                    format!(
                        "resource=\"{}\",region=\"{}\"",
                        resource.as_str(),
                        label_value(region)
                    ),
                    n.to_string(),
                )
            })
        })
        .collect();
    family(
        o,
        "briqyard_fleet_unschedulable_total",
        "counter",
        "Creates refused 503 capacity since the fleet started, by what ran out.",
        refused,
    );
    out
}

/// Fixed registry-backup exposition; accepts only scalar cache observations.
pub fn render_backup(observation: &crate::backup::Observation) -> String {
    let mut out = String::new();
    let mut scalar = |suffix: &str, help: &str, value: String| {
        family(
            &mut out,
            &format!("briqyard_fleet_registry_backup_{suffix}"),
            "gauge",
            help,
            vec![(String::new(), value)],
        );
    };
    scalar("configured", "Registry backup instance configured in this process; not reachability or recovery assurance.", u8::from(observation.configured).to_string());
    scalar("publication_observed", "Process-local observation of a fully acknowledged registry snapshot; NaN when the ACK cache is unavailable, not current store coverage.", observation.publication_observed.map_or_else(|| "NaN".into(), |v| u8::from(v).to_string()));
    scalar("last_ack_timestamp_seconds", "Process-local receipt time of the last fully acknowledged registry snapshot; NaN when absent or unavailable, not data age or remote commit time.", observation.last_ack_timestamp_seconds.map_or_else(|| "NaN".into(), |v| v.to_string()));
    family(&mut out, "briqyard_fleet_registry_backup_caller_outcomes_total", "counter", "Process-local settled registry push caller outcomes; failed or canceled callers may still have a worker commit a later ACK.", ["acknowledged", "unchanged", "failed", "canceled"].into_iter().zip(observation.caller_outcomes).map(|(outcome, value)| (format!("outcome=\"{outcome}\""), value.to_string())).collect());
    family(&mut out, "briqyard_fleet_registry_backup_latest_puts_total", "counter", "Acknowledged writes of the newest registry backup object since the process started; each is a version in a versioned bucket.", vec![(String::new(), observation.latest_puts[0].to_string())]);
    family(&mut out, "briqyard_fleet_registry_backup_latest_put_bytes_total", "counter", "Sealed bytes of those writes since the process started; the store limits what old versions of one object may hold.", vec![(String::new(), observation.latest_puts[1].to_string())]);
    family(&mut out, "briqyard_fleet_registry_backup_last_ack_current_durable_match", "gauge", "Process-local comparison of the last acknowledged snapshot with the valid cached durable-file digest; assumes exclusive file ownership, not current store or recovery coverage.", ["match", "mismatch", "unknown"].into_iter().enumerate().map(|(i, state)| (format!("state=\"{state}\""), u8::from(i == observation.durable_match).to_string())).collect());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first refusal of an ask without a region, or of a region no host is in, must be an
    /// increase: both counters are there at zero before any refusal, four resources each, and
    /// nothing else is added (a caller's region never makes a series).
    #[test]
    fn unlabelled_and_other_refusals_start_at_zero() {
        let text = render(&Registry::default(), &[]);
        let rows: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("briqyard_fleet_unschedulable_total{"))
            .collect();
        assert_eq!(rows.len(), 8, "{rows:#?}");
        for region in ["", OTHER] {
            for resource in ["memory", "cpu", "disk", "pressure"] {
                let want =
                    format!("briqyard_fleet_unschedulable_total{{resource=\"{resource}\",region=\"{region}\"}} 0");
                assert!(rows.contains(&want.as_str()), "{want}\n{rows:#?}");
            }
        }
    }
}
