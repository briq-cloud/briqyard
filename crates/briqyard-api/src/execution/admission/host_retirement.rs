//! Retirement of host evidence that no reader can use again (ADR 0168). It only removes map
//! entries, so the result is still a v1 state every earlier runtime opens.
//!
//! A record goes only when every reader of it already refuses through an expiry, and the
//! persisted clock floor refuses a clock that went back. Fences, highwaters, tombstones and
//! the registration are never touched.
use super::*;

/// How long a record outlives the last expiry it carries: a late `finish`, an in-flight
/// dispatch or a status read still finds it. Safety rests on the expiries, not on this margin.
pub(super) const HOST_RETENTION_SECONDS: u64 = 3_600;

/// Removes from `next` every record whose anchors are all older than the horizon. The bound
/// is the lower of the action's clock and the persisted floor, so a commit made with the
/// floor alone (revocation order) never retires more than any later action could refuse.
pub(super) fn retire(next: &mut State, clock: Clock) {
    let earliest_ms = clock
        .now
        .min(next.clock_floor)
        .saturating_sub(clock.uncertainty)
        .saturating_mul(1000);
    let horizon = earliest_ms.saturating_sub(HOST_RETENTION_SECONDS * 1000);
    let seconds = |s: u64| s > MAX_SAFE_INTEGER || s * 1000 > horizon;
    let millis = |ms: u64| ms > horizon;

    // One unit per admission id, over whichever of its records exist: a registration clears
    // `prepared` and `protections` only, and a non-renewable exec has no active operation.
    let ids: BTreeSet<&String> = next
        .admissions
        .keys()
        .chain(next.prepared.keys())
        .chain(next.active_operations.keys())
        .collect();
    let retired: Vec<String> = ids
        .into_iter()
        .filter(|id| {
            let live = next
                .admissions
                .get(*id)
                .is_some_and(|a| seconds(a.permit.exp))
                || next
                    .prepared
                    .get(*id)
                    .is_some_and(|p| seconds(p.expires_at))
                || next.active_operations.get(*id).is_some_and(|o| {
                    seconds(o.lease_expires_at)
                        || millis(o.binding.operation_deadline_ms)
                        || millis(o.protection.expires_at_ms)
                });
            !live
        })
        .cloned()
        .collect();
    for id in &retired {
        next.admissions.remove(id);
        next.prepared.remove(id);
        next.active_operations.remove(id);
    }

    let held: BTreeSet<&str> = next
        .active_operations
        .values()
        .map(|o| o.protection.admission.as_str())
        .collect();
    let digests: BTreeSet<&str> = next
        .active_operations
        .values()
        .map(|o| o.binding.grant_digest.as_str())
        .collect();
    let protections: BTreeSet<String> = next
        .protections
        .iter()
        .filter(|(id, p)| millis(p.expires_at_ms) || held.contains(id.as_str()))
        .map(|(id, _)| id.clone())
        .collect();
    let digests: BTreeSet<String> = digests.into_iter().map(str::to_owned).collect();
    next.protections.retain(|id, _| protections.contains(id));
    next.allocations.retain(|_, a| seconds(a.allocation.exp));

    // Versions of a delegation ID: the newest stays as the floor every later version must
    // exceed; an older one stays until it expired.
    let current = next.delegations.clone();
    for (id, versions) in &mut next.delegation_versions {
        let newest = versions.iter().map(|d| d.version).max();
        versions.retain(|d| {
            seconds(d.expires_at) || Some(d.version) == newest || current.get(id) == Some(d)
        });
    }
    let kept = |delegation: &str, version: u64| {
        current
            .get(delegation)
            .is_some_and(|d| d.version == version)
            || next
                .delegation_versions
                .get(delegation)
                .is_some_and(|v| v.iter().any(|d| d.version == version))
    };
    let policies: BTreeSet<String> = next
        .operation_policies
        .iter()
        .filter(|(digest, p)| {
            digests.contains(digest.as_str()) || kept(&p.delegation, p.delegation_version)
        })
        .map(|(digest, _)| digest.clone())
        .collect();
    next.operation_policies
        .retain(|digest, _| policies.contains(digest));
}
