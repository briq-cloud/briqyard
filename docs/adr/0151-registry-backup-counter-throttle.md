# ADR 0151: The churn of creates and deletes is written to the registry backup every ten minutes

2026-11-30 · Status: implemented candidate; validation pending; amended by [ADR 0205](0205-registry-backup-every-field-has-a-side.md) and [ADR 0210](0210-registry-backup-bytes.md) (the byte warning)

## Context

`fleet/registry.json.age` is overwritten in a versioned bucket, which keeps each overwrite. On
2026-11-30 at 03:29Z production's writes of it started to fail with `400 BadRequest` and the
backup stopped for 4 h: the object held 7,363 versions (1.36 GB), the oldest five and a half days
old although the bucket's rule expires non-current versions after one day. The fleet had written
one version a minute for two weeks (about 1,430 a day). ADR 0032 and the 0.2.11 dedup assumed only
heartbeat telemetry changed that often. A sample of the live registry, minus that telemetry,
differed in 10 of 11 consecutive minutes: every create and delete moves the namespaces and their
pins, the machines and endpoints, the namespace versions and their floor (ADR 0119), the replay
routes and the admissions (ADR 0128), and each host's list of namespaces.

## Decisions

**What only the fleet knows is written at once; the churn waits ten minutes.** A registry that
differs from the last write only in that churn (`settled_digest`) is written again after ten
minutes, not at once, which is about 144 versions a day instead of 1,430. What is written at once,
as before: each host's identity, token, TLS pin and pool key, its state, the retired keys, the join
tokens and the namespace moves. Telemetry alone still waits an hour. The
daily object is written in the same turn, so it can lag by the same ten minutes.

**The cost, stated.** A restore from the newest object can miss up to ten minutes of pins,
machine and endpoint mappings, replay routes and admissions, and the namespaces created in them.
A client retrying a create it made in those ten minutes, after a total loss of the fleet's disk,
may be treated as a new request. Hosts' heartbeats teach a restored fleet its machines, namespaces
and pins once each host has reported; a replay route or admission lost to the restore is the one
thing they cannot return. Until a host reports, a restored fleet does not know the namespaces
younger than ten minutes on it: a create or a gateway request for one that arrives first, or while
that host is down or cut off, finds no pin and is placed afresh, possibly on another host, so the
namespace exists on two. The same race existed for namespaces under one minute old; short-lived
sandbox namespaces make it larger. A restore therefore lets every host report before it admits
creates (docs/FLEET-OPERATIONS.md), and treats a host that stays silent as holding unknown
namespaces.
ADR 0032 already accepts losing the last minute on that loss; this widens the same loss from one
minute to ten, only for what a create or a delete moves, and never for a key, a token or a host.

**A restore raises the version floor.** `briqyard-fleet restore` puts `namespace_version_floor`
past every version it reads, by a million, which exceeds any gap in practice but is not a bound: a namespace that moved on by
more than a million versions after the last covered write could repeat one. A backup lags the fleet it restores by the refresh at
best and by hours when the store failed (this incident) or a daily object is named; a version is
held only in an in-process wait and in the move fence key persisted in the same snapshot, and a
restart ends the waits, so no stale holder survives a restore and the margin is a second line of
defence (ADR 0119 relies on an order, never a number). The jump costs nothing.

**Write counters and two alerts, not a bucket count.** The fleet's key cannot list versions or
read the bucket's configuration (its policy gives it `fleet/` objects only). The fleet exposes
`briqyard_fleet_registry_backup_latest_puts_total` and `..._latest_put_bytes_total`, acknowledged
writes of the newest object and their sealed bytes since it started. A warning fires over 400 writes
or 100 MiB in a day (normal: about 144 and 30 MB), and another when more than five writes fail in
fifteen minutes (this incident took 3 h 20 min to page). Neither sees the bucket's own count, a prune or its
expiry: counting the object's versions needs the owner's key, outside the fleet.

## Consequences

The newest object may lag the churn by up to ten minutes, and the day's last object by the same.
Nothing a restore cannot re-learn lags. The bucket's lifecycle rule (`expire-old-fleet-versions`,
one day) matched the declared configuration but expired nothing on 2026-11-30: still to ask the
store's support. Until it works, even 144 versions a day fill an object in weeks, not days.
