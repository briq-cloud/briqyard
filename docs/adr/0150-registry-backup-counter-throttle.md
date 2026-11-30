# ADR 0150: A version counter alone is written to the registry backup every ten minutes

2026-11-30 · Status: implemented candidate; validation pending

## Context

`fleet/registry.json.age` is overwritten in a versioned bucket, which keeps each overwrite. On
2026-11-30 at 03:29Z production's writes of it started to fail with `400 BadRequest` and the
backup stopped for 4 h: the object held 7,363 versions (1.36 GB), the oldest five and a half days
old although the bucket's rule expires non-current versions after one day. The fleet had written
one version a minute for two weeks (about 1,430 a day). ADR 0032 and the 0.2.11 dedup assumed only
heartbeat telemetry changed that often. The cause was `namespace_version_floor` (ADR 0119), which
every create or prune moves, and `stable_digest` did not set it aside.

## Decisions

**Counters wait ten minutes.** A registry that differs from the last write only in
`namespace_version_floor` and the version of each namespace (telemetry aside) is written again
after ten minutes, not at once. Anything else is written at once, as before: a host, a pool
key, a namespace's arrival or departure, a pin. Telemetry alone still waits an hour. About 144
versions a day instead of 1,430.

**A restore raises the floor.** The backup may lag the fleet it replaces by those ten minutes of
creates. `briqyard-fleet restore` puts `namespace_version_floor` past every version it reads, by
a million. ADR 0119's guarantee is an order (a create never gets a version a stale answer once
held), never a number, so the jump costs nothing.

**Write counters, not a bucket count.** The fleet's key cannot list versions or read the bucket's
configuration (the bucket policy gives it `fleet/` objects only). The fleet exposes
`briqyard_fleet_registry_backup_latest_puts_total` and `..._latest_put_bytes_total`, acknowledged
writes of the newest object and their sealed bytes since it started. A warning alert fires over 400
writes or 100 MiB in a day (normal: 144, 30 MB), well under the day the old rate needed to fill the
object. It does not see a prune or the bucket's expiry.

## Consequences

The newest object may lag the registry's counters by up to ten minutes, and the day's last object
by the same. Nothing a restore needs lags. The lifecycle rule's failure to expire non-current
versions is not addressed here and is to be checked with the store's support.
