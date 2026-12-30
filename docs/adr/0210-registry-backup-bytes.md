# ADR 0210: The registry backup is compressed harder, and its byte warning follows the store's limit

Date: 2026-12-30 · Status: accepted · Amends: [ADR 0151](0151-registry-backup-counter-throttle.md) (the byte warning), [ADR 0032](0032-fleet-registry-backup.md) (the zstd level)

## Context

The warning over 100 MiB of acknowledged writes a day (ADR 0151) fired on a fleet with no failed
write. The number was a few times a normal day of a small registry. A registry keeps a day of
settled placements (ADR 0119), so the bytes of a day follow the traffic.

Settled placement admissions are most of a busy registry's bytes. Such a registry, compressed:

| zstd level | Sealed, against level 3 | Time, against level 3 |
|---|---|---|
| 6 | 15 % smaller | 3 times |
| 9 | 20 % smaller | 3 times |
| 12 | 23 % smaller | 6 times |
| 19 | 27 % smaller | 100 times |

No level or map order measured halves the bytes, so compression alone
does not hold 100 MiB a day as traffic grows.

## Decisions

**Level 9.** A fifth smaller for a few tens of milliseconds on a blocking thread, at most once per
write. The plaintext is the same bytes, so a restore gets back all it did before, and every release
since 0.2.11 reads it.

**The byte warning is 512 MiB a day.** What it protects is the store's limit on the old versions of
one object, in number and in bytes (ADR 0032, ADR 0151). Old versions expire after a day, so two or
three days' writes are held: 1.6 GB at most at this warning. If expiry stops, as it once did (ADR
0151), the count warning and this one each leave over two weeks before a refusal of the sizes seen.
A restore reads one object, so the writes of a day do not change its size. At the churn's 144
writes, 512 MiB is a sealed registry of 3.7 MB: worth a look for its own sake.

**The count warning stays at 400.** It is what shows a field that should not be written at once.

## Not done

| Option | Why not |
|---|---|
| Store a placement's request once (its copy is the replay's fingerprint) | A hash in its place saves 2 to 6 % after compression, which already folds the copy, and takes two releases for a rollback |
| Sort the maps | 4 to 6 % at level 9, for a serialization of its own |
| Keep settled requests for less than 24 h | Cuts most of the bytes; changes what a retry is promised (ADR 0119, ADR 0128) |
| Write the churn less often | The backup would lag more than ten minutes |

## Consequences

Neither warning sees whether old versions expire: that takes a key that can list them (ADR 0151),
outside the fleet. The warning is provisioned from `hack/monitoring/grafana/alerting.yaml`; an
installed Grafana changes when `hack/install-monitoring.sh` runs again.
