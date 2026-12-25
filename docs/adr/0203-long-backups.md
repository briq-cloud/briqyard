# ADR 0203: Size multipart backups to the stream; a transfer that moves is not stalled

Date: 2026-12-25 · Status: accepted · Amends ADR 0023, ADR 0046

## Context

A daily backup of a disk with 50 GB of new data failed at every attempt:

| Fact | Measure |
|---|---|
| Parts were 32 MiB, whatever the stream | 1,000 of them are 33.6 GB |
| Some S3 stores take 1,000 parts per upload | the stand-in answered `400 InvalidArgument` on part 1001 |
| Reproduced against a stand-in with that limit, at 120 MB/s | refused after 280.6 s and 33.67 GB |
| A failed backup was tried again 15 minutes later | the same 34 GB sent again, without end |
| A `zfs send` over 60 s made `storage_stalled` (ADR 0046) | the host took nothing new for 5 minutes of every 15 |
| The log had the outer error alone | the provider's error was not logged |

## Decisions

**The stream's size sets its parts.** Before sending any disk, estimate all raw streams with
`zfs send -nPv` and reject estimates over 125 GiB (1,000 × 128 MiB). Target 800 parts, clamped
to 32–128 MiB: 800 gives room for an underestimate, with less room near the ceiling.
Concurrency shrinks as parts grow, to hold at most 256 MiB of part data per upload.
The daemon shares one store and runs at most two uploads (including manual backups), even
when `backup.at_once` is higher: 512 MiB in parts, plus two 1 MiB readers and SDK overhead.
Two 128 MiB parts fit; one multi-GiB part would exceed the default 2 GiB host reserve.
The backup format and local store's size limit are unchanged.

**Stalled is no progress, not duration.** A `send` counts as waited on only while its pipe has
nothing to read, a `receive` only while its pipe takes nothing: a transfer of any length, or one
held back by the store, is not stalled. What is left of the command after the transfer, and every
other command, counts from its start as before.

**Failures back off.** Wait 15 minutes from failure, then twice as long after each failure in
a row, up to one attempt a day. A backup made, or a change of policy, starts over.

**The log has the whole chain** of a failed backup, as its event did. The gauge
`briqyard_machine_backup_consecutive_failures` reports nonzero streaks from the record.

## Consequences

- A send that outgrows the available part count still fails and reports the store's error.
- The store's request timeout remains 300 s. Very slow part uploads may time out, but
  waiting on the store does not mark ZFS stalled.
