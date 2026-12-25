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

**The stream's size sets its parts.** A backup asks `zfs send -nPv` to estimate the same raw
send, with the same snapshots, and targets 800 parts, at least 32 MiB and at most
5 GiB each. 800 leaves a fifth of 1,000 for an estimate that was short. Parts in flight go
from 4 down to 1 as parts grow, so a stream holds at most 640 MiB of part data up to parts of 320 MiB,
and two parts past that. Rejected: one large part size for every stream (memory on every backup),
parts that grow along the stream (some providers want equal parts), a disk split over several
objects (a new backup format an older daemon cannot restore).

**Stalled is no progress, not duration.** A `send` counts as waited on only while its pipe has
nothing to read, a `receive` only while its pipe takes nothing: a transfer of any length, or one
held back by the store, is not stalled. What is left of the command after the transfer, and every
other command, counts from its start as before.

**Failures back off.** 15 minutes, then twice as long after each failure in a row, up to the
policy's `every` and a day. A backup made, or a change of policy, starts over.

**The log has the whole chain** of a failed backup, as its event did.

## Consequences

- Over 250 GiB of estimated data per disk, two parts can exceed 640 MiB per upload.
- A send that outgrows its estimate by a quarter still runs out of parts; its error says so.
- A store that hangs does not stall the host: a request has its own bound (`STALL`, 300 s).
