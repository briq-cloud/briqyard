# ADR 0205: Every registry field has a side in the backup's ten minutes

Date: 2026-12-26 · Status: accepted · Amends: [ADR 0151](0151-registry-backup-counter-throttle.md) (what waits ten minutes), [ADR 0173](0173-vacate-fresh-namespace-from-unreachable-host.md) (a restore)

## Context

ADR 0151 listed what waits ten minutes; every other field is written at once. ADR 0173 then added
`first_creates` and left it off the list: every plain first create of a namespace added a record,
its expiry removed it, and each change was written within a minute. A replayed day of one first
create a minute wrote 1,441 versions of the newest object instead of 145 (the test store's
limit lifted to count them). Production wrote about
145 a day until 2026-12-22 and 425 to 726 a day after, in bursts of one write a minute, with no
failed write. Each write is a version of the object until it expires, and
the bursts repeated the alert on the write rate (ADR 0151).

## Decisions

| Field | Written | What a restore needs |
|---|---|---|
| `first_creates` | never | Nothing. A record lasts `vacate_window_sec` (600 s) and only permits a vacate. Without it the vacate is refused `not_vacatable` and the create keeps its ordinary path |
| `vacated` | at once | The tombstone. No host can teach it: without it a host that comes back pins the namespace again, which may then run on two. Only a vacate and its clean write it |
| `peer_losses` | at once | The operator's permanent loss claim (ADR 0187). No host can teach it, and a registry is loaded only if it matches its moves and retirements |

**`first_creates` is left out of the backup, and of the stopped-move checkpoints (ADR 0187).** A record in a lagging copy can be of a namespace
that was created in again since, and its version still matches: a restore raises the floor, not an
entry. It could then be vacated, which only a fresh one may, and the reclaim would delete the later
machines too. Waiting ten minutes would widen that window; an archive without the records closes
it for any release that restores it. `restore` still drops them: an earlier release's archive
holds them.

**Every field is named.** `registry/backup_view.rs` takes `Registry` and `HostRec` apart without `..`,
so a new field does not build until it is put on a side: telemetry (an hour), churn (ten minutes),
never written, or none of these (at once). A field a restored fleet cannot learn again, or be without for ten minutes,
is written at once; one that creates and deletes move must not be.

## Consequences

A restore keeps no first-create record from before it. The `match` state of
`last_ack_current_durable_match` compares the whole registry, so a change of the records alone
shows `mismatch` until the next write, as telemetry does. No change to the registry's format or to
a daemon. The alert on more than 400 writes a day (ADR 0151) stays what shows the next such
field.
