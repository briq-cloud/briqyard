# ADR 0207: A full host's refusal of a create the caller sends again is not counted

Date: 2026-12-27 · Status: accepted

A create into a namespace that has a host goes to it without a room check. A full host refuses
it, and the fleet counts it (ADR 0042). A caller that waits for room sends it again every few
seconds: one create counted many times, and raised "Creates refused: no room" even when it landed.

## Decisions

**`x-briqyard-will-retry-host-memory: true` also covers a plain create** (no fork, no sandbox
seed): the caller sends it again if its host refuses it for committed memory or CPU. Such a
refusal is not counted. Until now the header covered a certified disk fork only (ADR 0202). The
name says memory; CPU is covered rather than add a header.

**The caller says it.** `x-briqyard-will-retry` keeps its fleet-only meaning: a caller sends it
on creates whose host refusal it does not send again. Without the host header the count is as it
was.

**The host's words tell the refusal:** `capacity` whose error says `MB used of` or
`CPU millis used of`, the two admissions made before a machine is recorded. A plain create has
no field that certifies them (`host_memory_refused` is memory's, on disk forks and starts). The
other `capacity` answers (recovery, unresolved accounting, a full pool) are counted. A reworded
daemon message is counted too, as before this ADR.

## Consequences

The count stays the caller's word (ADR 0191), and its last try leaves the header off. A fleet
older than this ADR ignores it on a plain create and counts every try.
