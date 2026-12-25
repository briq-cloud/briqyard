# ADR 0204: Carry hand-over time with inherited tickets

Date: 2026-12-25 · Status: implemented

A refused start could leave a namespace mutation ticket without publishing a
run. The resulting missing witness made a later hand-over wait the whole 80 s
operation envelope on a host with renewable receipts. A legacy ticket has no
timestamp, operation kind, or proof of which effects took place.

Retire the start's exact ticket when its own resource reservation refuses, or
when its prerequisite gateway refuses capacity or quota. No consumer run was
reserved. An uncertain gateway, network, VMM, or durable publication effect
still retains its ticket. The namespace generation is never rolled back.

Keep inherited tickets unresolved, even after waiting for all commands.
[ADR 0124](0124-durable-execution-admission.md) protects the observed topology;
process ownership and a time drain do not prove that an unfinished effect was
undone. Pending namespaces still refuse discovery and admission.

An orderly [ADR 0156](0156-handover-fence-witness.md) witness can carry
monotonic time without attesting that topology. After startup owns the host
domain, the predecessor's service has settled, and the drain and wall check
pass, remember the exact pending map loaded before recovery. A later witness
may attest pending tickets only if that nonempty map is unchanged. New
unresolved reconstruction or runtime effects, poison, or unresolved startup
still prevent the witness. The attestation is in the one-shot witness version;
its existing fence digest binds the exact pending map. The reader accepts
pending tickets only with that version and all of the existing freshness,
clock, digest, coverage and consumption checks. Old readers reject the added
field and use the original drain. The on-disk fence and receipt formats do not
change.

The first protected hand-over from an older daemon without a witness still
waits at least 60 s, or 80 s with any retained renewable receipt. With no
protection or receipts, the original wait is zero. After a successful drain,
each eligible hand-over carries the actual monotonic remainder and still
rechecks the wall clock before recovery. A crash or a missing witness still
requires the full fallback. This is not reconciliation or retirement of old
tickets.
