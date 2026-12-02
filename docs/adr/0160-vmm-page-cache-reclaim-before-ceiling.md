# ADR 0160: Reclaim VMM page cache before its hard ceiling

2026-12-01 · Status: proposed · Extends [ADR 0065](0065-oom-protection-and-physical-memory.md) and [ADR 0095](0095-qualification-batch.md)

## Context

Firecracker opens guest drives buffered. The host charges their block-device page cache to the VMM's jail cgroup, so a guest writing its disk can fill its own `memory.max` and be group-killed. The previous qualification text said a guest could not push Firecracker past that ceiling; buffered writes falsify it.

Block-device inodes support cgroup-v2 writeback, but the dirty counters used by bandwidth throttling can be about two seconds stale. Hard-limit reclaim neither writes dirty folios nor waits for writeback, so reaching `memory.max` can still kill the group. `memory.high` instead observes the precise memory charge, starts reclaim earlier, and applies a bounded sleep to charging threads above the boundary.

## Decisions

**Every limited VMM leaf gets `memory.high = memory.max - 64 MiB`.** With the existing allowance this is guest MiB + 192 MiB, independent of size, role, image or workload. The 64 MiB band leaves time for writeback before the hard ceiling. On a 128 MiB guest it is 20% of high and reaches the kernel's two-second per-charge-batch sleep cap at the ceiling; the intent is back-pressure instead of a VMM kill. Above about 4.9 GiB of guest memory the penalty for a nominal 64-page charge batch at the hard ceiling falls below the kernel's 10 ms floor. The kernel scales the penalty by the pages a task has accumulated over high, so a larger batch can still sleep; otherwise only the earlier reclaim attempt and lower dirty threshold remain. The fixed band is therefore a mitigation, not a guarantee for large guests.

**Launch and adoption enforce the same value.** The jailer receives high beside max, group kill and no swap. Adoption derives high from the exact bytes of the observed live ceiling, including one an operator raised or lowered from the expected size, and writes group kill and no swap before high. It skips the write when the live ceiling is unreadable, unlimited or 64 MiB or less; a band written at launch then stays on the leaf. On adoption, a failed write or a readback that differs retains the guest with the `memory_protection` condition degraded and a warning: the fleet stops placing on the host, while the daemon's own admission goes on against the live ceiling it charges. At launch the same failure refuses the start, as a failed group kill or no-swap write already does, so a VMM is never launched without its band.

**Adoption writes high with `O_NONBLOCK`.** Kernels with nonblocking-high support (6.16 and later) set the value without synchronous reclaim in the daemon; on older kernels the adoption write reclaims synchronously while it holds the machine's lifecycle. Unlike `memory.max`, high may be lowered during adoption without invoking the OOM killer. Unjailed development launches get no cgroup setting.

**Physical accounting is unchanged.** Admission continues to reserve `memory.max`, guest-visible memory and namespace quotas stay unchanged, and `MemoryPolicy` v1 needs no new field. High is a reclaim boundary, not the allocation ceiling.

## Consequences

A write burst can now throttle VMM threads and guest memory faults while dirty pages are written back. With the Sync drive engine, the charging device-model event-loop thread also serves virtio-net, vsock and the Firecracker API, so this back-pressure can delay guest networking, exec, probes and daemon calls; qualification must measure those stalls and any resulting restarts. Anonymous VMM memory cannot be reclaimed with swap disabled; an idle full-memory guest and a guest writing under memory pressure need native qualification to distinguish useful back-pressure from a harmful stall. The smaller proportional band on large guests needs explicit coverage. A kernel or workload that still reaches `memory.max` keeps the existing OOM reporting.

The fixed band does not remove host page-cache ownership. Direct drive I/O remains the follow-up if qualification shows this mitigation is insufficient. A larger overhead allowance alone only delays the cache fill and would change versioned fleet admission.

The [kernel-source review and band calculations](../research/2026-12-01-vmm-page-cache-memory-high.md) record the evidence and pending qualification separately.

Unit tests pin every power-of-two guest size from 128 MiB through 256 GiB, an arbitrary 384 MiB size, exact jailer arguments, idempotent healthy adoption, lower, larger and unknown live ceilings, wrong membership, and missing or unwritable controls. Qualification asserts high after launch and restart; stress derives the expected value from the live ceiling's bytes when checking adoption, and fails a leaf with no readable ceiling, since every jailed VMM is launched with one. A staging reproduction with the band written by hand on otherwise unchanged leaves removed every VMM OOM in three 10-guest buffered write bursts, one per small size (9 of 30 guests killed without it); on larger guests the band engaged only once guest memory was full, with no throughput change beyond run variance. The daemon's own launch and adoption on real hosts are pending. A `high` count in `memory.events.local` shows the boundary was crossed, not how long a task slept. `memory.events.local` exposes high-boundary crossings for diagnosis.
