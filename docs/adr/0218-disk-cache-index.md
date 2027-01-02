# ADR 0218: A large index of cached pages is dropped before any reclaim

Date: 2027-01-02 · Status: accepted; extends [ADR 0215](0215-disk-cache-records.md)

## Context

ADR 0215 drops a large machine's disk cache only once the cgroup reclaims, and takes the index of cached pages standing before that as harmless. It is not. Evicting the pages leaves a record in the same nodes, and the kernel keeps those records up to about 1.8 % of the cgroup. A guest that reads sparsely over 100 GiB with memory free holds a 235 MiB index, over 140 GiB a 329 MiB one. Once the guest takes that memory, only the drop can free it, and the drop has until the cached pages are used up. [Measured](../research/2027-01-02-disk-cache-index.md): it took 0.5 to 0.8 s on 1.6 to 2.3 GiB of cache against a process filling the cgroup at 4 to 5 GiB/s, which was killed once in 24 times with the drop on.

## Decisions

**The disks are also dropped once `slab_reclaimable` passes twice `disk_cache_drop_mb` (64 MiB), whether or not anything was reclaimed.** The index then no longer waits for the first reclaim, so how fast the guest takes its memory no longer decides what is left. 64 MiB is a trigger, not a ceiling: the index passes it by what is read during one look and one drop, and pages not yet on disk keep theirs. Nothing else about the drop changes.

**64 MiB.** A node covers 256 KiB of disk, so such an index means cached pages spread over more than about 28 GiB of disk. Reads confined to 28 GiB of a disk do not reach it. Twice the threshold, so that the allowance keeps room for a 16 GiB machine's page tables (64 MiB) and its VMM.

**A fast growing index is looked at again 20 ms later,** reclaim or not.

## Consequences

- A machine that reads at random over more than about 28 GiB of disk with memory free keeps little of the host's cache. It loses the share of reads that cache answered, about its size over the span read. ZFS's own cache stays.
- A drop starts writing dirty pages, now also on a machine that reclaims nothing.
- `disk_cache_drop_mb: 0` turns both off.
- Not covered: a VMM killed because unwritten pages cannot be reclaimed until they are on disk. It happens with and without the drop ([measured](../research/2027-01-02-disk-cache-index.md)).
- Rejected: a larger ceiling (capacity, and it does not bound an index that grows with the disk); dropping only part of a disk (the pages and their index are what fills the allowance).
