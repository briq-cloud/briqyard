# ADR 0215: Dropping the host's cache of a large machine's disks

Date: 2027-01-01 · Status: accepted; extends [ADR 0160](0160-vmm-page-cache-reclaim-before-ceiling.md) and [ADR 0213](0213-nested-vmm-headroom.md)

## Context

A VMM's ceiling is guest memory + 256 MiB. The guest's disks are cached by the host, inside that ceiling. The pages are reclaimed when the cgroup is full, but the kernel keeps a record of each evicted page (a shadow entry, in `slab_reclaimable`) and trims the records only past about 1.8 % of the whole cgroup, guest memory included: about 290 MiB at 16 GiB, more than the allowance. A large machine that reads or writes a wide span of its disks fills it and is killed at its own ceiling. [Measured](../research/2027-01-01-disk-cache-records.md): 12 GiB machines killed 2 times in 2 at their real ceiling under such a load, none with the drop.

## Decisions

**The daemon drops the host's cache of the machine's disks** (`POSIX_FADV_DONTNEED` on the root and volume zvols). The kernel writes what is dirty, evicts the clean pages and removes the records with them. A page that is dirty or being written stays, so nothing unwritten is lost. It costs no capacity and reaches running machines at the daemon's upgrade.

**Only when the records grow, on machines large enough to be killed for them.** A machine is watched when its page tables and the most records the kernel keeps can take more than half of the 256 MiB (from 6 GiB of guest memory). Every 100 ms the daemon reads the cgroup's `memory.events.local`; records are made by eviction, so only a cgroup that reclaimed has its `memory.stat` read. The disks are dropped once `slab_reclaimable` passes 32 MiB, again when it has grown by 32 MiB over what the drop left, and once a second while it stays above the threshold. A machine whose records grew by 4 MiB or more since its last look is looked at again 20 ms later. `disk_cache_drop_mb` sets the threshold; 0 turns the drop off.

**Nothing waits for a drop.** The watch is a thread of its own and each drop another, which hold no lock. A machine has one drop at a time. A drop that hangs or fails is that machine's alone; it is counted and tried again. `/metrics` counts drops, failures, the time they take, and the looks that found more than four times the threshold (`briqyard_disk_cache_behind_total`): a host whose drops do not keep up shows there.

**A larger ceiling is accepted for other machines too, and given to none.** A daemon that adopts an ordinary VMM finds it healthy at guest + 256 MiB or at guest + 256 MiB + 1/64 of guest memory (rounded up), and charges the live one (ADR 0213). If the drop does not keep up with a real server's disk, the next release can give the larger ceiling and still be rolled back.

## Consequences

- A guest that leaves memory free loses the host's cache of the blocks it reads again while its records grow. The next read comes from the disk, or from ZFS's own cache.
- A drop starts writing every dirty page of the disk, sooner than the kernel would have.
- A look costs tens of microseconds. A host of 256 GiB has at most about 40 watched machines: under 1 % of one core while none reclaims, about 2 % with all reclaiming, about 12 % with all growing fast.
- A machine smaller than 6 GiB keeps its cache: its records fit.
- A guest with free memory can hold a large index of cached pages, over the allowance, without harm and without a drop: nothing is reclaimed. The first reclaim leads to the drop, which has until the cache is used up. Measured with the drop: no kill in 8 runs.
- The threshold is not a bound: the records pass it by what the disk evicts during one look and one drop. How far on a real server's disk is not measured.
- Rejected: a larger ceiling for every machine now (1/64 of guest memory in capacity, and running machines would get it only if the daemon raised their live ceiling); `cache_type: Unsafe` or direct I/O for the drives (changes what a flush means or what a read costs for every machine); `vm.vfs_cache_pressure` and other host settings (they do not reach the records' trigger).
