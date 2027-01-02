# A large index of cached disk pages

2027-01-02. GitHub hosted runners (x86_64, AMD, 4 vCPUs, 16 GB, kernel 7.0), the released 0.2.40 daemon with zvol disks, and the same daemon with the cap of ADR 0218. One new machine per attempt. "Sparse read": one 4 KiB block of every 256 KiB of the volume.

## What the counter holds

After a sparse read with memory free, `slab_reclaimable` was 235 MiB over 100 GiB and 329 MiB over 140 GiB, with `pgsteal` 0 and no node holding only shadow entries: it is the index of live cached pages.

Reclaiming the pages (`memory.reclaim`), drop off:

| MiB of slab, 100 / 140 GiB | idle guest | guest holding most of its memory |
|---|---|---|
| after the sparse read | 235 / 329 | 235 / 329 |
| after every cached page is reclaimed | 42 / 55 | 206 / 217 |
| after a second reclaim | 8 / 8 | 181 / 181 |

With an idle guest the cgroup is small and the kernel trims the shadow entries. With a full one it keeps them.

## Killed, per attempt

A sparse read, then something takes the rest of the machine's memory. 12 GiB machines at guest + 240 MiB (the 16 MiB of page tables a 16 GiB guest has more) and at guest + 128; 14 GiB machines likewise.

| What fills it | 0.2.40, drop off | 0.2.40, drop on | With the cap |
|---|---|---|---|
| a process in the VMM's cgroup, 12 GiB | 24/24 | 1/24 | 0/40 |
| the same, 14 GiB | 16/16 | 0/7 | 0/32 |
| the guest, up to 2.4 GiB/s, 12 GiB | 0/48 | 0/26 | 0/32 |
| the guest, 14 GiB | | | 0/24 |
| the guest, while it reads at random | 0/48 | 0/42 | 0/24 |

- The process in the cgroup stands for a guest faster than these runners': 4 to 7 GiB/s against 0.2.40, up to 25 GiB/s against the cap, which leaves less to reclaim.
- Drop on, 0.2.40, counts the attempts where the index still stood when the memory was taken. Its smallest room left under the ceiling was 12 MiB.
- A guest never had all its memory resident: without the drop it came within 50 MiB of the lower ceiling.
- A 0.2.40 drop took 0.5 to 1.3 s with the whole cache standing. With the cap the median drop took 0.15 s.

## Disk speed

One 12 GiB machine holding nothing, 45 s per block, three alternating rounds, medians in IOPS.

| | drop off | 0.2.40 | with the cap |
|---|---|---|---|
| random 4k read, 8 GiB file | 5294 | 5334 | 5333 |
| random 4k read, 140 GiB of the volume | 20357 | 19631 | 19393 |
| random 4k write + fsync, 100 GiB file | 4733 | 4653 | 4645 |

The 140 GiB were never written, so a read the cache does not answer is cheap here. The cap's 7 or 8 drops per 45 s left 0 to 0.3 GiB of cache where 3 GiB stood without a drop: on written data those hits become disk reads.

Reads by a process in the cgroup reached 149,000 IOPS. With a full guest the records peaked at 87 MiB with 0.2.40 and 70 with the cap, 281 without a drop. No faster disk was measured.

## Unwritten data

Separate from the records. A guest that has just written 1 GiB and then takes its memory was killed 9 times in 180, with 0.2.40 and with the cap, drop on and off, including 6 in 60 where the records stayed under the threshold and no drop ran. At the kill the cgroup's last file pages (100 to 450 MiB) were under writeback, in the reports that give the figure. Not addressed.

## Not measured

A real 16 GiB guest (it does not fit these hosts), Intel, and disks faster than above.
