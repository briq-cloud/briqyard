# A large index of cached disk pages

2027-01-02. GitHub hosted runners (x86_64, AMD, 4 vCPUs, 16 GB, kernel 7.0), the released 0.2.40 daemon with zvol disks, and the same daemon with the cap of ADR 0218. One new machine per attempt. "Sparse read": one 4 KiB block of every 256 KiB of the volume. "The cap" below is 64 MiB, up to [the last comparison](#64-mib-against-128-mib).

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

## 64 MiB against 128 MiB

The same runners and release, with each cap built in. A sparse read of 100 or 140 GiB, then the memory is taken. The ceiling is guest + 256, less the page tables a 16 GiB guest has more. Attempts per cap, killed:

| What takes the memory | 64 MiB | 128 MiB |
|---|---|---|
| a process in the cgroup, until 96 MiB are left beside the cache and the slab | 0/72 | 0/72 |
| every MiB of the guest's size resident, and 32 for the VMM, 12 and 14 GiB | 0/72 | 0/72 |
| the same, 12 GiB, no huge pages | 0/40 | 0/40 |
| the guest | 0/56 | 0/56 |
| the guest, while it reads at random | 0/24 | 0/24 |
| every MiB resident while a process in the cgroup reads the volume at random, 89,000 to 142,000 IOPS | 0/112 | 0/112 |

- The index standing when the memory was taken was at most 64 MiB with one cap and 125 MiB with the other. With reads going on it peaked at 71 and 133 MiB, and a drop took a median 0.36 and 0.49 s (443 and 600 ms at most); the least room left was 113 MiB with both.
- Page tables, both kinds: 40 to 46 MiB for 12 GiB, 48 to 54 for 14 GiB. All kernel memory but the reclaimable slab: 43 to 50, and 51 to 58.
- With every MiB resident, the least room left under the ceiling beside the page cache was 119 MiB and 102 MiB.

Random 8 KiB direct reads, 32 in flight, of a 56 GiB file by a 6 GiB guest with free memory, skewed (`zipf:1.1`), 300 s of warm-up and 90 s measured in one fio run. Reads per second, mean (lowest to highest):

| | 0.2.40 | 64 MiB | 128 MiB |
|---|---|---|---|
| runner with a steady disk, 4 rounds | 9,680 (8,933 to 10,117) | 6,893 (5,323 to 7,692) | 9,876 (9,594 to 10,324) |
| the same, median latency | 2.6 to 2.9 ms | 3.4 to 3.8 ms | 2.5 to 3.0 ms |
| second runner, 4 rounds | 4,493 (3,286 to 5,605) | 4,732 (4,150 to 6,144) | 3,927 (3,119 to 4,351) |

Two earlier rounds of the same case gave 7,233 and 9,486 with 0.2.40, 6,192 and 6,486 with 64 MiB, 9,495 and 7,572 with 128 MiB. The second runner's disk varied more between identical rounds than the daemons differ. Of 40 GiB, skewed, and of 40 or 56 GiB read uniformly, two rounds each showed no difference beyond that variation. Without a warm-up in the same run, skewed reads pick another hot set; with `--randrepeat=1` they replay the same offsets and overstate the cost.

The guest above reads around its own cache (`--direct=1`), so the host's cache is the only one. The same reads through the guest's page cache (32 readers, `psync`), by a guest that has used all its memory, 3 rounds on each of two runners, mean reads per second:

| | 0.2.40 | 64 MiB | 128 MiB |
|---|---|---|---|
| first runner | 8,386 | 8,508 | 8,512 |
| second runner | 13,628 | 13,569 | 13,747 |

The host held 165 to 210 MiB of cache in every cell: a guest whose memory is resident leaves its VMM's cgroup no room for more, whatever the cap.

A faster disk, without a VM: a `null_blk` device answering after 80 µs, read through the page cache in a 7 GiB cgroup, the drop rule applied by a script. One run each, thousands of reads per second:

| span, distribution | 0.2.40 | 64 MiB | 128 MiB |
|---|---|---|---|
| 40 GiB, uniform / skewed | 118 / 154 | 114 / 152 | 118 / 155 |
| 56 GiB | 117 / 157 | 114 / 147 | 106 / 158 |
| 150 GiB | 114 / 158 | 112 / 148 | 113 / 150 |

## Unwritten data

Separate from the records. A guest that has just written 1 GiB and then takes its memory was killed 9 times in 180, with 0.2.40 and with the cap, drop on and off, including 6 in 60 where the records stayed under the threshold and no drop ran. At the kill the cgroup's last file pages (100 to 450 MiB) were under writeback, in the reports that give the figure. Not addressed.

## Not measured

A real 16 GiB guest (it does not fit these hosts), Intel, and reads faster than above: a disk limit can allow more (ADR 0030).
