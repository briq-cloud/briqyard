# What fills an ordinary VMM's allowance

2027-01-01. GitHub hosted runners (x86_64, AMD, kernel 7.0), the real daemon with zvol disks, guest memory resident, one new machine per arm. 16 GiB machines do not fit these hosts: the arms at "ceiling short" give a machine guest + 160 MiB, which leaves its size the margin guest + 256 leaves 16 GiB.

## Cause

The 256 MiB holds the host's page tables (4 MiB per GiB of guest), the page cache of the guest's disks, and the kernel's shadow entries for pages evicted from that cache. `mm/workingset.c` trims shadow entries only past one node per eight pages of the cgroup, about 1.8 % of it. Random reads over a wide disk reached 159 MiB of them at 8 GiB and 223 MiB at 12 GiB.

## Burst, kills per runs

| Ceiling | 8 GiB nothing | 8 GiB drop | 12 GiB nothing | 12 GiB drop |
|---|---|---|---|---|
| guest + 256 | 0/2 | 0/2 | 2/2 | 0/2 |
| guest + 160 | 2/2 | 0/2 | 1/2 | 0/2 |
| guest + 256 + 1/64, no drop | 0/2 | | 0/2 | |

Drop here: a script, every second or past 64 MiB of reclaimable slab.

## The daemon's own drop

Same hosts, the daemon of ADR 0215 at its defaults. Each burst also wrote and verified a file, and checksummed 1 GiB written without a flush before the burst, after it and after a stop and start.

| | 8 GiB | 12 GiB |
|---|---|---|
| burst, killed, drop on (guest + 256 and guest + 160) | 0/4 | 0/4 |
| burst, killed, drop off (guest + 160) | 1/1 | 1/1 |
| records at their peak in a 60 s burst, MiB, drop on / off | 32 / 155 | 34 / 155 |
| drops in a burst, failed, behind | 4 to 6, 0, 0 | 4 or 5, 0, 0 |

Every checksum matched and no write failed verification.

A second case: the guest leaves its memory free while its disk is read wide, then fills it at once. The host's cache is then large, sparse and under no pressure, and its index, counted in the same `slab_reclaimable`, reached 228 to 368 MiB, more than the allowance, with nothing reclaimed and so nothing dropped. The fill starts the reclaim that turns that index into shadow entries, and the drop.

| Filling after a wide read | 8 GiB | 12 GiB |
|---|---|---|
| killed, drop on | 0/4 | 0/4 |
| killed, drop off | 0/2 | 1/2 |

One look in each run with the drop found more than four times the threshold: the index that was already there.

Disk speed with the daemon's drop, medians of 3 alternating blocks on one machine, off / on, guest memory full. A block with the drop on had 12 or 13 drops, none behind, and about 0.1 s in each.

| IOPS unless said | 8 GiB | 12 GiB |
|---|---|---|
| random 4k read over the whole disk | 16385 / 16376 | 16395 / 16369 |
| random 4k read, 3 GiB file | 9545 / 8352 | 4471 / 4595 |
| random 4k read, 64 MiB file | 16799 / 16204 | 16257 / 16446 |
| random 4k write + fsync | 8121 / 8025 | 5915 / 9227 |
| mixed 16k, read | 2176 / 2267 | 1616 / 1572 |
| sequential read, MiB/s | 91 / 77 | 68 / 66 |
| start to first command after a suspend, ms | 323 / 306 | 440 / 414 |

Identical blocks differ by as much as these columns (the 3 GiB file without the drop spans 8171 to 10573 at 8 GiB; writes without it 5076 to 9029 at 12 GiB).

## Cost of a look

Opening, reading and closing a busy VMM's files, 500 times each, 10 ms apart: `memory.events.local` 15 to 20 µs on average (p99 under 50 µs), `memory.stat` 27 to 40 µs (p99 about 70 µs). For one watched machine, of one core: 0.02 % while it reclaims nothing (10 looks a second), 0.06 % while it reclaims, 0.3 % while its records grow fast (50 looks a second).

## Disk speed and wakes

With the script. Medians of 3 alternating blocks on one machine, drop off / every second, guest memory full.

| | 8 GiB | 12 GiB |
|---|---|---|
| random 4k read, IOPS | 6191 / 6316 | 5436 / 5371 |
| random 4k write + fsync, IOPS | 7073 / 7295 | 6589 / 6637 |
| mixed 16k, read IOPS | 1444 / 1385 | 2009 / 1940 |
| start to first command after a suspend, ms | 340 / 342 | 299 / 310 |

One pass took 0.15 to 0.8 s with a large slab, a few ms otherwise. Sequential reads varied by 30 % between identical blocks, so they say nothing here. The runners' disks do about 15k IOPS.
