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

## Disk speed and wakes

Medians of 3 alternating blocks on one machine, drop off / every second, guest memory full.

| | 8 GiB | 12 GiB |
|---|---|---|
| random 4k read, IOPS | 6191 / 6316 | 5436 / 5371 |
| random 4k write + fsync, IOPS | 7073 / 7295 | 6589 / 6637 |
| mixed 16k, read IOPS | 1444 / 1385 | 2009 / 1940 |
| start to first command after a suspend, ms | 340 / 342 | 299 / 310 |

One pass took 0.15 to 0.8 s with a large slab, a few ms otherwise. Sequential reads varied by 30 % between identical blocks, so they say nothing here. The runners' disks do about 15k IOPS.
