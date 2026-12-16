# VMM page cache: a soft reclaim boundary before the hard ceiling

2026-12-01 · Design review for [ADR 0160](../adr/0160-vmm-page-cache-reclaim-before-ceiling.md) · Status: static analysis; runtime qualification pending

## Reported incident

Firecracker opens a zvol-backed guest drive buffered. Buffered block-device folios are charged to the writer's VMM jail cgroup. Before this change, a reported reproduction with a 128 MiB guest repeatedly produced local cgroup OOM evidence and restarted the machine. Disk bandwidth throttling alone did not contain the charge. This observation comes from the issue's unpatched-daemon incident report, not from a run of this design.

## Kernel facts checked

The design review traced Linux v7.0 sources; it did not execute a kernel reproduction.

- The block-device superblock enables cgroup writeback with `SB_I_CGROUPWB` (`block/bdev.c`; `inode_cgwb_enabled` in `include/linux/backing-dev.h`). A zvol uses this block-device path. Block-device buffered writes therefore have both per-page memcg attribution and writeback support; they are not limited to the named filesystem list in the high-level cgroup guide.
- `mem_cgroup_wb_stats` uses ratelimited memcg-stat flushing. Dirty throttling can act on counters about two seconds old. At 94 MiB/s, roughly 240 MiB of headroom can fill in about 2.5 seconds, consistent with an intermittent hard-limit hit. This timing match is a hypothesis, not an OOM-dump proof.
- Hard-limit reclaim skips dirty file folios and does not wait for writeback (`mm/vmscan.c`). Waking flushers does not guarantee progress before the group OOM path.
- `mem_cgroup_handle_over_high` uses the precise usage counter. Above high, reclaim runs first, then a charging thread can sleep. `calculate_high_delay` grows the penalty quadratically with relative overage, ignores penalties below 10 ms and caps one batch at two seconds. High also reduces the dirty threshold because headroom uses the lower of high and max.
- Anonymous VMM memory cannot be reclaimed with `memory.swap.max=0`. High can therefore throttle a vCPU fault as well as a buffered writer. A transient stall while dirty folios are written back is intended back-pressure; a persistent stall would need non-reclaimable use above high after reclaim.
- `memory_high_write` gained `O_NONBLOCK` support in Linux 6.16: the value changes without synchronous reclaim in the writer. Older kernels retain blocking semantics. The jailer writes high on a new, nearly empty leaf; adoption uses the nonblocking open because a live leaf can already be above its new boundary.

Sources: [cgroup-v2 memory.high](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory-interface-files), [memcontrol.c](https://github.com/torvalds/linux/blob/v7.0/mm/memcontrol.c), [vmscan.c](https://github.com/torvalds/linux/blob/v7.0/mm/vmscan.c), [bdev.c](https://github.com/torvalds/linux/blob/v7.0/block/bdev.c), [backing-dev.h](https://github.com/torvalds/linux/blob/v7.0/include/linux/backing-dev.h).

## The 64 MiB band

With the unchanged hard allowance of guest + 256 MiB, high is guest + 192 MiB. `64 * (64 / high)^2` gives the approximate pre-cap sleep in seconds per 64-page charge batch before applying the 10 ms floor and two-second cap:

| Guest MiB | High MiB | Band as share of high | Indicative sleep at the hard ceiling |
|---:|---:|---:|---:|
| 128 | 320 | 20.0% | 2 s, capped |
| 512 | 704 | 9.1% | 0.53 s |
| 2048 | 2240 | 2.9% | 52 ms |
| 4096 | 4288 | 1.5% | 14 ms |
| 8192 and above | ≥ 8384 | ≤ 0.8% | 0 ms: below the floor, so skipped |

These are kernel-formula calculations, not measured disk throughput. Reclaim and writeback normally reduce usage before the worst case. Once high exceeds about 5120 MiB (guest memory around 4.9 GiB), the computed penalty for a nominal 64-page batch at the hard ceiling is at most 10 ms and the throttle sleeps zero time; the kernel multiplies the penalty by the pages a task accumulated over high, so a larger batch can still sleep. The band is material on small guests; on large ones it is mostly earlier reclaim and a lower dirty threshold.

The Sync drive engine charges buffered writes on Firecracker's device-model event-loop thread. That same thread serves virtio-net, vsock and the Firecracker API, so high delays can stall guest network, exec, probes and daemon calls. Stalled writeback can already delay this thread through dirty throttling; qualification must compare the new worst-case latency and restart behavior rather than treating throughput alone as success.

A larger band reduces the remaining non-reclaimable allowance and was rejected. A larger hard allowance only delays an unbounded cache fill and would change versioned fleet admission. Charging admission at high would under-reserve a legitimate hard-ceiling band. Per-device BDI limits, workload-specific rate caps and host-global dirty settings add policy without fixing the same local attribution problem.

## Evidence still required

Run the buffered-write reproduction against an exact daemon build: no VMM OOM kills in ten runs on the three smallest catalog sizes and no material lone-writer throughput regression. Include a full-memory large guest, record `memory.current`, the non-reclaimable components of `memory.stat`, the `high` count in `memory.events.local`, and any stalls. Check launch, restart and both daemon hand-over directions on real cgroups. Until then, efficacy and performance remain unproven; direct drive I/O stays the follow-up if this mitigation is insufficient.
