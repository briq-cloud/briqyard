# Zvol blk-mq measurements (2026-12-01, ADR 0154)

This note records staging investigations of guest writeback, the zvol blk-mq path and encrypted-pool durability. The raw per-run samples are not in the repository, so the ranges below are not a reproducible benchmark harness.

## Setup

- OpenZFS 2.4.1 on one staging host.
- An encrypted pool with 16 KiB-volblocksize zvols and the default 32 KiB `zfs_immediate_write_sz`.
- Firecracker 1.17 with its `Writeback` drive cache. Guest drives therefore use the host page cache rather than host `O_DIRECT`.
- Four buffered writers with periodic flushes beside a neighbour issuing 4 KiB writes and fsyncs.
- Scratch zvols for the control (`zvol_use_blk_mq=0`) and blk-mq (`zvol_use_blk_mq=1`) arms. Existing zvols were not re-instantiated in place.

The measurements isolate the zvol queue mode. Firecracker, volblocksize and the other ZFS parameters stayed unchanged. The blk-mq arm used a zvol created after enabling the parameter.

## Bio shape

A 20-second bpftrace capture counted bios reaching the zvols by size. Buffered writeback produced 410,000–474,000 bios per capture, all 4 KiB. No larger bio reached the zvol in the default arm.

With the default non-blk-mq queue, OpenZFS sets `QUEUE_FLAG_NOMERGES`. Each 4 KiB bio became its own ZFS transaction and a partial-block operation on the 16 KiB zvol. Because it was below `zfs_immediate_write_sz`, the ZIL logged it as `WR_NEED_COPY`: once into the intent log for the flush and again through the ordinary transaction-group write.

## Writer and neighbour results

The following figures are the ranges reported from the staging sessions. They are not paired per-run observations, so their endpoints do not support a new ratio. “Double write” is an observation of this workload's ZIL behavior, not a guarantee about every request size.

| Buffered-writer arm | Neighbour fsync p99 | ZFS transactions in 25 s | Double write observed | Writer throughput |
|---|---:|---:|---|---:|
| Default zvol queue | 0.5–8.1 s across two sessions | about 1.5 million | Yes | 41–51 MB/s |
| `zvol_use_blk_mq=1` | 0.43 s | 65,000–99,000 | No | 60–90 MB/s |

With blk-mq, the block layer merged writeback into larger requests before ZFS received them. The workload produced 15–20 times fewer ZFS transactions, the observed double write disappeared and writer throughput rose by about 50%.

This did not remove the shared sync-write queue or the physical device's flush cost. Under four heavy flushers, the neighbour's median fsync latency remained about 300 ms on the measured device.

## Cross-host results and trade-offs

With the default `zvol_blk_mq_blocks_per_thread=8`, four small buffered writers ran beside direct-IO and buffered-and-fsync neighbours in six alternating arms per cell. On both staging hosts, the buffered-and-fsync neighbour improved by 2–3× at p99 and by 2–6× in IOPS.

The direct-IO result depended on the device. On the SN720 host, p99 regressed from 16 ms to 75 ms. On the PM9A1 host, it improved. This leaves a device-dependent fairness problem for separate work.

Lower blocks-per-thread values did not remove the SN720 direct-IO regression:

| Blocks per thread | Direct-IO neighbour p99, stock → blk-mq | Buffered+fsync neighbour p99, stock → blk-mq |
|---:|---:|---:|
| 8 | 16 → 75 ms | 868 → 283 ms |
| 4 | 23 → 84 ms | 776 → 325 ms |
| 2 | 20 → 75 ms | 633 → 294 ms |
| 1 | 37 → 387 ms | 759 → 2,085 ms |

At 1, no logged write in the buffered arm reached the 32 KiB indirect-write threshold. The default 8 therefore remains the best of the tested choices, despite its direct-IO cost on that device.

A lone 1-vCPU 4 KiB queue-depth-32 random-write probe regressed from 1.9 ms to 2.4 ms median p99, lowering the IO score. In contrast, the 20 GiB sequential write was 20–28% faster.

## Durability constraint on older OpenZFS

[OpenZFS #17761](https://github.com/openzfs/zfs/issues/17761) reports that blk-mq flush, FUA and discard requests could take the read path. Source inspection confirms the flush case in 2.2.2:

1. `io_data_dir` treated only `op_is_write(req_op(rq))` as a write. `REQ_OP_FLUSH` did not satisfy it (`include/os/linux/kernel/linux/blkdev_compat.h:681–695`).
2. `zvol_request_impl` used that result to choose the read or write path (`module/os/linux/zfs/zvol_os.c:507–513`).
3. A zero-length request on the read path completed successfully at lines 616–624. It did not reach `zvol_write` and its `zil_commit` at lines 245–247.

OpenZFS 2.4.1 routes `REQ_OP_FLUSH` through `ZVOL_OP_IS_WRITE` (`zvol_os.c:475–482,505–519`), and `zvol_write` commits the ZIL at lines 211–219. ADR 0154 therefore sets a conservative 2.4.1 floor rather than enabling blk-mq on older modules.

## Encrypted-pool durability and release gate

The later durability runs used aes-256-gcm encrypted pools:

- A forced reboot preserved 22,285 of 22,285 acknowledged fsync markers.
- A VMM `kill -9` preserved 16,740 of 16,740 acknowledged markers.
- A 158 GiB-per-guest `fio --verify` soak completed with 0 errors.

A forced reboot is separate evidence from a graceful reboot and from `fio --verify`; the last two do not exercise host-crash flush ordering.

The release gate is one staging host passing a 24-hour `fio --verify` soak and a scrub at the exact candidate head. The earlier 158 GiB-per-guest run does not substitute for that gate.
