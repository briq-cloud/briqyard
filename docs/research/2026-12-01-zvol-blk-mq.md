# Zvol blk-mq measurements (2026-12-01, ADR 0154)

This note records a staging investigation of small guest-writeback bios and the zvol blk-mq path. It is not a host crash-durability test. The raw per-run samples are not in the repository, so the ranges below are not a reproducible benchmark harness.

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

## Durability constraint on older OpenZFS

[OpenZFS #17761](https://github.com/openzfs/zfs/issues/17761) reports that blk-mq flush, FUA and discard requests could take the read path. Source inspection confirms the flush case in 2.2.2:

1. `io_data_dir` treated only `op_is_write(req_op(rq))` as a write. `REQ_OP_FLUSH` did not satisfy it (`include/os/linux/kernel/linux/blkdev_compat.h:681–695`).
2. `zvol_request_impl` used that result to choose the read or write path (`module/os/linux/zfs/zvol_os.c:507–513`).
3. A zero-length request on the read path completed successfully at lines 616–624. It did not reach `zvol_write` and its `zil_commit` at lines 245–247.

OpenZFS 2.4.1 routes `REQ_OP_FLUSH` through `ZVOL_OP_IS_WRITE` (`zvol_os.c:475–482,505–519`), and `zvol_write` commits the ZIL at lines 211–219. ADR 0154 therefore sets a conservative 2.4.1 floor rather than enabling blk-mq on older modules.

## Verification still required

These performance measurements do not prove integrity on the encrypted pool. Before rollout, staging must still:

- pass lifecycle and discard checks;
- prove fsync markers survive a VMM kill and a host reboot;
- complete a 24-hour `fio --verify` soak on encrypted zvols.

A host crash-consistency test is separate evidence from a graceful reboot and from `fio --verify`; neither of those alone exercises flush ordering through a host crash.
