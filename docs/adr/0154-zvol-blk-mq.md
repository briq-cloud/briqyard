# ADR 0154: Guest zvols use blk-mq

Date: 2026-12-01 · Status: proposed

## Context

Firecracker opens guest drives buffered. A staging capture counted about 450,000 4 KiB bios reaching the zvols in 20 seconds, with none larger. With OpenZFS 2.4.1's default `zvol_use_blk_mq=0`, each bio was its own ZFS transaction. On the encrypted pool's 16 KiB-volblocksize zvols, these writes fell below the 32 KiB `zfs_immediate_write_sz`. They were logged as `WR_NEED_COPY`, so a guest flush wrote the data twice.

Scratch zvols with `zvol_use_blk_mq=1` let the block layer merge writeback before ZFS saw it. The same buffered-writer workload produced 15–20 times fewer transactions, no observed double write and about 50% more throughput. A neighbour's fsync p99 under four writers fell from a 0.5–8 second range to 0.43 seconds. The [research note](../research/2026-12-01-zvol-blk-mq.md) records the method, results and limits.

OpenZFS reads the global parameter once per zvol in `zvol_alloc`. It stores the value in `zv_zso->use_blk_mq` and selects the queue implementation (`module/os/linux/zfs/zvol_os.c:1404–1434`, tag `zfs-2.4.1`). `zvol_os_create_minor` calls `zvol_alloc` at lines 1706–1707. The parameter is not read only at module load or again when a drive opens.

## Decision

- **Enable blk-mq only on OpenZFS 2.4.1 or newer.** The bootstrap reads `/sys/module/zfs/version` and compares the numeric version, tolerating distribution suffixes. Older or unrecognized versions do not enable blk-mq and produce a warning.
- **Apply the setting persistently and live.** A supported host gets `zvol_use_blk_mq=1` on the `options zfs` line in `/etc/modprobe.d/briqyard-zfs.conf` and in `/sys/module/zfs/parameters/zvol_use_blk_mq`. Zvols instantiated after the step use blk-mq immediately; the modprobe option applies after later module loads and reboots.
- **Leave the rest of the IO path unchanged.** Firecracker, volblocksize and the other ZFS tunables stay as they are.

## Consequences

- Existing zvols keep their queue mode until a reboot, a pool re-import or volume re-creation. A host can run a mix of blk-mq and non-blk-mq zvols until every old minor has been replaced.
- Applying the bootstrap to a running host does not change an already allocated zvol's queue.
- Rollback pairs a live write of `0` with a bootstrap revision that drops the modprobe option. Later upgrades then leave it disabled. Only newly instantiated zvols revert; existing blk-mq zvols also need re-instantiation.
- On an older module, the bootstrap leaves blk-mq out of the persistent configuration and does not write its live parameter. The ARC setting still applies.

## Encrypted pool and durability

Merging happens in the block layer above ZFS, so encryption receives the merged writes. The option does not change the encryption format or key handling.

Older OpenZFS releases are excluded because blk-mq did not always commit flushes. In 2.2.2, `io_data_dir` classified a request as a write only when `op_is_write(req_op(rq))` was true (`include/os/linux/kernel/linux/blkdev_compat.h:681–695`). `REQ_OP_FLUSH` therefore took the read path (`module/os/linux/zfs/zvol_os.c:507–513`). A zero-length flush completed at lines 616–624 without reaching `zil_commit` at lines 245–247. [OpenZFS #17761](https://github.com/openzfs/zfs/issues/17761) documents this defect. OpenZFS 2.4.1 includes `REQ_OP_FLUSH` in `ZVOL_OP_IS_WRITE` at lines 475–482 and dispatches it to the write path at lines 505–519.

The measurements came from the encrypted staging pool, but performance is not a data-integrity proof. Before rollout, staging must still run the normal lifecycle and discard checks, verify that fsync markers survive a VMM kill and a host reboot, and complete a 24-hour `fio --verify` soak on encrypted zvols.
