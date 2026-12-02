# ADR 0159: Guest zvols use blk-mq

Date: 2026-12-02 · Status: proposed

## Context

Firecracker opens guest drives buffered. A staging capture counted about 450,000 4 KiB bios reaching the zvols in 20 seconds, with none larger. With OpenZFS 2.4.1's default `zvol_use_blk_mq=0`, each bio was its own ZFS transaction. On the encrypted pool's 16 KiB-volblocksize zvols, these writes fell below the 32 KiB `zfs_immediate_write_sz`. They were logged as `WR_NEED_COPY`, so a guest flush wrote the data twice.

Scratch zvols with `zvol_use_blk_mq=1` let the block layer merge writeback before ZFS saw it. The same buffered-writer workload produced 15–20 times fewer transactions, no observed double write and about 50% more throughput. The [research note](../research/2026-12-01-zvol-blk-mq.md) records the measurements and their limits.

OpenZFS reads the global parameter once per zvol in `zvol_alloc`. It stores the value in `zv_zso->use_blk_mq` and selects the queue implementation (`module/os/linux/zfs/zvol_os.c:1404–1434`, tag `zfs-2.4.1`). `zvol_os_create_minor` calls `zvol_alloc` at lines 1706–1707. The parameter is not read only at module load or again when a drive opens.

## Decision

- **Enable blk-mq only on OpenZFS 2.4.1 or newer.** The bootstrap reads `/sys/module/zfs/version` and compares the numeric version, tolerating distribution suffixes. Older or unrecognized versions do not enable blk-mq and produce a warning.
- **Keep the module's default `zvol_blk_mq_blocks_per_thread=8`; do not set it in the bootstrap.** On a 16 KiB zvol, OpenZFS limits a request to volblocksize times this value (`zvol_os.c:1192–1198`). Eight gives margin above the 32 KiB indirect-write threshold. Lower values did not remove the direct-IO regression below, and a value of 1 prevented useful merging. This value is inherited from the loaded module, not pinned by the host configuration.
- **Apply the setting persistently and live.** A supported host gets `zvol_use_blk_mq=1` on the `options zfs` line in `/etc/modprobe.d/briqyard-zfs.conf` and in `/sys/module/zfs/parameters/zvol_use_blk_mq`. Zvols instantiated after the step use blk-mq immediately. The modprobe option applies after later module loads and reboots.
- **Give operators a host opt-out.** `BRIQYARD_ZVOL_BLK_MQ=0` writes an explicit persistent and live `0`. Values other than `0` and `1` are refused before host changes.
- **Leave the rest of the IO path unchanged.** Firecracker, volblocksize and the other ZFS tunables stay as they are.

## Evidence and trade-offs

On both staging hosts, a buffered-and-fsync neighbour beside four writers improved by 2–3× in p99 latency and by 2–6× in IOPS. The 20 GiB sequential write improved by 20–28%.

The gains are not uniform. A direct-IO neighbour on the SN720 staging host regressed from 16 ms to 75 ms at p99. It improved on the PM9A1 host, so this residual fairness problem is device-dependent and needs separate follow-up. A lone 1-vCPU 4 KiB queue-depth-32 random-write probe regressed from 1.9 ms to 2.4 ms median p99 latency, lowering the IO score. The decision accepts these costs for the multi-writer and sequential-write gains; the per-host override is the immediate escape hatch.

## Consequences

- Existing zvols keep their queue mode until a reboot, a pool re-import or volume re-creation. A host can run a mix of blk-mq and non-blk-mq zvols until every old minor has been replaced.
- Applying the bootstrap to a running host does not change an already allocated zvol's queue. This applies in both directions: the override affects only newly instantiated zvols too.
- Rollback runs the bootstrap with `BRIQYARD_ZVOL_BLK_MQ=0`. The setting remains `0` across module loads and reboots. Supply the override on every bootstrap that must keep the host opted out; omitting it restores the default behavior on a supported module.
- A fleet host upgrade applies the default enable during its activate phase, but its environment has no field for this override. Run `bootstrap-host.sh` directly with `BRIQYARD_ZVOL_BLK_MQ=0` to opt such a host out or to revert it after an upgrade.
- On an older module without the override, the bootstrap leaves blk-mq out of the persistent configuration and does not write its live parameter. The ARC setting still applies.

## Encrypted pool and durability

Older OpenZFS releases are excluded because blk-mq did not always commit flushes. In 2.2.2, `io_data_dir` classified a request as a write only when `op_is_write(req_op(rq))` was true (`include/os/linux/kernel/linux/blkdev_compat.h:681–695`). `REQ_OP_FLUSH` therefore took the read path (`module/os/linux/zfs/zvol_os.c:507–513`). A zero-length flush completed at lines 616–624 without reaching `zil_commit` at lines 245–247. [OpenZFS #17761](https://github.com/openzfs/zfs/issues/17761) documents this defect. OpenZFS 2.4.1 includes `REQ_OP_FLUSH` in `ZVOL_OP_IS_WRITE` at lines 475–482 and dispatches it to the write path at lines 505–519.

Merging happens in the block layer above ZFS, so encryption receives the merged writes. The option does not change the encryption format or key handling. On aes-256-gcm encrypted pools, a forced reboot kept all 22,285 of 22,285 acknowledged fsync markers. A VMM `kill -9` kept all 16,740 of 16,740 markers. A 158 GiB-per-guest verify soak completed with 0 errors.

These results do not replace the release gate. Before release, one staging host must complete a 24-hour `fio --verify` soak and a scrub at the exact candidate head.
