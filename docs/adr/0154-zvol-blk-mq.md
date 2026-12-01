# ADR 0154: Guest zvols use blk-mq

Date: 2026-12-01 · Status: proposed

## Context

Firecracker opens guest drives buffered. Host page-cache writeback therefore reached each zvol as 4 KiB bios: about 450,000 in a 20-second capture on a staging host, with none larger. With OpenZFS 2.4.1's default `zvol_use_blk_mq=0`, each bio was its own ZFS transaction. On the encrypted pool, whose zvols have a 16 KiB volblocksize, each write below the 32 KiB `zfs_immediate_write_sz` was also logged as `WR_NEED_COPY`, so a guest flush wrote the data twice.

Scratch zvols on that host with `zvol_use_blk_mq=1` let the block layer merge writeback before ZFS saw it. The same buffered writers produced 15–20 times fewer transactions, no double write and about 50% more throughput. Under four writers, a neighbour's fsync p99 fell from a 0.5–8 second range to 0.43 seconds.

OpenZFS reads the global parameter once per zvol in `zvol_alloc`, stores it in `zv_zso->use_blk_mq`, and uses that copy to select the queue implementation (`module/os/linux/zfs/zvol_os.c:1404–1434`, tag `zfs-2.4.1`). `zvol_os_create_minor` calls `zvol_alloc` at lines 1655 and 1706–1707. It is not read only at module load, nor is it read again when a drive opens.

## Decision

The host bootstrap adds `zvol_use_blk_mq=1` to the `options zfs` line in `/etc/modprobe.d/briqyard-zfs.conf` and writes `1` to `/sys/module/zfs/parameters/zvol_use_blk_mq`. Zvols instantiated after the step use blk-mq immediately; the modprobe option preserves the setting across module loads and reboots. Firecracker, volblocksize and the other ZFS tunables stay unchanged.

## Consequences

- Existing zvols keep their queue mode until they are re-instantiated by a reboot, a pool re-import or volume re-creation. A host can therefore run a mix of blk-mq and non-blk-mq zvols until every old minor has been replaced.
- Applying the bootstrap to a running host does not change an already allocated zvol's queue.
- Rollback writes `0` to the live parameter and uses a bootstrap without the modprobe option. Only zvols instantiated afterward revert; existing blk-mq zvols also need re-instantiation.

## Encrypted pool

The measurements above came from the encrypted staging pool. Request merging happens in the block layer above ZFS, so ZFS encryption receives the merged writes; the option does not change the encryption format or key handling.

Performance is not a data-integrity proof. Before rollout, staging must still run the normal lifecycle and discard checks, verify that fsync markers survive a VMM kill and a host reboot, and complete a 24-hour `fio --verify` soak on encrypted zvols.
