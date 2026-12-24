# ADR 0187: Bound memory I/O when suspending a restored guest

Date: 2026-12-24 · Status: draft; no change to snapshot behavior

## Problem

After a regular wake, Firecracker uses a private file-backed mapping for guest memory. The
daemon unlinks the memory file after loading it; the mapping retains the inode. The next
durable suspend writes a Full snapshot. Untouched pages then have to fault through the old
mapping while Firecracker writes the new file. Cold guests do not have that file-backed
mapping. This explains why the cost may depend on configured memory rather than working-set
size. It does not yet say how much time is in page faults versus writes or syncs.

## Measurement

Use the `resuspend` suite in `native firecracker`, on the checked Firecracker bundle and a
disposable KVM runner. Compare the same state at 2, 4 and 8 GiB: a cold guest's first stop, a
restored guest's stop, a sequential source read before stop, a populated source mapping before
stop, and a sequential read after wake. Do not turn off durability. The harness checks a
memory-only marker and disk checksum across both wakes and checks that Firecracker produced
new Full snapshots of the requested size.

Report stop and wake times, time spent prefetching, stage timings from ADR 0063, file bytes
and blocks, fault counters and RSS. Use separate traced runs to time ZFS mapped reads and
snapshot writes and syncs. A write syscall may include source-page faults: it is not a pure
storage-write timer. Traced timings are diagnostic, not part of the latency comparison.
The memory deltas are samples before process exit; Linux page-cache eviction is not proof
that ZFS's ARC is cold. The 16 GiB case needs a runner with room for the guest, the VMM
overhead and host reservations. The harness records a skip instead of overriding admission.

## Candidates

- Keep Full snapshots and prefetch. Count synchronous prefetch in stop time. For background
  prefetch, measure first usable wake, how much work a quick re-stop inherits, and the host
  memory impact. A cache miss or failed hint must not change the durable snapshot contract.
- Retain a base and share unchanged extents, then write tracked changes. A block clone only
  eliminates copying the base; it has no way to know which pages changed. Measure a real
  clone on the installed ZFS pool, not a byte-copy fallback reported as a clone.
- Evaluate Firecracker's developer-preview Diff snapshots. Do not publish a partially
  composed pair or present a sparse diff to the existing Full-snapshot loader. Verify device
  writes, discarded pages, interruption, and retained bases as well as ordinary guest writes.

## First results

[Run 51470757234](https://github.com/briq-cloud/briqyard/actions/runs/51470757234), published
0.2.33 with checked Firecracker 1.19.0, 4 vCPUs, Linux 7.0.0, ZFS with a 1 GiB ARC limit.
Five alternating rounds per size and mode. All 60 cells kept the memory-only marker and
disk checksum through both wakes. This was an idle, sparse guest, not a full working set.

| Guest RAM | Cold stop | Restored stop | Page population alone | Population + stop | Sequential read + stop |
|---:|---:|---:|---:|---:|---:|
| 2 GiB | 0.85 s | 8.68 s | 8.07 s | 8.82 s | 8.93 s |
| 4 GiB | 1.40 s | 17.06 s | 16.36 s | 17.61 s | 17.50 s |
| 8 GiB | 2.65 s | 34.02 s | 33.01 s | 35.57 s | 35.01 s |

At 8 GiB, restored stop ranged from 33.96 to 34.24 s. Pause was 0.21 ms, snapshot creation
33.71 s and process exit through notification 0.31 s (medians). The VMM incurred 2.09 million
major faults, against four after a cold boot. Populating the same source inode first reduced
that to zero and stop to 2.49 s, but took 33.01 s on its own. This isolates source-page
faults in this fixture; it does not show that every fault fetched data from physical disk.
The separate syscall trace failed to classify memory writes and syncs in this run.

Sequential reads after wake did not help: median repeat stop was 34.08 s at 8 GiB, after
0.91 s of reads. First wake with no prefetch took 0.26–0.37 s across the three sizes
(medians). The 8 GiB Full was about 56 MiB allocated on this sparse fixture. The file
mapping reached about 8 GiB of VMM RSS before exit in every mode, while the sampled host
minimum available memory remained about 12.6 GiB with the clean cache reclaimable.

A linear fit through 2/4/8 GiB projects 67.8 s at 16 GiB on this runner; it is not a
measurement and does not account for pressure on a larger VM.

## Safety and compatibility gates

Keep the existing commit boundary: durably prepare the complete state/memory pair before
publishing the suspended record, and kill the guest only after the suspended record is
durable. The running and cold-stop paths must not load stale files. Verify reboot recovery
and physical disk state against the unchanged path, including an interruption at every
modified phase. A rollback test uses the published 0.2.33 binary and the same checked
Firecracker binary; a changed Firecracker digest is already a cold-boot fence.

Do not ship prefetch based on these results. Next, test a reflinked scratch base plus
tracked Diff output against a reference Full of the same paused guest. Do not write into
the mapped base: it can be a hard link to a retained snapshot. An intervening Full resets
Firecracker's dirty epoch; exclude that path or prove the new base tracks it, and check
balloon discards and device writes explicitly. No runtime optimization is selected yet.
