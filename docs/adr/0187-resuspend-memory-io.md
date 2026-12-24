# ADR 0187: Bound memory I/O when suspending a restored guest

Date: 2026-12-24 · Status: draft; prototype off by default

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
measurement and does not account for pressure on a larger VM. A separate field trace
observed 51 s at 16 GiB. The two environments are not interchangeable.

## Reflink plus Diff

[Pilot run 51476547602](https://github.com/briq-cloud/briqyard/actions/runs/51476547602)
used real `FICLONE` on the jail dataset, checked Firecracker 1.19.0, and a guest that
changed 16 MiB of RAM and a disk marker. Each memory file matched the Full from
the same paused guest byte for byte. All six merged pairs woke and passed the RAM
and disk checks. This is one round and a raw Firecracker test, not a daemon stop.

| RAM | Pause + reflink + durable Diff, tracked / untracked | Same-pause Full, tracked / untracked | Usable wake, tracked / untracked |
|---:|---:|---:|---:|
| 2 GiB | 0.228 / 0.317 s | 11.08 / 11.14 s | 0.144 / 0.140 s |
| 4 GiB | 0.432 / 0.544 s | 21.70 / 22.62 s | 0.143 / 0.150 s |
| 8 GiB | 0.787 / 0.942 s | 42.85 / 43.48 s | 0.157 / 0.156 s |

[Five-round run 51477543236](https://github.com/briq-cloud/briqyard/actions/runs/51477543236)
completed all 30 ordinary cells. Each used a real reflink, matched Full byte for
byte, and woke with both markers intact. The separate eviction control later
timed out at a guest read and did not emit a page-state or byte-comparison receipt.

| RAM | Pause + reflink + durable Diff median, tracked / untracked | Same-pause Full median, tracked / untracked | Usable wake median, tracked / untracked |
|---:|---:|---:|---:|
| 2 GiB | 0.210 / 0.259 s | 10.81 / 10.83 s | 0.149 / 0.149 s |
| 4 GiB | 0.380 / 0.448 s | 21.25 / 21.71 s | 0.167 / 0.158 s |
| 8 GiB | 0.710 / 0.811 s | 43.47 / 43.37 s | 0.179 / 0.178 s |

At 8 GiB the tracked pause-plus-capture range was 0.708–0.716 s; untracked was
0.802–0.814 s. The reflink took about 0.68 s in both; the Diff call took a
median 0.027 s tracked and 0.130 s untracked. This sparse fixture is not a
measurement of tracking overhead during sustained guest work.

The pinned Firecracker source uses the KVM and device dirty bitmaps with tracking
enabled, and `mincore` residency otherwise. Residency is not a write set: clean
cached pages can be included, and Linux `mincore` can omit a swapped page after its
folio leaves swap cache. The pilot saw a dirty page enter swap in both modes, and
both images still matched, but did not establish the swap cache was empty. This
does not prove that untracked Diff preserves the dirty page after eviction. Jailed
VMMs use `memory.swap.max=0`; the eviction experiment is a negative control, not a
proposed host setting.

[Isolated control 51481041905](https://github.com/briq-cloud/briqyard/actions/runs/51481041905)
confirmed the counterexample at 2 GiB. The modified marker had a swapped PTE
and zero swap cache immediately before both Diff calls. With tracking the
reflink matched Full and woke with both markers in 0.116 s. Without tracking
the merged file omitted the marker and the guest did not wake successfully.
Both independent Full controls woke with both markers.

## Daemon timing

[Run 51485810195](https://github.com/briq-cloud/briqyard/actions/runs/51485810195):
ordinary suspend through the daemon on the disposable KVM fixture, with the
setting on and no balloon. All 15 restored cells had a successful Diff stage
and checked both RAM and disk markers across both wakes. The 15 cold stops
stayed Full. These five-round medians precede the interrupted-suspend recovery change.

| RAM | Cold Full stop | Restored tracked stop | Wake from the merged pair |
|---:|---:|---:|---:|
| 2 GiB | 0.833 s | 0.306 s | 0.199 s |
| 4 GiB | 1.351 s | 0.462 s | 0.180 s |
| 8 GiB | 2.503 s | 0.766 s | 0.186 s |

At 8 GiB the repeat stop ranged from 0.755 to 0.793 s. The median durable
Diff publication stage took 0.401 s and exit through notification took
0.343 s. The earlier Full baseline on this runner class was 34.02 s;
these were separate runs, not paired measurements.

## Prototype

Use tracked Diff only for ordinary suspend after a regular, jailed File restore
on Firecracker 1.19.0, with a known legacy no-balloon identity and a no-device
readback. Cold boots, adopted processes, named restores, nested guests, and
balloon-enabled guests do not get an epoch. The daemon pins the read-only
restore inode, never writes or changes ownership on it, and gives Firecracker
a reflink into a fresh scratch inode. An intervening snapshot consumes the epoch
before even trying to pause. Named snapshots and assignment checkpoints stay Full.

If cloning, writing, or publishing fails, remove any partial pair before taking
a fresh durable Full. Never let Full open a partial, same-length clone. Check the
merged inode and its length before publishing. Durable Diff writes into the clone.
Sync the files and directory renames before committing the suspended record.
The final artifacts are still `snap.state` and `snap.mem`, not a sparse Diff
to be applied at wake.

Record a transient intent before pausing. Before commit the original VMM owns
guest state, even if both files exist. Sync the record directory before killing
the VMM; on uncertain sync keep both the original process and the pair. Restart
resumes the exact original process before commit, or settles that process
and keeps the pair after commit. The intent is absent from the settled record.
Host or VMM loss before a durable pair exists cannot preserve volatile RAM.

## Safety and compatibility gates

Do not enable the setting on shared hosts. Verify daemon-loss recovery at
each changed phase and physical disk state against the unchanged path. A
failed save before record rename must preserve the running guest. A failed
directory sync after rename must not resume or kill it until a sync succeeds.
Verify actual device writes and measure tracking overhead during useful guest work.

For rollback, settle all suspend intents and remove the experimental config field
before starting the published 0.2.33 daemon. Verify that it wakes a pair produced by the prototype with the
same checked Firecracker binary. A changed Firecracker digest is already a
cold-boot fence. The raw Firecracker test is not a daemon rollback test.
