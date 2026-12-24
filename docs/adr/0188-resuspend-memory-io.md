# ADR 0188: Bound memory I/O when suspending a restored guest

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

## Prototype

`resuspend_diff` is off by default. When it is on, an ordinary suspend takes a tracked Diff into
a reflink of the file the guest was restored from.

| Restored from | Diff |
|---|---|
| its own suspend pair | yes |
| a named memory snapshot it was restored to | yes: the restored file is only read |
| a seed or a memory fork (an active clone) | yes: the shared memory is opened read-only, only the clone's reflink is written |
| cold boot, nested, balloon-enabled, gateway, template builder, warm or assigned slot | no: Full, and the restore tracks nothing |

- Only jailed File restores on Firecracker 1.19.0 with a known no-balloon identity and a
  no-device readback. Adopted processes stay Full, and taking a named snapshot is always Full.
- The daemon pins the read-only restore inode and never writes it or changes its ownership.
  An intervening snapshot consumes the epoch before even trying to pause.
- If cloning, writing or publishing fails, remove the partial pair, then take a fresh durable
  Full. A Full never opens a partial file of the same length. If that fails too, the guest is
  resumed under the 30 s bound below. Recovery removes the scratch copy a killed daemon left.
- Check the merged inode and length before publishing. Sync files and renames before committing
  the suspended record. The artifacts are still `snap.state` and `snap.mem`: no new format.
- The record holds a transient `resuspend_intent` from before the pause. Before commit the
  original VMM owns guest state, even if both files exist. On restart the daemon resumes that
  process before commit, or settles it and keeps the pair after commit. A guest that cannot
  resume, or does not answer it within 30 s, ends that one machine; it does not close spawning.

## Daemon results

Disposable KVM runner, setting on, no balloon.
[Run 51504160395](https://github.com/briq-cloud/briqyard/actions/runs/51504160395), medians of five.

| Guest RAM | Stop after a cold boot | Stop after a wake | Wake from the merged file | Stop after a wake, published 0.2.33 |
|---:|---:|---:|---:|---:|
| 2 GiB | 0.81 s | 0.30 s | 0.26 s | 8.68 s |
| 4 GiB | 1.32 s | 0.46 s | 0.24 s | 17.06 s |
| 8 GiB | 2.48 s | 0.76 s | 0.24 s | 34.02 s |

The last column is the earlier run above, not a paired measurement.

Seed clones, setting off and on,
[run 51504156997](https://github.com/briq-cloud/briqyard/actions/runs/51504156997), medians of three.

| Guest RAM | Stop | Off | On |
|---:|---|---:|---:|
| 2 GiB | first | 10.46 s | 0.33 s |
| 2 GiB | later | 10.89 s | 0.35 s |
| 2 GiB | first, after another clone stopped twice | 0.89 s | 0.39 s |
| 4 GiB | first | 20.79 s | 0.54 s |
| 4 GiB | later | 21.58 s | 0.55 s |
| 2 GiB | after a restore to a named memory snapshot (image machine) | 10.56 s | 0.35 s |

Runners differ: an [earlier run](https://github.com/briq-cloud/briqyard/actions/runs/51495140803)
measured 7.73 s off and 0.22 s on for the first row. The third row suggests that the baseline is
much lower when the host already caches the seed's memory, here from the other clone's stops.
All 12 cells left the seed's memory and state files with the same digest and inode, and a later
clone saw none of an earlier clone's writes. In 6 more cells a named snapshot's memory kept its
digest and inode, and restored to the same content again. 8 GiB clones are not measured: the
builder and one clone do not fit the runner.

## Cost of tracking

[Run 51490076272](https://github.com/briq-cloud/briqyard/actions/runs/51490076272), three rounds,
repeated by [run 51494891735](https://github.com/briq-cloud/briqyard/actions/runs/51494891735).
Both ran before the reflink moved off the async workers and before the resume bound.
The guest rewrites a quarter of its RAM.

| Median, off / on | 2 GiB | 4 GiB | 8 GiB |
|---|---:|---:|---:|
| Cold boot | 0.90 / 0.91 s | 1.13 / 1.15 s | 1.27 / 1.27 s |
| Wake | 0.29 / 0.27 s | 0.24 / 0.27 s | 0.26 / 0.27 s |
| First write pass | 4.88 / 5.07 s | 9.66 / 9.79 s | 20.01 / 19.38 s |
| Later write passes | 0.15 / 0.16 s | 0.29 / 0.29 s | 0.57 / 0.58 s |
| Stop after that work | 8.86 / 2.93 s | 19.84 / 5.62 s | 37.98 / 7.52 s |

A 2 GiB seed clone took 0.43 / 0.41 s. No cost of tracking shows above the run-to-run spread.
Stop time follows the memory changed since the wake: the gain shrinks as the guest rewrites more.
Data read from disk was intact after the next wake, but this check cannot tell a captured page
from one read again: see below.

## Rollback

The published 0.2.33 daemon woke the merged file of an image machine and of a seed clone, RAM
and disk intact, without a cold boot (run 51504160395). A changed Firecracker digest is already
a cold-boot fence.

Never go to an older daemon directly from one with the setting on: a suspend in flight at the
hand-over would be settled by killing its guest. First restart this daemon with the field
removed, check that no record holds `resuspend_intent`, then install the older one, which also
refuses the unknown field.

## Interruption

The daemon is killed at each phase, for an image machine and for a seed clone's first suspend,
and the save of the suspended record is made to fail once.
[Run 51504153519](https://github.com/briq-cloud/briqyard/actions/runs/51504153519) passed all 23
cases on both.

| Cut | Cases | Result |
|---|---:|---|
| before commit, and the failed save | 12 | same VMM resumed, RAM and disk intact |
| after commit | 4 | new pair kept; wake restored RAM and disk |
| VMM killed or hung too, before commit | 4 | guest ended without a suspend; disk intact, RAM lost |
| VMM killed or hung too, after commit | 3 | new pair kept |

The VMM-lost cases show something separate. A daemon that starts while a killed VMM is still
exiting can find its cgroup unsettled and refuse all new machines until its next start (2 of
the image machine's cases in this run). This ADR does not change that recovery check. The harness
records it and starts the daemon once more before checking the machine.

A VMM that stops answering between adoption and the resume is bounded by the 30 s above, shown
by a unit test, not by this harness.

## Before enabling

Keep it off on shared hosts until each of these is done.

- Compare a Diff against a Full of the same pause, byte for byte, with the deployed block queues:
  a device-only write to a clean page, and network and vsock traffic.
- Crash the host or the pool around the record's rename and its sync: a durable suspended record
  must always wake the matching RAM and disk.
- Hand over (SIGUSR2) and stop (SIGTERM) a busy host at deployment sizes, short of space, with
  the Full fallback: every guest settles or is reported.
- Settle what `snapshot_gb_hours` counts: it sums each file's blocks, so blocks shared with a
  seed are counted once per clone. Measure peak pool headroom with several clones.
- Keep the exact checked Firecracker artifact: `v1.19.0` names a version, not its patches.
- Not measured: a balloon (excluded), clones above 4 GiB, guests above 8 GiB, a full host under
  memory pressure.

Host or VMM loss before a durable pair exists cannot preserve volatile RAM.
