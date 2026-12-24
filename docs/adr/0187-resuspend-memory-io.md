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

## Safety and compatibility gates

Keep the existing commit boundary: durably prepare the complete state/memory pair before
publishing the suspended record, and kill the guest only after the suspended record is
durable. The running and cold-stop paths must not load stale files. Verify reboot recovery
and physical disk state against the unchanged path, including an interruption at every
modified phase. A rollback test uses the published 0.2.33 binary and the same checked
Firecracker binary; a changed Firecracker digest is already a cold-boot fence.

No candidate is selected yet.
