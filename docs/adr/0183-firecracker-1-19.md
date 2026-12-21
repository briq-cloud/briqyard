# ADR 0183: Firecracker 1.19: the checked series on the threaded block device, `block_queues`

Date: 2026-12-21 · Status: proposed; amends ADR 0037 (Firecracker 1.17) and ADR 0087 (checked against the new CPUID normalization)

## Context

Every host runs a checked build of Firecracker v1.17.0: the upstream commit plus a two-patch series that makes block preparation fallible, so a failed flush aborts a snapshot before any output is opened (`hack/firecracker/`). Firecracker 1.19.0 (2026-12-16) rewrote the virtio-block device: an optional `num_queues` moves each queue onto a host worker thread of its own, off the VMM thread that also answers vsock. It also brings fixes for what suspend and wake depend on (registers, MSRs and CET of a restored machine, TSC offsets, a rate limiter that could hang a drive, vsock stalls and pile-ups) and, by upstream's own figure (its #6388, on Linux 6.18 hosts, with a delay that remains on Intel), a create and restore 20-50 ms faster; not measured here. Upstream's `prepare_save` still logs an fsync failure and goes on, so the series is still needed; it did not apply.

## Decisions

**The series is ported to v1.19.0** (base `2877ca6`). A pause of a threaded worker has a checked variant (`PauseChecked`) whose reply carries the flush result across the control channel; the worker that flushes is the last one, as upstream's pause, and the others drain. Every failure of a drain, a flush or the completion queue reaches `prepare_snapshot_checked`, the same entry the device manager calls before it saves any transport state. The inline (no `num_queues`) path is the 1.17 one. The negative control moved to the new flush site, and new tests cover the threaded device with one and two queues, a real fsync failure on a worker thread included. The toolchain pin stays 1.97.0: the release workflow builds the init with it (ADR 0101), and 1.19.0 builds, passes clippy with `-D warnings` and its tests on it.

**A host setting, `block_queues`, sets the queues of every writable drive.** Absent, a drive has no `num_queues`, as before. Set, a drive gets that many queues, never more than the machine's vCPUs (Firecracker refuses more). It applies at a machine's next cold boot; a snapshot keeps the count it was taken with, so changing it needs no migration and a suspended machine wakes with the topology it slept with. It is not part of the boot identity for that reason. The read-only config and modules drives stay on the VMM thread.

**Snapshots across the bump are already fenced.** A memory snapshot loads only under the `vmm_version` and the VMM binary digest that took it (ADR 0027, `BootIdentity.vmm_sha256`), and 1.19 moves the snapshot data version to 13.0.0. After the upgrade every suspended machine boots cold on its disks, and every warm slot, seed and named template is cold-only until sealed again with the new VMM. The upgrade test (`native-ci-upgrade.sh`) now expects that: a changed Firecracker version or binary means a cold boot with no `resumed` event and a refused clone of a seed sealed before, an unchanged one the memory resume and an accepted clone as before. A suspended machine falls back to a cold boot; a named seed or template is refused with a client error, because its snapshot is the only thing it holds. The pull-request `native-upgrade` job installs the previous release's 1.17 bundle on both sides, so it exercises the unchanged branch; the changed branch runs in the release workflow's rehearsal, on the candidate's own artifacts, before the draft is created. Running machines keep their 1.17 process until their next start.

**ADR 0087's template is unchanged.** It is a custom CPU template of CPUID modifiers (leaf 0x1 ECX bit 5, leaf 0x80000001 ECX bit 2, leaf 0x8000000A), and 1.19 changes neither the template format nor those leaves. Normalization runs after the template. #6456 sets leaf 0xB (and 0x1F) subleaf 1 `EAX[4:0]` to 6 for every machine with the topology a guest reports unchanged, and #6548 hides the PMU from guests on AMD hosts (leaf 0x80000001 ECX bits 23, 24 and 28, leaf 0x80000022): neither is a bit the template sets. The template hash in the boot identity covers the template as sent, not the normalized CPUID.

**The jailer is approved by digest.** A daemon starts machines only through a jailer whose exact build it knows (ADR 0068). The 1.19.0 jailer, upstream's and the checked bundle's, is added with the audit of its diff from 1.17.0, which leaves the attach before the fork alone. Without it a host upgraded to this bundle would stay in `recovery_unresolved`. A checked bundle whose jailer differs from the approved digest fails the release rehearsal rather than a host.

**vsock ports.** #6315 refuses guest-initiated connections to ports in `[2^30, 2^31)`. The init listens on 7421 and 7422.

## Measurements

`native firecracker`, on the checked bundle of one `firecracker-checked` run (50890685137) and the daemon of main: a GitHub-hosted 4 vCPU runner with nested KVM, so the figures compare the settings with one another, not with a production host. The flood run is 50922230682. Each cell is a 4 vCPU machine with a volume under a guest flood: four direct 4 KiB random read/write workers at depth 64 each and a direct 1 MiB sequential writer at depth 32. 2000 `exec true` calls are timed from the client, three rounds per setting in rotating order. Every cell is `valid` (the guest saw the expected queue count, disk I/O was in flight before the first exec, fio was still running after the last exec, and both job groups reported nonzero I/O, no errors and a runtime of at least 90% of the exec window) and no exec failed: 12 cells, 24000 execs.

| `block_queues` | p50 | p95 (3 rounds) | slowest exec (3 rounds) | flood 4k IOPS | flood sequential MiB/s |
|---|---|---|---|---|---|
| off | 5-6 ms | 85-129 ms | 7.1, 8.7, 7.8 s | 990-1095 | 67 |
| 1 | 5-6 ms | 8-15 ms | 0.16, 0.66, 0.28 s | 1100-4539 | 20-71 |
| 2 | 5-7 ms | 12-17 ms | 0.23, 0.29, 0.27 s | 991-3375 | 39-80 |
| 4 | 5-6 ms | 13-16 ms | 0.84, 0.58, 0.29 s | 1544-5421 | 33-84 |

Across matched rounds, enabling the queues made the exec p95 5.3 to 13 times lower and the slowest exec 8.5 to 46 times lower than `off`. Across these three rounds no enabled setting led consistently on exec latency (one queue had the lowest p95 in two rounds and four in the other; one queue had the lowest maximum in the first round, two in the others), and the throughput ranking varied from round to round on the shared runner. Two earlier runs failed the flood validity gate (the flood was still laying out its files) and are not reported.

Suspend, wake, suspend, wake passed for every setting (off, 1, 2, 4) in the flood run: both wakes resume the memory with no cold boot, both test files pass their checksums after the second wake, the guest sees the configured queue count, and an exec answers. A separate run on the same bundle (50899190618) passed the e2e suite (346 checks, none failed) and the fleet smoke (33, none failed).

## Consequences

- The release that carries this is a Firecracker change: the staging roll holds the production gate, suspended machines boot cold once, and seeds and named templates are sealed again.
- `block_queues` stays off in the release: it is a host configuration change and applies at a machine's next cold boot. The measurement supports trying an enabled setting; it does not pick a count.
- The series has to be ported again at the next Firecracker bump that touches the block device.
