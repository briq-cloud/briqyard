# ADR 0179: A kernel that recorded an oops is a host condition

Date: 2026-12-18 · Status: accepted · Builds on: [ADR 0021](0021-metrics-and-conditions.md), [ADR 0046](0046-zvol-devices-checked-by-name.md)

## Context

On a production host (kernel 7.0.0-43, OpenZFS 2.4.1), a kernel oops in the ZFS write path hit
at 15:34:17 (`zvol_tq`), a second at 15:54:27 (`z_wr_iss`, taint flag `D`), and `txg_sync` then
stalled the pool. The daemon raised `storage_stalled` at 15:58:17, when a `zfs create` had run
for 71 s. For the 24 minutes between the first oops and that condition the fleet kept placing
machines on the host: four creates hung and four destroys stayed `destroying`.

`storage_stalled` (ADR 0046) is the right signal for a pool that no longer commits, but it needs a
`zfs` command to be running when the pool hangs. The kernel says earlier: after an oops, a
machine check or a bad page it sets a taint flag, readable at `/proc/sys/kernel/tainted`,
that nothing clears until the host reboots.

## Decision

**`kernel_fault` is a host condition, a pressure like the others: true is trouble, and the fleet
places nothing new on the host while it is** (ADR 0021). It is true while any of these taint
bits is set:

| Bit | Flag | Value |
|---|---|---|
| 4 | `M` machine check | 16 |
| 5 | `B` bad page | 32 |
| 7 | `D` oops or BUG | 128 |

The task that decides `storage_stalled` every 15 s reads the flags too: a `/proc` read cannot
block on the pool. The message names the flags and the reasons (`kernel taint flags 0x1081: oops
since boot`).

Other flags are not faults. `P` and `O` (proprietary and out-of-tree modules) are set on every ZFS
host; `W` (a warning) is routine and would drain hosts for noise; `L` (soft lockup) is left out until
there is a case for it. A host whose flags cannot be read (no `/proc`, an unparsable value) is
not faulted: the message says why. A read that fails after a fault was seen changes nothing:
only a successful read clears the condition.

The condition stays true until the host reboots, as the flags do. Machines already on the host keep
running: the condition stops new placements, and the drain and the reboot stay the operator's
(`docs/OPERATIONS.md`, troubleshooting).

## Consequences

- A host with an old, harmless oops in its flags is out of placement from the first tick of the
  release that carries this. Before a rollout, read `cat /proc/sys/kernel/tainted` on every host:
  a bit 4, 5 or 7 is a host to reboot first.
- The condition is a signal, not a diagnosis. An oops in an unrelated driver drains the host
  just the same; the operator reads `dmesg` and decides whether to reboot now.

## Rejected

- **Watching for `txg_sync` in D state or the pool's txg age.** More precise for a stalled pool, but
  `storage_stalled` already covers a pool that hangs a command, and the taint flag also covers
  the first oops, before any stall.
- **Matching `Oops` in the kernel log.** The log rotates and can be flooded; the flag is one
  integer the kernel keeps for exactly this.
- **A configurable mask.** No case for a different set today.
