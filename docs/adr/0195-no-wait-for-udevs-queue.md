# ADR 0195: A right link is taken without waiting for udev's queue

Date: 2026-12-24 · Status: accepted

## Context

A disk's device was looked for only after `udevadm settle` (ADR 0046). `settle` waits for every
event udev holds: other machines' volumes and TAPs too. A seed create waits for a device twice per
disk, so it paid that queue four times with a volume.

Measured in a nested KVM guest (4 vCPU), 120 creates each, alternated in three rounds, sandbox
seed of `python:3.12-slim`, create to first command, p50 / p95 ms:

| Shape | Before | After |
|---|---:|---:|
| 2 GB volume, one at a time | 612 / 813 | 549 / 900 |
| 2 GB volume, 8 at once | 2427 / 2916 | 1539 / 1888 |
| no volume, 8 at once | 1132 / 1480 | 957 / 1240 |

The waits for a device went from 83 to 22 ms per create one at a time, and from 744 to 64 ms
8 at once (p50). Nested virtualization makes each step slower than on a server.

## Decisions

**The link is looked at first, and then beside `udevadm settle`.** Once it names a device whose
`zvol_id` is the volume, that device is taken and `settle` is left. Each of these looks is cut
at 1 s, so a stale device that does not answer leaves the recovery below its time.

**What hands a device out does not change.** It is `zvol_id`'s answer (ADR 0046), and `settle` was
never a check: a link could still name the old disk's device after it. A wrong link waits for
`settle`, then gets its change event; a missing one is replayed at the end of the wait, as
before.

**Nothing relies on udev being done with the device.** The daemon and Firecracker use
`/dev/zdN`, never the link. udev may still read the new device while it is formatted: it opens
it shared. A destroy that meets that open is retried, as after Firecracker's exit.
