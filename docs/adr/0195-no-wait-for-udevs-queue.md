# ADR 0195: A right link is taken without waiting for udev's queue

Date: 2026-12-24 · Status: accepted

## Context

A disk's device was looked for only after `udevadm settle` (ADR 0046). `settle` waits for every
event udev holds: other machines' volumes and TAPs too. A seed create waits for a device twice per
disk, so it paid that queue four times with a volume.

Measured in one nested KVM guest (4 vCPU), rotating the build order over four rounds,
sandbox seed of `python:3.12-slim`, create to first command, p50 / p95 ms:

| Shape | Before | After |
|---|---:|---:|
| 2 GiB volume, one at a time (56 per build) | 576 / 853 | 618 / 820 |
| 2 GiB volume, 8 at once (96 per build) | 2424 / 3146 | 1931 / 2499 |

Device waits fell from 82 to 25 ms per create one at a time, and from 754 to 90 ms
at 8 at once (p50). The overall gain was at 8 at once; the serial median did not improve.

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
