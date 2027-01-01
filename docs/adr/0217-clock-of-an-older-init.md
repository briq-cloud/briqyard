# ADR 0217: The clock of a machine with an older init is set by a program the daemon runs

Date: 2027-01-01 · Status: accepted; amends ADR 0185 (its "Not done": correcting an older init from the host)

## Context

A machine keeps the init on its root disk, over cold boots and host upgrades too (ADR 0027). An init from before 0.2.34 ignores `realtime_ns`, so such a machine, its forks, its restores and the clones it was made from wake with the time they went to sleep, at every resume (ADR 0185). A cold boot is right: the kernel reads the paravirtual clock.

ADR 0185 left them alone because "an exec runs as the image's user", so a program setting the clock would have had to be setuid root, and one left behind would have let any user set it. That premise was wrong. `exec` never changes user, in any release since 0.1.0; only the image's process and a service's hooks drop to the image's user. No setuid is needed.

## Decision

**When a wake or a start from a memory snapshot finds an init that did not set the clock**, the daemon:

1. `put`s a static program, mode 0700, at `/run/briqyard-clock`: a tmpfs every init mounts, which root alone writes;
2. runs it with the host's time on its standard input, read once the connection is up. It removes itself, sets `CLOCK_REALTIME` and exits.

Once, within 1 s in all, before the machine counts as `running`. Any failure is a warning and `clock_set: false` on the `resumed` event, as before; it never fails the wake. The program is a few system calls in the daemon's source, for x86_64 and aarch64, so it needs nothing from the image, no release artifact and no new init.

A clone's first activation is another path and needs none of this: a seed or template sealed on another init than the host's is refused, so a clone is never first activated on an older one. Its later wakes are ordinary ones.

| Machine | Its clock after a resume |
|---|---|
| Older init: created before 0.2.34, and its forks, disk and memory restores, activated clones | set by the program, from the first resume under this daemon |
| Same, cold booted | right already |
| Running and already late when the daemon is upgraded | late until its next resume or cold boot |
| Behind a clone or sandbox barrier, or with `/run` made read-only or `noexec` | late, as before |
| An assigned run's checkpoint | not run: nothing else runs in that guest before it is bound |

**What changes in such a guest.** Its wall clock steps at a wake as on every newer machine (ADR 0185, "What programs see"). For a moment at each wake it has one more root process and one small file in `/run`. Nothing is written to its disks.

## Rejected

- **The host's init at every cold boot** (ADR 0027, an initramfs). A cold boot is right already, and a machine that only sleeps never gets one.
- **The host alone.** Firecracker's `clock_realtime` moves `kvm-clock`, and these guests run on `tsc`; VMGenID and VMClock carry no time; `ptp_kvm` needs a reader in the guest. Editing the saved TSC in Firecracker's state would move `CLOCK_MONOTONIC` too and risk a snapshot that does not load.
- **The guest's own `date`**: not in every image, and not to the millisecond in all.

## Consequences

- Rolling back is running the previous daemon: nothing is recorded.
- `hack/e2e-old-init.sh` makes a machine with v0.2.33's init and checks its clock after a wake, a daemon stop and start, a cold boot and a fork. The `native` workflow runs it.
