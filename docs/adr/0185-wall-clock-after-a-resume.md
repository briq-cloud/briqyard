# ADR 0185: A resumed guest gets the host's wall clock before it is served

Date: 2026-12-23 · Status: proposed, amended by ADR 0217; amends ADR 0005 (it left clocks after a resume to the guest) and ADR 0072 (the activation's time gains nanoseconds)

## Context

A machine that slept with a memory snapshot woke with the time it went to sleep, and stayed there: 21.3 s behind after 21 s stopped, 44.9 s after an idle sleep and an automatic wake, unchanged 30 s later (deployed hosts, 0.2.32). TLS, signed requests, tokens, cron and database timestamps are wrong by as much. Nothing in a guest corrects it: the init did not, and an OCI image rarely runs an NTP client. It has been so since the first suspend (0.1.0).

Three things looked like they would:

- **`clock_realtime` of `PUT /snapshot/load`** (sent for clones) passes `KVM_CLOCK_REALTIME` to `KVM_SET_CLOCK`: it moves `kvm-clock`. Our guests run on the `tsc` clock source, whose counter is restored to its saved value, so their time does not move. Sent on a resume in the lab below, it left the guest as far behind as without it. On a `kvm-clock` guest it would move the monotonic clock too, and every timer with it.
- **VMClock** (ADR 0005) tells a guest that it was restored; Firecracker gives no time in it.
- **`/dev/ptp0`** (`ptp_kvm`) reads the host's clock from the guest. It exists only where the host's own clock source is TSC-based, and something has to read it.

Clones were corrected, by the whole second: `clone_activate_v1` carried `realtime_sec`, so a machine made from a seed started up to 1 s behind (0.45, 0.61 and 0.99 s measured). A cold boot reads the paravirtual wall clock and is 20-30 ms behind.

## Decision

**The readiness ping of a resumed machine carries the host's wall clock** (`realtime_ns`), and the init steps `CLOCK_REALTIME` to it before it answers `clock_set`. It is the daemon's first exchange with the guest, before the `running` state, probes, execs and ingress. It is sent in both places a kept snapshot is resumed: an ordinary start or wake, and the checkpoint start of an assigned machine. A memory restore (ADR 0031) and the wake after a daemon stop go through the first.

- **In the ping, not an op of its own.** Built first as an op, `set_clock`, it added a round trip to every wake: 1.3 to 1.8 ms at the median below. An init older than the field ignores it.
- **Precision.** The time is read once the init's connection is up, so the guest is behind by less than the exchange took. An exchange over 20 ms (the guest's memory is still coming from disk) is repeated with a fresh time, at most three in all; a guest slow in all three is served that much behind, with a warning. The guest has answered by then, so a repeat that fails or takes over 500 ms changes nothing else.
- **Clones.** `clone_activate_v1` carries `realtime_ns` beside `clone_activation_realtime_sec`; the init uses the first. It is read once the connection is up too, and sent once: a replayed activation never sets the clock, so a clone slow to handle it starts that much behind. The whole seconds stay for an init older than the field.
- **An older init** answers without `clock_set`. The machine resumes as before, the daemon logs a warning, and an ordinary wake's `resumed` event says `clock_set: false`. A resume never fails for its clock.
- **Not in the assigned run's record**, which keeps the checkpoint's `pong` and is checked by its digest: a daemon older than `clock_set` would drop it and refuse the record after a downgrade.
- **A cold boot is left alone**: the kernel has the time already.

No package, agent or device is needed in the image: the init is in every machine.

## What programs see

`CLOCK_REALTIME` jumps to now. `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME` go on from where the snapshot stopped, never back, and do not count the time asleep, as before. So relative sleeps and timeouts run out the rest of their time; absolute wall-clock timers that are due fire at once; a `timerfd` with `TFD_TIMER_CANCEL_ON_SET` returns `ECANCELED`; a cron daemon treats it as it treats any clock change. A guest whose clock had run ahead of the host's is stepped back by that much.

**What is left open.** Programs run from the moment Firecracker resumes the vCPUs, some tens of milliseconds before the step (table below). Execs and ingress wait for `running`, so they never see the old time; a program that wakes by itself, or a packet from another machine of the namespace, can. Closing it means freezing the workload before the snapshot and thawing it after the step, and a machine frozen by one daemon and resumed by an older one would stay frozen.

## Measurements

Kernel 6.18.54, one 512 MiB guest under nested virtualization, wakes alternating with and without the clock after 500 ms asleep. Milliseconds; "ready" is from the snapshot load's answer to the init's.

| Firecracker, memory file | Clock | Resumes | Ready p50 / p90 / max | Whole wake p50 / p90 / max | Clock behind p50 / max |
|---|---|---|---|---|---|
| 1.19, in the page cache | not set | 80 | 26.4 / 29.2 / 51.8 | 27.8 / 30.6 / 53.5 | 1392 / 3595 |
| 1.19, in the page cache | set | 80 | 26.6 / 29.1 / 36.0 | 28.4 / 30.7 / 37.5 | 6.3 / 14.3 |
| 1.17, in the page cache | not set | 80 | 26.9 / 29.0 / 33.9 | 34.5 / 37.7 / 42.0 | 1413 / 3526 |
| 1.17, in the page cache | set | 80 | 26.8 / 29.4 / 36.3 | 35.4 / 39.9 / 48.5 | 6.4 / 15.9 |
| 1.19, dropped from it | not set | 60 | 69.1 / 85.2 / 95.6 | 111.5 / 135.3 / 155.3 | 1314 / 3696 |
| 1.19, dropped from it | set | 60 | 66.3 / 83.7 / 102.4 | 107.9 / 132.4 / 159.4 | 6.5 / 9.3 |

The clock adds at most 1 ms to the median of a whole wake, and nothing that shows to the time to the init's answer.

## Consequences

- The init's digest changes (ADR 0101): seeds and named templates are sealed again after the upgrade.
- **A machine keeps the init on its root disk** (ADR 0027), over cold boots too. A machine made before this release goes on waking with the old time until its root disk is made again: an image change (ADR 0024) to another reference, the same image by its digest included, which keeps the volume and loses what was written outside it. A clone or a fork of such a machine has the old init too.
- **Done since, by [ADR 0217](0217-clock-of-an-older-init.md), without setuid: an `exec` runs as root, not as the image's user as said below.** Not done here: correcting the clock of a machine with an older init from the host. It works in the lab: the daemon writes a 752-byte static program into the guest and runs it at each wake (5 to 14 ms behind afterwards, wakes about 15 ms longer). But an exec runs as the image's user, so the program has to be setuid root in the guest's filesystem for that moment, and one left behind by an interrupted wake lets any user there set the clock.
- A machine that stays up is not corrected: its clock drifts from the host's by some parts per million (0.99 s in 29.5 h on one machine) until its next resume. Following `/dev/ptp0` from the init would close that, and has to stand aside for an NTP client in the guest and a clock the user set; not done here.
