# ADR 0150: CPU burst, no CPU ceiling; hosts boost at the performance governor

Date: 2026-11-30 · Status: proposed · Amends: [ADR 0030](0030-disk-limits.md) (CPU shared by size) and [ADR 0057](0057-cpu-limits-in-millis.md) (`cpu.max` from millis)

## Context

A machine's jail cgroup had two CPU controls. `cpu.max` capped its CPU time at its size, and `cpu.weight` (100 per vCPU) shared a busy host by size. The ceiling held back every machine on an idle host: a 250m machine got a quarter of a core while the host idled, and a 4-vCPU machine's Firecracker threads (block, network, API) counted inside its 4 cores of quota. CFS throttling at the 100 ms period added latency on top.

The host's own frequency policy is the other limit, because a vCPU is a host thread. One production host had boost off: the firmware came up with `HWCR.CpbDis` set after a hard reset, and the CPU stayed at its 4.3 GHz base instead of 5.7 GHz. Each host also ran `powersave` with `balance_performance`. On a staging Ryzen host, queue-depth-1 4 KiB reads took 50.9 µs at p99 that way, and 26.0 µs with the `performance` governor. CPU throughput was unchanged.

## Decision

- **No `cpu.max`.** The jailer sets only `cpu.weight`: millis / 10, at least 1. A machine uses idle CPU above its size, and a host short of CPU shares it by size, as before. Placement and admission still count `cpu_millis`, and billing still bills the size. Only the use of idle CPU changes.
- **Hosts boost at the performance governor.** The bootstrap turns on `cpufreq/boost` (AMD) or turns off `intel_pstate/no_turbo` (Intel), and sets every policy's governor to `performance`. It writes `/etc/tmpfiles.d/briqyard-cpu.conf` so every boot sets them again. A host whose firmware refuses boost fails the bootstrap with the reason, rather than serving at base clock.
- **C-states, transparent huge pages and mitigations stay as they are.** Turning C2 and C3 off cut p99 further, from 26.0 to 12.7 µs, but it costs idle power on every host and its gain was not measured on a guest. Mitigations are part of the isolation boundary.

## Consequences

- A machine on a quiet host runs faster than its size, and a busy host runs it at its size. Benchmarks on a quiet host measure the burst, so a measurement that must reflect the size needs a loaded host.
- Firecracker's IO threads no longer compete with the machine's own vCPUs for one quota.
- A host draws more power when idle under `performance`. On the dedicated servers we rent, that power costs nothing extra.
