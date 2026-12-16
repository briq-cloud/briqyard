# ADR 0150: CPU burst, no CPU ceiling; hosts boost at the performance governor

Date: 2026-11-30 · Status: proposed · Amends: [ADR 0030](0030-disk-limits.md) (CPU shared by size) and [ADR 0057](0057-cpu-limits-in-millis.md) (`cpu.max` from millis)

## Context

A machine's jail cgroup had two CPU controls. `cpu.max` capped its CPU time at its size, and `cpu.weight` (100 per vCPU) shared a busy host by size. The ceiling held back every machine on an idle host: a 250m machine got a quarter of a core while the host idled, and a 4-vCPU machine's Firecracker threads (block, network, API) counted inside its 4 cores of quota. CFS throttling at the 100 ms period added latency on top.

The host's own frequency policy is the other limit, because a vCPU is a host thread. A host can come up from a firmware reset with boost off (`HWCR.CpbDis` set), and then runs at its base clock, about 25% below its boost clock on the Ryzen hosts measured. Each host also ran `powersave` with `balance_performance`. On a Ryzen host, queue-depth-1 4 KiB reads on a zvol took 50.9 µs at p99 that way, and 26.0 µs with the `performance` governor. CPU throughput was unchanged.

## Decision

- **No `cpu.max`.** The jailer sets only `cpu.weight`: millis / 10, at least 1. A machine uses idle CPU above its reservation, and a busy host shares CPU by reservation, as before. Placement, admission and quotas still count `cpu_millis`. `size.cpu_millis` is a reservation, not a limit.
- **Hosts boost at the performance governor.** `host_provision` turns on `cpufreq/boost` (AMD) or turns off `intel_pstate/no_turbo` (Intel), and sets every policy's governor to `performance`. It writes `/etc/tmpfiles.d/briqyard-cpu.conf` so every boot sets them again. Both drivers are built into the kernel, so their files exist before `systemd-tmpfiles-setup` runs.
- **A refusal warns; it never fails the install.** amd-pstate reads `HWCR.CpbDis` once, when it starts. If the firmware started with boost off, the kernel refuses `boost=1` for the whole boot (`EOPNOTSUPP`), and only the firmware setting followed by a reboot changes that. Failing the install would hold a serving host on its old runtime for a performance setting, so the step prints a warning naming the firmware, and still writes the rule for the next boot.
- **C-states, transparent huge pages and mitigations stay as they are.** Turning C2 and C3 off cut p99 further, from 26.0 to 12.7 µs natively, but it was not measured in a guest. Mitigations are part of the isolation boundary.

## Consequences

- A machine on a quiet host runs faster than its reservation, and a busy host runs it at its reservation. Benchmarks on a quiet host measure the burst, so a measurement that must reflect the reservation needs a loaded host.
- Firecracker's IO threads no longer compete with the machine's own vCPUs for one quota.
- A running machine keeps the `cpu.max` its jail was started with until its next start. An upgrade changes only new starts.
- A host on `performance` draws more power when idle.
