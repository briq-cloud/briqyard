# ADR 0199: An alert on a host's available memory

Date: 2026-12-25 · Status: accepted

## Context

`conditions.memory_pct` defaults to 100 (0.2.35), so no condition or alert speaks before a host's
memory is fully committed, and committed memory is not what the kernel has left. No rule read the
latter. The 95 % line used to hold back 5 % of a host: 5.6 GB on a 112 GB host, 2.8 GB on a
56 GB one.

## Decisions

**Alert when a host has under 8 GiB of `MemAvailable` for 5 minutes.** `Host memory low`, a
warning, on `briqyard_warm_memory_available_bytes`, which every daemon samples on its tick,
warm pools or not. A sample 60 s old or more is not read.

**One number, no setting.** It is above what 95 % held back on the largest hosts and leaves time
to act. A setting comes with a host that needs another number.

## Consequences

The CI `alerts` suite fires and resolves it in the real Grafana with the threshold set 4 GiB under
what the runner has available, so that a process can cross it. The 8 GiB itself is checked by the
promtool fixtures. Read on the hosts before the rule shipped: the lowest 7-day minimum was 22.9 GiB.

A host with under 8 GiB of memory to spare when idle would alert all the time. A host that stops
reporting does not fire this rule: `Not answering` does.
