# ADR 0202: Certify a target's memory refusal

Date: 2026-12-25 · Status: accepted; [ADR 0207](0207-host-refusals-the-caller-retries.md) widens
`x-briqyard-will-retry-host-memory` to plain creates

The fleet's `dispatched: false` (ADR 0190) says no host was asked. A disk fork must ask its
source's host, and a start must ask its machine's host. A heartbeat cannot prove room or
replace the locked reservation there.

On `503 capacity`, `host_memory_refused: true` says this call failed the target's committed
memory check before recording a disk fork or starting a stopped or created machine. It says
nothing about earlier calls or prerequisite work, such as starting a gateway. No proof is
given for a gateway's own refusal, CPU, quota, templates or unproven host memory accounting.

The fleet still strips `dispatched` from relayed replies. It excludes a certified host
refusal from its shortage counter only when a disk fork carries
`x-briqyard-will-retry-host-memory: true`. The older retry header keeps its fleet-only meaning.
The fleet acknowledges a certified reply with `x-briqyard-fork-memory-refusal: true`. A
caller seeing a relayed reply without it cannot rely on the old fleet to exclude retries.
