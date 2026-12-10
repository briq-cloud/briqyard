# ADR 0169: A host the fleet could not reach is a suspect; forwards to it fail fast

Date: 2026-12-10 · Status: accepted · Extends: [ADR 0130](0130-placement-spills-a-burst.md) (the fresh read before a placement is final) and [ADR 0021](0021-metrics-and-conditions.md) (a host to avoid), amends the fleet's forwarding (ADR 0020)

## Context

A drill cut the network of one host of a region (2026-12-10). The fleet marks a host `down` only after `placement.down_after_sec` (60 s) without a heartbeat, which the host sends every 15 s, so for about 65 s it went on placing new namespaces there:

| Seen | Cause |
|---|---|
| A create admitted 4.4 s after the cut pinned its namespace to the dead host and never answered | placement trusts the last heartbeat until `down_after_sec` |
| An exec forwarded to a machine on that host got no answer for more than 8 s, while two others forwarded 18 ms later were refused in 5.2 s | the first reused a pooled keep-alive connection to the vanished host; the others opened a connection and met the 5 s connect timeout. A reused connection has no connect timeout, and the call's own deadline is `FORWARD_TIMEOUT` (900 s) |

## Decision

**A suspect is a host the fleet could not reach lately.** It is held in memory (`HostRec::suspect`, not saved). It is set when a read of the host (`/v1/status`) gets no answer within `placement.busy_read_ms`, and when a forward to it cannot connect or gets no answer within its bound. It is cleared by the host's next heartbeat, or by any answer to a read or a forward.

**It is a preference, never a refusal.** A new namespace ranks a suspect like an avoided host (ADR 0133) and above it: the pick puts a host that is not suspect before the sandbox seed, the hypervisor preference and the queue depth, and `load_order` before the avoided flag. Placement admission and the creates that do not go through one use it alike. A suspect still counts as a candidate: it never makes a region `full` or `region_unconfirmed`, and when every candidate is a suspect the pick is the one that ranked first without it. A namespace already pinned stays on its host.

**A liveness read at admission.** For a new namespace, after the decision picked host H, H is read once (`/v1/status`, `placement.busy_read_ms`, 300 ms by default) unless it was heard from or read within the last second; reads of a host are deduplicated to one a second, the busy reads of ADR 0130 included. A failed read makes H a suspect, and the decision is made again; that second decision is final. An admission for a namespace that is already pinned reads nothing.

**Forwards stop waiting on a host that is gone.**

| What | Bound |
|---|---|
| Connection | 5 s to accept (as before); TCP keep-alive probes after 10 s idle, every 5 s, 3 times: a peer that stopped answering is dropped in about 25 s |
| Idle pooled connection | closed after 10 s, under the 15 s heartbeat, so a call after a quiet period opens a connection and meets the connect timeout |
| Time to response headers, create and reads | `ANSWER_TIMEOUT`, 30 s: a create answers once the machine is recorded (ADR 0048), a read from memory |
| Time to response headers, `exec` and `wait` | the call's own deadline (`timeout_ms`, 300 s by default; `timeout`, 60 s by default) plus 60 s for a wake, at most `FORWARD_TIMEOUT` |
| Any other call (start, stop, snapshot, backup, file transfer, log read) | `FORWARD_TIMEOUT`, as before: they may run long and none declares a deadline |

A host that does not answer in time is answered as an unreachable host already is: 502 `host_unreachable`, `host h17: no answer within 30 s`. No new code. The headers bound covers the wait for the first byte only; the body keeps `FORWARD_TIMEOUT`.

**`down_after_sec` stays 60.** The suspect covers what the delay costs: the placement of new namespaces, immediately. Lowering `down_after_sec` would mark a host with one late heartbeat `down`, which refuses its machines (`host_down`) and holds its memory out of the fleet; a suspect refuses nothing, and one answer clears it.

## Tests

Registry: ranking against share and avoided, never excluded, cleared by a heartbeat or an answer, a pinned namespace stays. Pick: a suspect with the seed loses, alone it wins. Admission: a host that stalls or refuses the read is passed over; every host suspect still places; a host heard within the second, and a pinned namespace, are not read; a burst reads a host once a second. Forwards: refused, silent, and a keep-alive connection that went silent after one answer each fail within their bound and mark the host; the bound of each kind of call.

## Measurements

Unit tests on loopback against a stub daemon: a new namespace's admission takes 2.3 ms with the read and 2.0 ms without (mean of 5). Against a host that accepts and stays silent, the read adds `busy_read_ms` (100 ms in the test, 300 ms by default) and the admission lands on the other host. A forward to a silent host answers `host_unreachable` at its bound (200 ms in the test, 30 s in the daemon).

## What remains

- A create admitted before any read can see the host gone (within a second of the loss, or while the host was heard from) still lands there, and one admitted while the read is in flight does not wait for its result.
- The second decision reads nobody: when it picks another host than the first, that host is trusted as before.
- A namespace already on a dead host stays there until it is back, as before; moving it after a create was dispatched is unsafe and is not done.
- Calls with no declared deadline (a stop, a snapshot, a backup) still wait up to `FORWARD_TIMEOUT` on a connection that died while they ran; keep-alive probes end that in about 25 s.
