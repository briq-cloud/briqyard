# ADR 0169: A host the fleet could not reach is a suspect; forwards to it fail fast

Date: 2026-12-10 · Status: accepted · Extends: [ADR 0130](0130-placement-spills-a-burst.md) (the fresh read before a placement is final) and [ADR 0021](0021-metrics-and-conditions.md) (a host to avoid), amends the fleet's forwarding (ADR 0020)

## Context

A drill cut the network of one host of a region (2026-12-10). The fleet marks a host `down` only after `placement.down_after_sec` (60 s) without a heartbeat, which the host sends every 15 s, so for about 65 s it went on placing new namespaces there:

| Seen | Cause |
|---|---|
| A create admitted 4.4 s after the cut pinned its namespace to the dead host and never answered | placement trusts the last heartbeat until `down_after_sec` |
| An exec forwarded to a machine on that host got no answer for more than 8 s, while two others forwarded 18 ms later were refused in 5.2 s | the first reused a pooled keep-alive connection to the vanished host; the others opened a connection and met the 5 s connect timeout. A reused connection has no connect timeout, and the call's own deadline is `FORWARD_TIMEOUT` (900 s) |

## Decision

**A suspect is a host the fleet could not reach lately.** It is held in memory (`HostRec::suspect`, not saved). It is set when the liveness read of the host (`/v1/status`) fails to connect or gets no answer within `placement.suspect_read_ms`, and when a forward to it fails to connect, breaks, or gets no answer within its bound. Any HTTP answer is reachability, whatever its status: a 401 or a 503 does not make a suspect. It is cleared by the host's next heartbeat, or by any answer to a read or a forward. A failed send counts only when the host is at fault: its connection failed or broke, a certificate was refused, it timed out. A caller's upload that failed under a healthy host, and a call cut by the fleet's own cap (`FORWARD_TIMEOUT`, a transfer's) are not. Each transition is logged (`host suspect state`) and counted: `briqyard_fleet_host_suspect_transitions_total{to="suspect|clear",cause="read|forward|heartbeat"}`.

**It is a preference, never a refusal.** A new namespace ranks a suspect like an avoided host (ADR 0133) and above it: the pick puts a host that is not suspect before the sandbox seed, the hypervisor preference and the queue depth, and `load_order` before the avoided flag. Placement admission and the creates that do not go through one use it alike. A suspect still counts as a candidate: it never makes a region `full` or `region_unconfirmed`, and when every candidate is a suspect the pick is the one that ranked first without it. A namespace already pinned stays on its host.

**A liveness read at admission.** For a new namespace, after the decision picked host H, H is read once (`/v1/status`, `placement.suspect_read_ms`, 1000 ms by default) unless it was heard from or read within the last second; reads of a host are deduplicated to one a second, the busy reads of ADR 0130 included. The bound is its own, longer than `placement.busy_read_ms` (300 ms, which the reads of a busy region keep and which mark nobody): the read often opens a connection, TCP and TLS included, and a far live host must not lose its seed to a cold start. Only a dead host pays the whole bound. A failed read makes H a suspect, and the decision is made again; that second decision is final. An admission for a namespace that is already pinned reads nothing.

**Forwards stop waiting on a host that is gone.**

| What | Bound |
|---|---|
| Connection | 5 s to accept (as before); TCP keep-alive probes after 10 s idle, every 5 s, 3 times: an idle peer that stopped answering is dropped in about 15 s. Keep-alive probes only a connection with nothing in flight, so calls that send little and wait for an answer (the control client) also set `TCP_USER_TIMEOUT` to 10 s (Linux; reqwest's `tcp_user_timeout`, compiled out elsewhere): written data unacknowledged for 10 s closes the connection, so a call written to a pooled connection after its host vanished fails in 10 s without waiting for its header bound |
| Streams (a file transfer, an exec session, a watch) | the same, without `TCP_USER_TIMEOUT`: it also closes a connection whose peer holds a zero window while it still answers probes, and a guest may stop reading a file's writes for a minute (the daemon allows 60 s of idle) without being gone. A test holds a peer that stops reading: the stream outlasts 15 s, the control client fails in about 10 |
| Idle pooled connection | closed after 10 s, under the 15 s heartbeat, so a call after a quiet period opens a connection and meets the connect timeout |
| Time to response headers, a read | `ANSWER_TIMEOUT`, 30 s: a read every supported daemon answers from memory |
| Time to response headers, `wait` | its `timeout` (60 s by default, 600 at most) plus 60 s |
| Any other call (a create, an exec, start, stop, snapshot, backup, a log read) | `FORWARD_TIMEOUT`, as before. A create answers at once on a host of ADR 0048 but blocks for the pull, the disks and the boot on an older one (a 502 s pull is documented), which the fleet may front; an exec first wakes the machine, as long as the host's `boot_timeout_sec` (configurable, queued boots each get it) and its queue allow. No bound on the headers can tell those from a silent host, so a host that vanished under them is found by the connection |

A host that does not answer a read in time is answered as an unreachable host already is: 502 `host_unreachable`, `host h17: no answer within 30 s`. No new code. The headers bound covers the wait for the first byte only; the body keeps `FORWARD_TIMEOUT`.

**`down_after_sec` stays 60.** The suspect covers what the delay costs: the placement of new namespaces, immediately. Lowering `down_after_sec` would mark a host with one late heartbeat `down`, which refuses its machines (`host_down`) and holds its memory out of the fleet; a suspect refuses nothing, and one answer clears it.

## Tests

Registry: ranking against share and avoided, never excluded, cleared by a heartbeat or an answer, a pinned namespace stays. Config: `suspect_read_ms` default and bounds. Metrics: the transitions by cause. Pick: a suspect with the seed loses, alone it wins. Admission: a host that stalls or refuses the read is passed over, one that answers 401 or 503 or answers after the busy bound is not; every host suspect still places; a host heard within the second, and a pinned namespace, are not read; a burst reads a host once a second. Forwards: refused, silent, and a keep-alive connection that went silent after one answer each fail within their bound and mark the host; the bound of each kind of call (a create and an exec keep the long one); a create that takes longer than a read is given is answered and marks nobody; a create on a connection the host dropped fails at once and marks it; a peer that stops reading ends a control call in 10 s and not a stream; only the host's faults count (a socket-level timeout or reset under a pooled connection does; a caller's cut upload and the fleet's own cap do not).

## Measurements

Unit tests on loopback against a stub daemon: a new namespace's admission takes 2.3 ms with the read and 2.0 ms without (mean of 5). Against a host that accepts and stays silent, the read adds `busy_read_ms` (100 ms in the test, 300 ms by default) and the admission lands on the other host. A read forwarded to a silent host answers `host_unreachable` at its bound (200 ms in the test, 30 s in the daemon).

## What remains

- A create admitted before any read can see the host gone (within a second of the loss, or while the host was heard from) still lands there, and one admitted while the read is in flight does not wait for its result.
- A namespace placed by a volume lineage hit (ADR 0153) is decided before the pick, so a suspect is not weighed there: the volume is on that host.
- The second decision reads nobody: when it picks another host than the first, that host is trusted as before.
- A namespace already on a dead host stays there until it is back, as before; moving it after a create was dispatched is unsafe and is not done.
- A create, an exec or any call that is not a read or a wait, sent to a host that stays connected and goes silent (a stuck daemon, not a gone connection), waits up to `FORWARD_TIMEOUT`: no bound can tell it from a long operation, which is why the headers bound is kept to reads. A gone connection is found by `TCP_USER_TIMEOUT` (10 s, a request written and not acknowledged) or by the keep-alive probes (about 15 s, a request acknowledged before the host vanished). Neither is tested against a dropped network here, which needs root; the drill covers it, and a dropped connection is tested instead.
- A busy read that gets no answer in 300 ms marks nobody; the landing read of the same host within the second is skipped, so such a host is not read twice.
