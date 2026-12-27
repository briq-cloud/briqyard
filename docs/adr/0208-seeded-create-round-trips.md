# ADR 0208: A seed check asks a distant host both questions at once

Date: 2026-12-27 · Status: accepted · Amends: [ADR 0076](0076-operator-sandbox-seeds.md) (how the seed is checked)

## Context

With the fleet in France and hosts in Canada (82 ms round trip), a create from a sealed seed was
about 300 ms slower than a cold one (production, 30 creates a side, p50 1297 against 1005 ms).
From the host's and the fleet's logs of those creates:

| Cost, per seeded create | Why |
|---|---|
| 82 ms at admission, 82 ms at create | The seed check read the snapshot listing, then the status |
| about 165 ms | The create is sent on a connection of its own, to follow no redirect (ADR 0181): a TCP and TLS handshake |
| about 75 ms | On that new connection the host's answer waited for the ACK of its TLS session ticket (Nagle). Inferred from the timings; no capture |

## Decisions

- **The seed check asks both questions at once.** The same checks, on the same pinned host. A
  listing that fails is answered without waiting for the status.
- **The check at create stays**, though the admission made it. A seed removed in between is
  answered 404 by the host, which does not certify that nothing was recorded (ADR 0181): without
  the fleet's check the request's route would stay unresolved and fence its namespace and host.
- **The seeded create keeps a connection of its own.** A daemon that hands over closes its idle
  connections, and a create written to a pooled one at that moment fails without being retried:
  its route stays unresolved, which no API clears. A drain does not rule this out: a create
  admitted before it can be sent after it, and a hand-over by the operator's script
  (`runtime-op.sh handover`) leaves the host `ready`.

## Consequences

- The reads are one round trip when two connections to the host are idle. With one, the client
  opens a second while the first read is unanswered, so the gain is then smaller.
- Expected, not measured: up to 82 ms less at each of admission and create, per seeded create on a
  distant host. The handshake and the wait for the ticket's ACK remain.

## Amendment (2026-12-27): the daemon sends each write at once

The wait for the ticket's ACK was reproduced: two network namespaces 82 ms apart, the daemon's TLS
server settings and the fleet's client settings. A request on a new connection took 373 ms, against
248 ms once the listening socket had `TCP_NODELAY` (medians of 15, two runs); on a reused
connection, 82 ms either way. In production the stall was about 75 ms: the sum depends on how long
the caller's kernel holds back the ACK.

**Decision:** `briqyardd` sets `TCP_NODELAY` on its API and execution listeners; accepted
connections inherit it. It saves the wait on each connection made from then on, not only a seeded
create's. Linux copies the option when the connection is made, not when it is accepted, so one
already queued at the first hand-over from an older daemon keeps the old behaviour. A listener a
daemon hands over keeps the option, which an older daemon does not mind.
