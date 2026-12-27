# ADR 0208: A seeded create asks a distant host fewer times

Date: 2026-12-27 · Status: accepted · Amends: [ADR 0076](0076-operator-sandbox-seeds.md) (how the seed is checked), [ADR 0181](0181-refused-seed-routes-are-settled.md) (how a call goes to the host directly)

## Context

With the fleet in France and hosts in Canada (82 ms round trip), a create from a sealed seed was
about 300 ms slower than a cold one (production, 30 creates a side, p50 1297 against 1005 ms).
From the host's and the fleet's logs of those creates:

| Cost, per seeded create | Why |
|---|---|
| 82 ms at admission, 82 ms at create | The seed check read the snapshot listing, then the status |
| about 165 ms | The create built a client of its own, to follow no redirect: a new TCP and TLS handshake |
| about 75 ms | On that new connection the host's answer waited for the ACK of its TLS session ticket (Nagle). Inferred from the timings; no capture |

## Decisions

- **The seed check asks both questions at once.** The same checks, on the same pinned host. A
  listing that fails is answered without waiting for the status.
- **The control client follows no redirect**, so a seeded create and its refusal's lookup use the
  pooled connection every other call uses. A daemon sends no redirect.
- **A reused connection is safe across an upgrade.** A daemon that hands over closes its idle
  connections, and a create written to one at that moment fails without being retried: its route
  stays unresolved, which no API clears. An upgrade (ADR 0136) drains the host before the
  hand-over, and the seed check refuses a host that is not `ready`, so no seeded create is sent
  there then.
- **The check at create stays**, though the admission made it. A seed removed in between is
  answered 404 by the host, which does not certify that nothing was recorded (ADR 0181): without
  the fleet's check the request's route would stay unresolved and fence its namespace and host.

## Consequences

- The reads are one round trip when two connections to the host are idle. With one, the client
  opens a second while the first read is unanswered, so the gain is then smaller.
- A daemon stopped or handed over outside an upgrade, while its host is `ready`, can still close
  the connection a seeded create is being written to.
- Expected, not measured: about 240 ms less per seeded create on a distant host from the reused
  connection, and up to 82 ms at each of admission and create from the reads.
- A withdrawn host keeps its own client (no proxy, no retry), and pays the handshake.
