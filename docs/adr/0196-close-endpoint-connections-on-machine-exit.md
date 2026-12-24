# ADR 0196: Close endpoint connections when their machine goes

Date: 2026-12-24 · Status: accepted

## Context

The ingress connects to a machine's address once per endpoint connection (TCP, HTTP, WebSocket) and splices until a side ends it. A stop, a sleep, a destroy or a move to another address revokes the machine's network membership (its TAP and nftables pin), and a destroy or a move also clears the address's conntrack entries. None of that closes the ingress's own socket: it could stay open with nothing behind it until the client or a TCP timeout ends it, and a connection still dialling could keep trying the address it first read.

A connection belongs to the machine it was opened for, for as long as that machine is on the network.

## Decision

**Revoking a machine's network membership ends every endpoint connection the ingress holds to it, and returns once they are closed.** It is done where membership is revoked (`unplug`), so a stop, a sleep, a destroy, a move to another address and the daemon's recovery all do it, before the address is released. A rename of a namespace revokes nothing and cuts nothing (ADR 0056).

| Point | How |
|---|---|
| Hold | A `watch` channel per machine says whether a connection may be held. A connection subscribes, then checks on one read of the record that the machine runs at the address it is about to dial |
| Dial | The hold covers the dial and its retries, not the wake before them: a connection that wakes a machine is not cut by the wake |
| Revocation | Before the network rules go, admits no more holds and signals the channel; after, waits for every subscriber to drop, even when removing them failed. Holds are admitted again once the machine is plugged in |
| Close | The machine's side is reset (`SO_LINGER` 0): bytes still queued are discarded, not retransmitted. The client's side is closed. A splice ending on its own as the signal arrives is reset too, or is closed before it |
| Waiting | A holder waits only for the signal or for its own bytes, so a slow client or guest delays nothing |

## Consequences

An endpoint connection ends when its machine leaves the network (a stop, a sleep, a move to another address, a destroy), instead of hanging until a timeout. A connection left open over a sleep is cut, as ADR 0053 has it; the next one wakes the machine.

## Alternatives

- **A kernel socket destroy (`sock_diag`, `INET_DIAG_DESTROY`)**: needs a kernel option for a socket the daemon already owns.
- **A signal nobody waits for**: the revocation would answer before the sockets are closed.
