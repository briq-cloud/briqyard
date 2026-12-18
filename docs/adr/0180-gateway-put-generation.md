# ADR 0180: A gateway put at a generation, and an older one is refused

Date: 2026-12-18 · Status: accepted · Amends: [ADR 0016](0016-tenant-gateway.md) (the gateway `PUT`)

## Context

`PUT /v1/namespaces/{id}/gateway` replaces a gateway's spec: its `env` and `files` carry the credentials a control plane hands the gateway, and a running one is restarted with them. The daemon runs the put detached from its client (a client timeout does not stop it) under the namespace's lock, in the order it takes the lock (an image is resolved first, so that is not the order requests arrived).

A control plane that serialises its writers with a lock in its own database cannot order two puts when that lock is lost while one is still in flight: a writer whose session died can have its put cut after a second holder's put. If the first lands second, the host runs the first writer's credentials while the control plane authenticates the second's. The put carried nothing to compare and the answer nothing to read back.

## Decision

`PUT /v1/namespaces/{id}/gateway/at/{generation}` is the plain put at a generation, a number above 0 the caller draws so a later write has a higher one. `GatewayView.generation` returns the gateway's highest. Support is the status flag `gateway_generation_v1`, and the fleet serves the route at its own ingress and writes to a host by it.

**A route, not a field** (as the conditional quota write, ADR 0161). A client reads a capability, then writes. A host rolled back in between ignores an unknown body field and writes unordered; it answers an unknown route and writes nothing. The fleet reads `gateway_generation_v1` from the pinned host's status first (409 `capability_unsupported`, nothing forwarded) and reads a bare 404 or 405 from the route as the same refusal; a JSON answer that is no API error, or a redirect, is 502 with the write unknown. Like a quota's, a put at a generation is to a namespace that exists: the daemon answers 404 for one it does not hold (checked under its lock; the fleet's pin says nothing of what a host holds), and the fleet for one it has not placed: a pin that vanishes while a first put is in flight (a heartbeat drops an empty pin after ten minutes, ADR 0128) could send an older put to another host, and no host-local lock can order that. The first put of a namespace is a plain one. A put with a loaded policy also needs the host's `gateway_policy_v1`, as the plain put does.

Under the namespace's lock, when the put runs, against the gateway's stored generation `s` (0 when no put had one):

| put | result |
|---|---|
| no gateway yet | made; its first record carries the generation |
| `generation < s` | 409 `conflict` `stale gateway generation`; nothing is touched, nothing restarts |
| `generation == s`, same spec | the same write again: its record is written again, then answered |
| `generation == s`, another spec (its image, command, environment, files, size, ports, probes, volume size or policy) | 409 `conflict` `already holds another gateway spec`: two writers drew the same number |
| `generation > s`, same spec | the generation moves; nothing restarts |
| `generation > s`, another spec | replaced as before (a running gateway restarts), the generation in the same record |
| plain put | unordered, as before; the stored generation stays |

**What is on disk when it answers.** A new gateway's first record, written before the namespace's lock lets anything else in, already carries its generation, so no crash leaves its credentials at generation 0. A generation that moves alone is written like any change of the record: the record as it would be is written first and replaces the one in memory only when it is, under the same locks as every other writer of that record (the exit watcher, a start), so none can write an older copy over it. A put whose write failed is an error, not an answer; its retry (the same spec at the same generation) writes the record again before it answers, so an answer always means the generation is on disk. A read of the gateway between a failed put and its retry can show a generation not yet durable: the put's own answer, or the retry's, is what a caller trusts.

**The caller's number must be monotonic across its writers, not only within one session.** A value a writer reads and increments inside the transaction its lock guards is lost with it when that session dies, and the next holder draws the same number (the same-generation conflict above then refuses the second, which is the safe outcome, not a fix). A sequence that is not rolled back is enough (a Postgres sequence is: `nextval` is not transactional).

## What it does not do

- The order is the host's: it holds for the host that holds the namespace. The fleet keeps one host per namespace by its pin, and the pin's lifecycle (a report drops an empty pin ten minutes old, a restarted fleet's static host reports empty before its first poll, a retiring host looks empty) can in a race leave a namespace on two hosts, each ordering its own puts. This does not change that placement, and a caller that needs one gateway across it reads the generation back through the fleet (which reads the pinned host) and compares the credentials it finds.
- It orders puts against puts. A `DELETE` of the gateway removes its generation with it, so a put that was cut before a delete and lands after it makes a new gateway. A caller that deletes holds its own exclusion across the delete, as before.
- It does not order an unordered put. A writer that sends the plain put (an older control plane during a rolling change) can still replace the spec and does not move the generation: a caller that needs the ordering must move every writer to it.
- A first put cut after its record was written and before its image was resolved leaves a gateway with no image key; an identical retry at the same generation is then answered as a collision (fail closed, DELETE the gateway to remake it).
- It does not bind the generation to a credential: the host cannot tell which token a spec carries. The caller reads its generation back and compares it with its own.
- A rollback loses nothing the route needs: an older daemon has no such route and writes nothing. But it keeps the unknown record field only by accident (it may drop it or keep it), and it takes plain puts that change the spec without moving the generation. No generation is trustworthy across a rollback or across an unordered writer: after one, a caller compares the credentials it reads, not the number.

## Consequences

- A put the caller gave up on, cut early, and delivered late is refused when it is older than what the gateway holds.
- No change for callers that send the plain put.

## Tests

Daemon (`machine/tests/gateway_generation.rs`): a late older put refused with nothing touched; durable and read back; the same generation as a retry and as a conflict; a newer generation with the same spec moves only the generation; generation 0 and an unordered put; two puts racing end on the newer in either order; a new gateway's first record carries its generation; a put whose directory sync failed is answered by its retry only once written. Fleet (`tests/gateway_policy.rs`): the ordered put reaches a host only if its status says it and its route exists (a host rolled back between the two writes nothing), is refused for a namespace the fleet does not have, needs the policy gate for a loaded policy, refuses a generation that is not a number above 0, and holds nothing after a refusal.
