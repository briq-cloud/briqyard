# ADR 0180: A gateway put carries a generation, and an older one is refused

Date: 2026-12-18 · Status: accepted · Amends: [ADR 0016](0016-tenant-gateway.md) (the gateway `PUT`)

## Context

`PUT /v1/namespaces/{id}/gateway` replaces a gateway's spec: its `env` and `files` carry the credentials a control plane hands the gateway, and a running one is restarted with them. The daemon runs the put detached from its client (a client timeout does not stop it) under the namespace's lock, in arrival order.

A control plane that serialises its writers with a lock in its own database cannot order two puts when that lock is lost while one is still in flight: a writer whose session died can have its put cut after a second holder's put. If the first lands second, the host runs the first writer's credentials while the control plane authenticates the second's. The put carried nothing to compare and the answer nothing to read back.

## Decision

`GatewaySpec` gets an optional `generation`, a number above 0 the caller draws so a later write has a higher one. `GatewayView` returns the gateway's highest generation. Support is the status flag `gateway_generation_v1`.

Under the namespace's lock, when the put runs, against the gateway's stored generation `s` (0 when no put had one):

| put | result |
|---|---|
| no gateway yet | made, with the generation |
| `generation < s` | 409 `conflict` `stale gateway generation`; nothing is touched, nothing restarts |
| `generation == s`, same spec | the same write again: answered, nothing changes |
| `generation == s`, another spec | 409 `conflict`: two writers drew the same number |
| `generation > s`, same spec | the generation moves, durably; nothing restarts |
| `generation > s`, another spec | replaced as before (a running gateway restarts), the generation moves in the same record |
| no generation | unordered, as before; the stored generation stays |

The generation is part of the gateway's record and survives a restart. A caller reads the generation back from the put's answer or `GET /v1/namespaces/{id}`, and a restart of the control plane's own session between put and read-back can reconcile without a second write.

**The caller's number must be monotonic across its writers, not only within one session.** A value a writer reads and increments inside the transaction its lock guards is lost with it when that session dies, and the next holder draws the same number. A sequence that is not rolled back is enough (a Postgres sequence is: `nextval` is not transactional).

**A host without the flag ignores the field and writes unordered.** A caller must read the capability first, and the fleet enforces it: it refuses a put with a generation to a host that does not report `gateway_generation_v1`, 409 `capability_unsupported`, before forwarding. No new route: the field rides the existing body, like `policy` (ADR 0143), and the fleet's own status reports it.

## What it does not do

- It orders puts against puts. A `DELETE` of the gateway removes its generation with it, so a put that was cut before a delete and lands after it makes a new gateway. A caller that deletes holds its own exclusion across the delete, as before.
- It does not order an unordered put. A writer that sends none (an older control plane during a rolling change) can still replace the spec and does not move the generation: a caller that needs the ordering must move every writer to it.
- It does not bind the generation to a credential: the host cannot tell which token a spec carries. The caller reads its generation back and compares it with its own.

## Consequences

- A put the caller gave up on, cut early, and delivered late is refused when it is older than what the gateway holds.
- No change for callers that send no generation.
- A rolled-back host loses nothing it needs: an old daemon ignores the field in a record it does not read, and the record's generation is skipped when it is 0.

## Tests

`machine/tests/gateway_generation.rs`: a late older put refused with nothing touched; durable and read back; the same generation as a retry and as a conflict; a newer generation with the same spec moves only the generation; generation 0 refused and an unordered put keeping it; two puts racing end on the newer whichever arrives first. Fleet: the capability is required exactly when the body carries a generation.
