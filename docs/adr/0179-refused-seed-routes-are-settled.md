# ADR 0179: A host's refusal settles its seed route

Date: 2026-12-18 · Status: accepted · Amends: [ADR 0076](0076-operator-sandbox-seeds.md) (the fence of an unresolved dispatch), [ADR 0119](0119-fleet-registry-is-bounded.md) (what a route's window counts from)

## Context

The fleet writes a routing intent (a `sandbox_requests` route, `accepted: false`) before it forwards a seed create (ADR 0076). Only a validated machine from the host's POST or an authenticated lookup settled it, and an unsettled route fences its namespace's deletion, unpin and relocation and its host's removal and relocation, with no expiry.

A host that answers a forwarded create `capacity` left such a route behind. Two seed creates refused that way on a staging host fenced both namespaces and the host: `DELETE /v1/namespaces/{id}` answered 409 `namespace create is in progress`, the host could not be removed or relocated, and no call cleared the fence. The refusal is the host's own, final answer: the daemon answers `capacity` and the other refusals below before it adds the machine, so nothing is recorded for the request id.

## Decision

A route has a third state, `refused`, next to unresolved and `accepted`. A refused route is settled: it fences nothing, it keeps its place in the replay window (ADR 0119) from the time it was refused, and its request id is never dispatched again. A replay of it, after the lookup finds no machine, answers 409 `conflict` saying the host refused it and the caller must use a new request id.

**What settles a route as refused.** A forwarded seed create the host answered with `capacity`, or with a 400, 401, 403, 415 or 422, the statuses a quota write already treats as "nothing was written". The route is settled in the create handler before the first placement's pin is released, so a first create's pin goes with it. Any other answer (a 409, which may name the machine that consumed the request, a 5xx, a timeout, a transport error) settles nothing: the route stays unresolved and keeps fencing. A lookup that finds the machine still settles it as accepted, and clears `refused`.

**Reconciling a stale route.** A route written before this change has lost the answer that would settle it. `POST /v1/namespaces/{namespace}/sandbox-requests/{request_id}/refuse` is the explicit operator reconciliation ADR 0076 asks for. It asks the route's host now: a machine settles the route as accepted, an authoritative `sandbox_request_unknown` as refused, any other answer changes nothing (503). It refuses (409) while a create or gateway put of the namespace is in flight in this fleet, whose answer may still settle the route. A settled route answers its state and changes nothing. Nothing calls it: an operator does, once per stale route.

An authoritative miss remains no proof by itself (ADR 0076): the operator's call is the assertion that the forward ended. The daemon answers a lookup under the request's own turn, so a request still being recorded on the host is waited for, not missed.

## Consequences

- Refused creates no longer fence a namespace or a host; `unpin`, namespace deletion and host removal work after the refusal.
- A request id the host refused stays refused for the replay window (24 h), then is forgotten with its route like any settled one.
- A registry written by this fleet and read by an older one shows the refused route as unresolved again: the older fleet fences as before, never less.
- No daemon change, no API field, no capability.

## Tests

`templates.rs`: capacity refusal settles the route, persists, lifts the namespace/host fence and unpins the first placement; a replay of the refused id answers 409; a new id lands; 409 and 500 answers leave the route fencing; the predicate table; the reconcile route (accepted, refused, unconfirmed, in flight, idempotent, unknown). `retention.rs`: a refused route fences nothing and leaves after the window.
