# ADR 0179: A host's refusal settles its seed route

Date: 2026-12-18 · Status: accepted · Amends: [ADR 0076](0076-operator-sandbox-seeds.md) (the fence of an unresolved dispatch), [ADR 0119](0119-fleet-registry-is-bounded.md) (what a route's window counts from)

## Context

The fleet writes a routing intent (a `sandbox_requests` route, `accepted: false`) before it forwards a seed create (ADR 0076). Only a validated machine from the host's POST or an authenticated lookup settled it, and an unsettled route fences its namespace's deletion, unpin and relocation and its host's removal and relocation, with no expiry.

A host that answers a forwarded create `capacity` left such a route behind. Two seed creates refused that way on a staging host fenced both namespaces and the host: `DELETE /v1/namespaces/{id}` answered 409 `namespace create is in progress`, the host could not be removed or relocated, and no call cleared the fence.

## Decision

A route has a third state, `refused`, next to unresolved and `accepted`. A refused route is settled: it fences nothing, it keeps its place in the replay window (ADR 0119) from the time it was refused, and its request id is not dispatched again within that window. A replay of it, after the lookup finds no machine, answers 409 `conflict` saying the host refused it and the caller must use a new request id.

**What settles a route as refused.** Two things, both. The host answered the forwarded seed create 503 `capacity`, or 400, 401, 403, 415 or 422 (the statuses a quota write already treats as "nothing was written"); and the fleet then asked the same host to look the request up, and the host answered `sandbox_request_unknown`. The refusal's status alone proves nothing: the daemon can answer 403 or 400 after it durably took the request (an unbound warm assignment whose destination quota was lowered, or whose network target went, while it committed), and then its lookup answers a conflict, never a miss. The create that answered is over when the lookup runs (one POST, never retried), so nothing can record the request after a miss. Both calls go to the host directly: neither follows a redirect (a 3xx is the answer, and settles nothing), so a miss is the host's own and never another endpoint's, and the lookup has its own 20 s limit, body included. Any other answer (a 409, a 5xx, a timeout, a transport error), or a lookup that is not a miss or does not answer, settles nothing: the route stays unresolved and keeps fencing. A lookup that later finds the machine still settles it as accepted, and clears `refused`.

**Placement.** A seed's refusal never unpins its namespace: the daemon makes the namespace's network before it admits the machine, so the pin stays with the host that holds it, as it does while the route is unresolved, until the namespace's own cleanup removes it. Settling it makes the pin as fresh as a placement's: a report that does not list the namespace (one taken before the network existed) cannot drop it for ten minutes, and after that the host's own list is the truth, as for every pin. Settling the route lifts the fences, not the pin.

**Exact-host creates.** A create sent to an exact host also writes an enrollment dispatch intent (ADR 0166), which this change does not settle. It keeps both fences as before, and the route is not settled for it.

**Limits.** The pin lifecycle is the fleet's, and unchanged: a report is the truth for the namespaces pinned to its host once the pin is ten minutes old, whether the report is stale, or a restarted static host's before its first poll (`main.rs`), or the host is retiring and looks empty. A seed namespace the host made before refusing is exposed to those as any namespace that no machine holds yet is; before this change the unresolved route hid them by fencing for good. They are not made worse by it, and not repaired here.

**Not decided here.** A route written before this change has lost the answer that would settle it. Settling it needs an operator assertion that the original forward is over, which the fleet cannot prove: a lookup that misses can overtake a create the daemon still holds back (waiting on a namespace teardown), and the route carries no time. It is left to its own change; until then ADR 0076's explicit operator reconciliation applies.

## Consequences

- A refused create no longer fences a namespace or a host; namespace deletion and host removal work after it.
- A request id the host refused stays refused for the replay window (24 h), then is forgotten with its route like any settled one.
- A registry written by this fleet and read by an older one shows the refused route as unresolved again: the older fleet fences as before, never less.
- One extra authenticated lookup, on a seed create the host refused. No daemon change, no API field, no capability.

## Tests

`templates.rs`: a capacity refusal settles the route, persists it, lifts the namespace and host fence and keeps the pin; a replay of the refused id answers 409; a new id lands; a 409 and a 500 answer leave the route fencing; a 403 whose lookup is a conflict, a 5xx, or a miss (only the miss settles); the predicate table (a `capacity` code needs the 503); a lookup that redirects settles nothing and never reaches its target. `retention.rs`: a refused route fences nothing and leaves after the window; a route without the flag is unresolved.
