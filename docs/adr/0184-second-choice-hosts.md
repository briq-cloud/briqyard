# ADR 0184: Hosts a new namespace takes after the others

Date: 2026-12-22 · Status: proposed · Extends ADR 0132 (placement by memory share) and ADR 0133 (avoided hosts)

## Context

Placement gives a new namespace to the host with the lowest share of memory used (ADR 0132). That balances hosts that are worth the same. Where one is slower than the others, it gets the same share of new work: the emptier it is, the more it is picked.

ADR 0133 already has the order wanted, but only for a fault: a probe that fails puts the host last. Using it for a healthy host would report a fault that is not there.

## Decision

- **A list in the fleet's configuration**, `placement.second_choice_hosts`: host ids. Empty by default: the order is the one before, unchanged.
- **One more key in `HostRec::load_order`**, after "not suspect" and "not avoided" and before the share of memory used: a host not in the list comes first. `Registry::place` and the admission `pick` both end on it, so the two cannot drift.
- **A preference, never a refusal.** The filters do not change. A listed host takes a namespace as soon as no other host of the region passes them: ready, under `fill_ceiling`, no condition that refuses it (an `avoid` does not), the room asked for. When every candidate is listed, the usual order picks among them.
- **Per region, because creates name one.** A create without a region compares every host (ADR 0025), so a listed host then also comes after the other regions' hosts.
- **The keys before it keep winning**: a validated seed, no hypervisor of its own (ADR 0088), fewer boot waves for a request that spills (ADR 0130). So does what binds a namespace to a host: an existing placement, a fork's source, a hit on the lineage of a `volume_from` (ADR 0153).
- **An id the registry does not have** does nothing. The fleet logs it at start and goes on: a host may be listed before it joins.

## Consequences

- New namespaces fill the hosts not listed before the listed ones, the exceptions above aside. What a host held when it was listed stays there. In a region that is rarely full, a listed host ends up nearly idle. It serves bursts, and the time another host is out.
- **More refused starts.** A stopped or sleeping machine starts on its own host. With new work kept on fewer hosts, more machines sleep there, and a start is refused 503 `capacity` when the host has no memory left for it.
- **Draining a listed host asks room of the full ones.** The room left without it is less than with an even spread, so a check of that room before a drain can refuse where it passed before.
- An older fleet refuses the field. It is set after the fleet is upgraded, and removed before a rollback.

## Alternatives

- **A weight or a tier number per host**: ties, gaps and a scale to explain, for a third tier nothing needs yet.
- **A field of the host's record, set through the API**: no restart to change it, but a route, stored state, and a record an older fleet must read.
- **A lower capacity for the slower host**: leaves memory unused and does not change the order.
- **Measuring the hosts' speed**: a number to define and keep right, where a list says what is meant.
