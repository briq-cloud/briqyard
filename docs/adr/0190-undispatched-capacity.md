# ADR 0190: A create refused before any host was asked says so

Date: 2026-12-24 · Status: accepted

## Context

`POST /v1/machines` answers 503 `capacity` both when the fleet finds no room itself and when it
relays a host's refusal. A caller that waits for room and sends the create again can only do it
blindly after the second: a host was asked, and what it did is the host's to say. The two look
the same.

## Decisions

**The fleet's own `capacity` refusals of a create say `dispatched: false`.** They are the ones
made before any host is asked for the machine: no host has room, the namespace's or fork source's
host takes nothing new (a condition is true, or it does not report CPU millis), the host has no
room for an admitted create's dispatch, an enrollment host cannot admit. Such a call made no
machine and no new pin.

**It speaks for this call only.** A second call with the same `request_id` may be refused this way
while an earlier one reached a host. The create's idempotency covers that, as before.

**Only the fleet says it.** The field is removed from every refusal of a create it relays, so a
host cannot claim it. A daemon never sends it. A body the fleet cannot read as an object is relayed as
text in `error`, never raw: another JSON reader may read what serde refuses, and find the field.

**Absent means nothing is promised.** Older fleets and lone daemons send no field, and a caller
treats their refusal as before. No capability flag: a caller loses nothing by not knowing.

**Only `POST /v1/machines`, only `capacity`.** Gateways, starts, resizes and quota writes have no
caller that needs it.

## Consequences

A new `capacity` refusal in the create path has to be marked where it is made. One that is not is
treated as possibly dispatched, which is the safe side.
