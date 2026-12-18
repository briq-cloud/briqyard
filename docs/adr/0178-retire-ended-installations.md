# ADR 0178: A confirmed Invalidate retires its installation's ownership and discovery intents

Date: 2026-12-18 · Status: accepted · Amends: [ADR 0149](0149-authority-journal-retirement.md) (the "No expiry" row of its table)

## Context

ADR 0149 retires an ownership, a discovery, an invalidation or a revocation intent only when the
host's registration generation moved past theirs. Inside one generation an installation leaves
about 2.9 KB and three `authority_intents` records, so the record cap warns at about 4,100 installations and
fills at about 5,460 until the next registration
(a runtime or host restart). ADR 0149 names the control plane sending Invalidate when an
installation ends, with a retirement rule for it, as the follow-up that bounds the rest.

The control plane (SYL-354) sends `invalidate` only for a destroyed briq, once nothing is built
on its owner. Its owner is one durable installation per briq, reused by every grant, so an
installation does not end with a grant, a pause or a move.

## Decision

An installation is **ended** when the authority holds an `Invalidate` intent for it that its host
instance confirmed (`instance_confirmed`), for the same host and host instance. At every qualified
commit the sweep of ADR 0149 then also retires:

| Record | Retired when |
| --- | --- |
| Ownership intent | its installation is ended at a generation not below its own, and no retained delegation or protection intent names it (the expiry rules of ADR 0149 still decide those) |
| Discovery intent | it carries a receipt of the ended host instance, its generation is below the Invalidate's, and no retained ownership names it |

Everything else stays as ADR 0149 has it: the confirmed `Invalidate` and `Revoke` intents and the
`ownership:*` and `delegation:*` highwater leave only at the registration frontier. A pending
`Invalidate` retires nothing.

**Why this is safe.**
- A delegation, protection or operation of the installation needs a ready ownership.
  `authority_intent_ready` already reads an ownership as not ready once an Invalidate at its
  generation or above exists, so removing the intent changes no readiness answer.
- A new ownership for the installation is refused by the `ownership:<installation>` highwater,
  which the retained Invalidate fences and which is not retired here. The host independently
  refuses a generation at or below its own highwater.
- A discovery of a generation the Invalidate did not pass is for an ownership that may still come
  and is kept. A new discovery of a generation the Invalidate passed is refused before it is
  written, so a replayed request cannot put the retired record back or make the host discover again.
- The `Invalidate` intent stays, so a lost acknowledgement still reads `ready` from
  `installation_status`; `unknown` is reached only for the retired ownership and discovery, whose
  stages the control plane has already completed.
- Only entries of existing maps are deleted: the journal stays v1 and every runtime of ADR 0175
  opens it.

**Capability.** The authority answers a new installer action `capabilities` with
`{"capabilities": ["invalidate_retires_v1"]}`, and routes `invalidate_retiring` to the same handler
as `invalidate`. A runtime without them answers `404` before it journals anything. The control plane
reads the capability to avoid reserving work for a host that lacks it, and dispatches through
`invalidate_retiring`, so a probe that went stale (the authority replaced by an older binary between
the read and the call) still cannot reach an older binary's `invalidate`.

## Capacity

Residue per installation inside one registration generation, unit fixtures, both paths:

| | Before | After (ended installation) |
| --- | --- | --- |
| Bytes | 2.9 KB | about 0.65 KB: confirmed Invalidate, confirmed Revoke, two highwater keys |
| `authority_intents` records | 3 (ownership, Invalidate, Revoke) | 2 |
| `authority_highwater` records | 2 | 2 |

The bytes shrink 4.5 times, but the record caps (16,384 per map) bound both before and after:
before, three `authority_intents` per installation allowed about 5,460 installations and warned at
about 4,100 (bytes would have allowed 5,700 and 4,300); after, two allow about 8,190 and warn at
about 6,140 (16,384 and 12,288 over two, less the registration).
That is about 1.5 times more installations, not 4.5. The journal is not
constant-size: the confirmed
Invalidate, the Revoke and the highwater stay to the registration frontier. Retiring them needs a
tombstone that carries its own time, which is a journal format change and a separate decision.
Installations that never end keep their ownership and discovery to the frontier too.

## Verification

`admission/retirement_tests.rs`: a confirmed invalidation retires ownership and discovery after
the chain's expiry plus retention while the Invalidate, the Revoke and the highwater stay, and a
replayed ownership is refused; a pending invalidation retires nothing; a later-generation
discovery stays; both retirement paths give the same state; the residue bound. `execution_service`
tests: `capabilities` answers the installer only and reads no journal or host.
