# ADR 0173: A fresh namespace on a host the fleet cannot reach can be vacated and placed again

Date: 2026-12-10 · Status: proposed · Extends: [ADR 0169](0169-suspect-host-and-fast-failing-forwards.md) (suspect hosts) · Amends: the fleet's pins (ADR 0025) and the host report (a host's namespaces are pinned to it)

## Context

A second drill cut one us-east host (h17) on 0.2.25, with ADR 0169 in place (2026-12-10, drill d1a-2dc98221e111). One create still failed: started 3.4 s after the cut, it got no answer in the monitor's 30 s.

| Time after the cut | What the fleet did |
|---|---|
| −5.5 s | h17's last heartbeat |
| +3.8 s | `POST /v1/machines` for a new namespace, no admission (the team has no region fallback): `create.rs` picks with `reg.place`. h17 is not a suspect, because nothing has read it, so it is picked. The fleet pins the namespace and writes the create on a pooled connection |
| +10.95 s | h17 becomes a suspect (cause `forward`: a destroy on a pooled connection hit `TCP_USER_TIMEOUT`) |
| +14.4 s | The create's forward fails: `502 host_unreachable` after 10 626 ms, `Connection timed out (os error 110)` |
| +19 s to +40 s | The API job retries. It looks up the earlier attempt by name, which follows the pin to h17: `GET /v1/machines` gets `502` (connect timeout) |
| +65.7 s | h17 is `down` |

So there are two gaps:
1. **ADR 0169's liveness read runs only at admission.** A create with no admission (most teams) is placed on a silent host until a forward to that host happens to fail, about 10 s after the loss.
2. **Once a create is sent, its namespace stays pinned to the host.** Every retry goes back there until the host returns. A create can also lose its host after it was answered, while the API waits for the machine to be ready (`/wait`). Nothing moves that namespace either.

At the monitor's cadence (a create every 5 s, about 0.8 s each), a drill has about a 40% chance of a create inside the first 2 s, and about a 15% chance of one in flight or waiting for readiness at the cut. ADR 0169 cannot reach zero in either case. ADR 0048 forbids a short bound on create or wake. Every "the machine is gone" probe the fleet has (a 404 on an index miss, operator unpin, forced forget, a restored backup) was shown unsafe. So the only proof available is that the host cannot be reached now.

## Decision

### 1. Every host is probed once a second

A fleet task reads `/v1/status` on every host that is not `down`, every `placement.probe_ms` (1000 ms by default, 0 turns it off), bounded by `placement.suspect_read_ms`. A host whose last probe is still in flight is skipped. The probe is not registered in `busy_reads`: ADR 0169's read of the host a new namespace lands on stays what it was, since a probe up to a second old would otherwise stand for it and a host that went silent just after a tick would be picked. A failed read, or no answer within the bound, makes the host a suspect (cause `probe`). An answer clears the suspicion and refreshes the figures, as `refresh_within` does. A silent host is a suspect within about `probe_ms + suspect_read_ms` (2 s), for creates with and without an admission. Suspect stays a preference (ADR 0169). Probes are counted in `briqyard_fleet_host_probes_total{result="answered|failed"}`. The probe reduces how many creates need vacating; it does not decide the zero.

### 2. A fresh namespace can be vacated from a host that cannot be reached

**First-create record.** A plain first create (`create.rs`: no admission, seed, lineage, enrollment, gateway, source or move) writes a durable `first_creates[ns] = { host, version, at, machine }`. `machine` is filled from the host's answer. The record goes when a later create, move or gateway touches `ns`, or after `placement.vacate_window_sec` (600 s). `pinned_at` is not used: gateway and quota placement write it too.

`POST /v1/namespaces/{ns}/vacate` takes `{ "host": H }`. It answers `200 { "vacated": true, "host": H }` only when all of these hold; otherwise `409` with a code, and nothing changes:

| Condition | Refusal code |
|---|---|
| `ns` is pinned to `H` and `first_creates[ns]` names `H` at the pin's current version, with no other request on `ns` in flight | `not_vacatable` |
| `H` is already a suspect from an earlier failure, and a **new** TCP connection to it fails now: refused, unreachable, or no SYN-ACK within `placement.vacate_connect_ms` (3000 ms, two SYNs). This is a kernel-level proof that does not depend on load. A slow or unanswered read is not proof (`locate.rs:149`) | `host_reachable` |
| No tombstone for `ns` names another host | `vacated_elsewhere` |

A repeat call while the tombstone for `(ns, H)` stands answers `vacated` again, so a caller that crashed after the answer can retry.

**Vacating** writes a tombstone `vacated[(ns, H)] = { at, machines }`, taking `machines` from the fleet's own index and first-create record, never from the caller. It removes the pin, the index entries and the first-create record. The change is saved before the answer.

**The tombstone is a refusal, not a preference.** Every path that could put `ns` back on `H` refuses:
- placement (`reg.place`, `create.rs`, `namespaces.rs` gateway and quota placement);
- moves (`moves.rs`);
- sandbox admissions (`sandbox_admissions.rs`, the commit in `placement.rs`);
- the report's insert loop (`registry/mod.rs:722`; the retain loop is moot once the pin is gone);
- index re-learning (`locate.rs:53`, `lists.rs:79`).

If no other host of the region has room, the create fails as today. Every fan-out (`lists.rs`: machines, endpoints, backups, usage, top, signals, events, lineages) leaves out `H`'s entries for `ns`. A namespace-scoped call never asks `H` about `ns`. A tombstoned machine id answers `410 vacated`, never a 404.

**Reclaim.** When a call from the fleet to `H` succeeds (a probe answer, not a heartbeat, which can arrive under a one-way cut), the fleet lists `H`'s machines in `ns`, deletes them, then deletes `ns` on `H`. The tombstone is dropped only once a later report from `H` omits `ns`, or when `H` is forgotten or retired.

No daemon change is needed, so every supported daemon version works (ADR 0048). The fleet advertises `namespace_vacate_v1`.

**Details settled in the fleet's build.**
- **One tombstone per namespace**, `vacated[ns] = { host, at, machines, reclaimed_at }`: what `vacated_elsewhere` already implies. It sits in the registry file beside the pins, and a fleet that does not know the field keeps it (`unknown`).
- **Checks run cheap first:** a tombstone for `(ns, H)` answers `vacated` again; then `not_vacatable`, then `vacated_elsewhere`; then `host_reachable` (suspect, then the connect). The state is checked again after the connect, under the lock: a create, a gateway or a probe answer meanwhile refuses.
- **`machines` is the machine the host answered the first create with.** The fleet's machine index maps an id to a host and says nothing of its namespace, so the first-create record is the one source. Any other machine of `ns` on `H` is not known: the reclaim lists and deletes it by namespace, and what `H` answers about it is never indexed (the answer's `namespace` names a tombstone).
- **The tombstone ends on a report received after the reclaim finished and omitting `ns`, and not before it is `TOMBSTONE_FLOOR` (900 s, `FORWARD_TIMEOUT`) old.** A create blocked on the host (an image pull) can still land inside that time, and the fence and the reclaim still apply to it; a retry of the caller's, after a crash, still gets `410 vacated` for the old id, never a 404. A report received after the reclaim that still lists `ns` is a create that landed late: the reclaim is owed again (`reclaimed_at` is cleared) and the tombstone stays. A forgotten or retired host ends it at once.
- **A copy that lands after the tombstone ended is not fenced** and is pinned back by the host's report like any namespace the host holds. The floor makes this a create that took longer than a forward is allowed to.
- **The made, the index and the tombstone are one step:** a create's success marks its hold made, records the machine and indexes it under one hold of the registry, so a vacate either refuses (the create is unanswered) or finds the machine id. A machine answered after its namespace was vacated is named by the tombstone, never indexed to the host.
- **The probe reads the hosts the fleet forwards to** (`ready`, `draining`, `retiring`, `upgrading`), not a host still being provisioned. A host marked `down` is not read; its heartbeat brings it back, and the reclaim runs at the first probe after that.
- **The reclaim** is one at a time per namespace, starts at most every 10 s, is bounded at 120 s, and runs apart from the probe so a slow clean never delays the next read of a host. It carries the tombstone's generation (its `at`) and checks, right before each delete, that this tombstone still stands and is not cleaned: a clean that outlived its tombstone (cleaned by another, ended, the host forgotten) deletes nothing. A machine or a namespace the host no longer has (404) counts as deleted.
- **410 `vacated`** answers every `/v1/machines/{id}…` route for a machine id of a tombstone, after the token check. An id named only in a request body (a fork or restore source, a warm source) is unknown to the index and answers as an unknown id does.
- **Listings** leave out an item whose `namespace` (lineages: `team`) is tombstoned for the host, or whose machine is; a listing scoped by `namespace` does not ask that host. `GET /v1/events?namespace=ns&host=H` answers `410 vacated`. A listing of a host that cannot answer still fails as before.
- **A repeat of a vacate saves the registry before it answers**: a first call whose write failed leaves the tombstone in memory only, and its retry makes it durable.
- **Host-scoped reads** of events and egress signals leave out the vacated namespaces' items; a watch of a host that holds a tombstone is refused (409 `vacated`), since a stream cannot be filtered.
- **A plain first create** also has no `ports` (published endpoints) and no `clone_hooks`.
- **`host`** is added to the answers of `host_unreachable` and `host_down` that name a host in `forward.rs`.
- **Config:** `placement.probe_ms` (0, or 100 to 60000), `placement.vacate_connect_ms` (100 to 10000), `placement.vacate_window_sec` (10 to 3600). The connect proof resolves the host's name first (bounded by `vacate_connect_ms`, so up to twice that in all), then needs every resolved address to refuse, be unreachable, reset, or stay silent for `vacate_connect_ms`; a name that does not resolve in time, resolves to nothing, or any other failure proves nothing.

### 3. The API re-places an unanswered create once its host is proven unreachable (up-lab/briq)

**Eligible rows:** a `briq` row in `creating`, never answered ready, in its own namespace (the default stack). It has no `volumeFrom`, fork, template or restore source, no sandbox seed, no gateway policy or gateway egress, no `publish` port, no placement admission record, and has not been vacated before. The flag is persisted on the row: one vacate per row.

**Trigger:** the provider's create or its readiness wait throws `HostUnreachableError`, meaning the fleet answered `host_unreachable` or `host_down` (#1183's error).

**Action:** the create job calls `provider.vacate(namespace, host)`. If the answer is `vacated`, then in one transaction guarded on `creating` and the reloaded `providerRef`, it marks the row vacated and clears every field the first attempt wrote:
- `providerRef`;
- the host fields (`placementHost`, `placedAt`);
- `endpoints.deliveryAddress`;
- `creationEvidence`.

It then reloads the row and dispatches again in the same attempt. It skips adopting an earlier attempt by name and the 5 s retry delay. A daemon `409` for that name is an error, not an adoption. Any refusal keeps today's path. `410 vacated` from the fleet is never read as `gone`.

The fleet adds `host` to its `host_unreachable` answers, and the API records it on the row as the host the create was sent to, for attribution.

`vacate` is a provider primitive: it goes in `MockProvider` and in the briqyard adapter, and is gated on `namespace_vacate_v1`.

### Expected drill timings

| Create | Answered, measured from the cut |
|---|---|
| Started within 2 s of the cut, before the probe marks the host: written on a pooled connection | ≈ 12 s (`TCP_USER_TIMEOUT` 10 s, then vacate and re-place) |
| Started within 2 s of the cut on a new connection | ≈ 7 s (5 s connect timeout) |
| Forward in flight, or waiting for readiness, at the cut (request acknowledged) | ≈ 17 s (keep-alive ≈ 15 s) |
| Started after the host is a suspect | as before, on the other host |

Add up to 3 s for the vacate's connect proof. The worst case, a create waiting for readiness at the cut, answers about 21 s after it started: under the monitor's 30 s, with a 9 s margin that a cold image pull on the second host would eat. The API's default wait is 120 s.

## What a customer sees

- A create whose host vanishes finishes on another host of the region, about 5 to 21 s later than usual, with the same briq id. Today it hangs, then fails.
- **At-least-once first boot.** If the host was cut off rather than dead, the image's first boot may also have run there until the host rejoins. The fleet then wipes it. This is what a client retrying after a timeout causes. The docs say so.
- **Billing:** unchanged. One row is billed once. The cut-off copy is ours to pay for until it is reclaimed.
- **API contract:** no request or response shape changes. The host a briq lands on can differ from the first one tried.
- **Placement:** a fresh namespace's pin can move, but only after the fleet itself fails to read the host. Nothing else moves.

## Alternatives rejected

- **The fleet re-places on its own when a first create's forward fails.** This can't cover the readiness wait: the machine was answered and the API holds its id. It also needs an admission re-decision. One mechanism, driven by the API, covers both.
- **A fresh connection per first create, re-placing only when the connect fails (no fence).** This proves nothing was delivered, but it adds a TCP and TLS handshake to every first create: about 170 ms from the fleet to us-east. It also leaves the in-flight and readiness windows open.
- **A new namespace per attempt** (a per-row salt in `stackId ?? briqId`, the old namespace left pinned to H and reclaimed by #1183). This leaves the fleet untouched, but the namespace is derived from the briq id at 33 call sites in 10 API files (gateways, egress, moves, network release, placement), and it needs a persisted salt plus attempt-aware orphan handling. Costed larger than this ADR.
- **A liveness read before every create.** It adds a round trip on every create of a host not heard from in the last second, and still leaves a window of about 1 s. The probe costs one read per host per second instead.
- **Failing fast on a suspect host.** A blip would become errors. A suspect stays a preference.

## What remains

- **Duplicate first boot** when the host was cut off rather than dead: the image's command runs on both until the host rejoins, both with egress. A worker with `onExit: destroy` does its work twice. This needs a product sign-off before the build.
- A fleet rollback or a registry restore that loses tombstones makes `H`'s copy visible again when it returns.
- Two hosts lost in one region: one vacate per row.

- Creates with a placement admission (teams with region fallback), stack members, seeded, lineage, fork, template and restore creates, and creates with a gateway keep today's path. Re-deciding an admission is a follow-up.
- A host that stays connected and goes silent (a stuck daemon) is still bounded by `FORWARD_TIMEOUT`.
- A region with no other host with room: the create fails as today.
- Execs on briqs already on the lost host (the drill excuses them) and destroys (ADR 0169 and up-lab/briq#1183) are unchanged.

## Tests

- **Fleet:** the probe marks and clears and is bounded. Vacate refuses on each condition: reachable, other host, not fresh, a second create, in flight, gateway, seed, lineage, admission, move. Vacate tombstones, unpins and drops the index. A report from the vacated host neither re-pins nor lists it. Rejoin reclaims machines and then the namespace. A forgotten host drops the tombstone. The tombstone survives a restart (saved).
- **API:** a MockProvider fault "host unreachable on create" and one "on wait". Each eligible row is re-placed with the same id, and ineligible rows keep today's path. Two vacates at most. A refusal keeps today's path. A capability absent keeps today's path.
- **Drill:** a staging D1a with 0 counted failures.
