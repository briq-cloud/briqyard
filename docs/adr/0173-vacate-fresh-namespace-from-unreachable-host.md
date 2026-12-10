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

A fleet task reads `/v1/status` on every host that is not `down`, every `placement.probe_ms` (1000 ms by default, 0 turns it off), bounded by `placement.suspect_read_ms`. The reads use the control client. A failed read, or no answer within the bound, makes the host a suspect (cause `probe`). An answer clears the suspicion and refreshes the figures, as `refresh_within` does. A silent host is a suspect within about `probe_ms + suspect_read_ms` (2 s). That covers creates with and without an admission. Suspect stays a preference, never a refusal (ADR 0169). The probes are counted: `briqyard_fleet_host_probes_total{result="answered|failed"}`.

### 2. A fresh namespace can be vacated from a host that cannot be reached

`POST /v1/namespaces/{ns}/vacate` takes `{ "host": H, "machines": [ids] }`. `machines` lists the machine ids the caller was answered, and may be empty. The fleet answers `200 { "vacated": true, "host": H }` only when all of these hold. Otherwise it answers `409` with a code, and nothing changes:

| Condition | Refusal code |
|---|---|
| `ns` is pinned to `H` | `other_host` |
| A fresh read of `H` (`suspect_read_ms`) fails now. The fleet's own proof, never the caller's word | `host_reachable` |
| The pin was made by the namespace's first create less than `placement.vacate_window_sec` ago (600 s, the fresh-pin window). No later create bumped its version, and no other request on `ns` is in flight | `not_fresh` |
| `ns` has no gateway, sandbox seed route, volume lineage, enrollment dispatch, sandbox admission or move fence | `not_vacatable` |

Vacating writes a tombstone `vacated[ns] = { host: H, at, machines }` and removes the pin. It also removes the `machines` index entries that point to `H`. The change is saved before the answer.

From then on:
- Nothing for `ns` or for those machine ids is sent to `H`. The next create places `ns` afresh. `H` is a suspect, so another host of the region is preferred.
- A report from `H` that lists `ns` does not pin `ns` to `H`, and fan-out lists leave `H`'s copy out.
- When `H` answers again, the fleet reclaims its copy. It lists `H`'s machines in `ns`, deletes them, then deletes `ns` on `H`, then drops the tombstone. A host that is forgotten or retired drops its tombstones.
- This needs no daemon change, so every supported daemon version works (ADR 0048). The fleet advertises `namespace_vacate_v1`.

### 3. The API re-places an unanswered create once its host is proven unreachable (up-lab/briq)

**Eligible rows:** a `briq` row in `creating`, never answered ready, in its own namespace (the default stack). It has no `volumeFrom`, fork, template or restore source, no sandbox seed, no gateway policy or gateway egress, and no placement admission record.

**Trigger:** the provider's create or its readiness wait throws `HostUnreachableError`, meaning the fleet answered `host_unreachable` or `host_down` (#1183's error).

**Action:** the create job calls `provider.vacate(namespace, host, machines)` once. If the answer is `vacated`, it clears `providerRef` and the host fields in a transaction guarded on `creating` and the old `providerRef`. It then dispatches again in the same attempt, without adopting an earlier attempt by name and without the 5 s retry delay. A row is vacated at most twice. Any refusal keeps today's path.

The fleet adds `host` to its `host_unreachable` answers. The API records it on the row as the host the create was sent to, so a create that is still unanswered can be attributed: the monitor reads it when it finds the briq by name.

`vacate` is a provider primitive: it goes in `MockProvider` and in the briqyard adapter, and is gated on `namespace_vacate_v1`.

### Expected drill timings

| Create | Answered, measured from the cut |
|---|---|
| Started within 2 s of the cut, before the probe marks the host: written on a pooled connection | ≈ 12 s (`TCP_USER_TIMEOUT` 10 s, then vacate and re-place) |
| Started within 2 s of the cut on a new connection | ≈ 7 s (5 s connect timeout) |
| Forward in flight, or waiting for readiness, at the cut (request acknowledged) | ≈ 17 s (keep-alive ≈ 15 s) |
| Started after the host is a suspect | as before, on the other host |

All of these are under the monitor's 30 s and the API's 120 s default wait.

## What a customer sees

- A create whose host vanishes finishes on another host of the region, about 5 to 17 s later than usual, with the same briq id. Today it hangs, then fails.
- **At-least-once first boot.** If the host was cut off rather than dead, the image's first boot may also have run there until the host rejoins. The fleet then wipes it. This is what a client retrying after a timeout causes. The docs say so.
- **Billing:** unchanged. One row is billed once. The cut-off copy is ours to pay for until it is reclaimed.
- **API contract:** no request or response shape changes. The host a briq lands on can differ from the first one tried.
- **Placement:** a fresh namespace's pin can move, but only after the fleet itself fails to read the host. Nothing else moves.

## Alternatives rejected

- **The fleet re-places on its own when a first create's forward fails.** This can't cover the readiness wait: the machine was answered and the API holds its id. It also needs an admission re-decision. One mechanism, driven by the API, covers both.
- **A fresh connection per first create, re-placing only when the connect fails (no fence).** This proves nothing was delivered, but it adds a TCP and TLS handshake to every first create: about 170 ms from the fleet to us-east. It also leaves the in-flight and readiness windows open.
- **A liveness read before every create.** It adds a round trip on every create of a host not heard from in the last second, and still leaves a window of about 1 s. The probe costs one read per host per second instead.
- **Failing fast on a suspect host.** A blip would become errors. A suspect stays a preference.

## What remains

- Creates with a placement admission (teams with region fallback), stack members, seeded, lineage, fork, template and restore creates, and creates with a gateway keep today's path. Re-deciding an admission is a follow-up.
- A host that stays connected and goes silent (a stuck daemon) is still bounded by `FORWARD_TIMEOUT`.
- A region with no other host with room: the create fails as today.
- Execs on briqs already on the lost host (the drill excuses them) and destroys (ADR 0169 and up-lab/briq#1183) are unchanged.

## Tests

- **Fleet:** the probe marks and clears and is bounded. Vacate refuses on each condition: reachable, other host, not fresh, a second create, in flight, gateway, seed, lineage, admission, move. Vacate tombstones, unpins and drops the index. A report from the vacated host neither re-pins nor lists it. Rejoin reclaims machines and then the namespace. A forgotten host drops the tombstone. The tombstone survives a restart (saved).
- **API:** a MockProvider fault "host unreachable on create" and one "on wait". Each eligible row is re-placed with the same id, and ineligible rows keep today's path. Two vacates at most. A refusal keeps today's path. A capability absent keeps today's path.
- **Drill:** a staging D1a with 0 counted failures.
