# ADR 0165: Permanent fleet host retirement and receipts

Date: 2026-12-04 · Status: accepted

## Context

Ordinary retire and forget do not reserve a host ID. Static polling can add the
host again and an explicit or dynamic registration can reuse its ID. Neither a
missing member nor its retained pool key proves permanent retirement.

## Decisions

- **Use a separate fleet route.** Old fleets ignore a body or query flag on
  `retire`. `POST /v1/hosts/{id}/retirement` has no fallback. Keep ordinary retire
  and forget unchanged. Both new operations require the fleet API token.
- **Commit the removal and tombstone together.** Under the registry lock, verify
  a complete observation in the current process and within the fleet's host-down
  interval (60 seconds by default), no reported or indexed machines or namespaces,
  no hold, move or unresolved dispatch, and no queued or running upgrade. Use the existing forget operation to keep the
  backup key. The tombstone reserves the ID in static startup and poll, manual
  add and dynamic join; the removed token is not a fleet credential.
- **Gate evidence on the existing durable write revision.** Neither the in-memory
  record nor a renamed but unacknowledged file is proof. The fleet confirms the
  file and parent directory sync (ADR 0043) before answering with a bounded
  receipt: stable ID, 128-bit random retirement ID, time, optional public TLS
  pin and explicit nonmembership. The same authenticated GET reconciles a lost
  response without writes. Newer saves carry all tombstones, with no expiry.
- **Check an independently maintained floor.** The trusted fleet configuration
  supplies the exact set of accepted ID pairs as a minimum. Startup and restore
  compare it before the registry serves requests; both reject conflicting live
  members. Older config readers reject the new field rather than serving on
  the same config. This does not protect an older binary run on an older config.
- **Distinguish a local receipt from a floor-confirmed one.** An authenticated
  `GET /v1/hosts/{id}/retirement/floor` returns the same durable nonmembership
  receipt with `retirement_floor_version: 1` only when the validated configuration
  loaded from file contains that exact pair. Neither ordinary retirement route
  makes this claim. An edit on disk does not change the running process.

## Consequences

The registry backup treats a tombstone as a membership change, not telemetry.
An older backup has no way to know what came after it. Preserve and update the
floor outside the registry, keep the trust and fleet endpoint pinned, and never
use absence, a cached reply, or an unverified restore as authority. This
records fleet membership only; it does not wipe hardware, revoke an
independent service's credentials, or take back work already delivered.
