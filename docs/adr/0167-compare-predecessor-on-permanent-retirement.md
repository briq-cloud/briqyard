# ADR 0167: Compare the predecessor on permanent retirement

Date: 2026-12-05 · Status: accepted

## Context

A read of a member's identity followed by an unguarded permanent retirement is
not atomic. An ordinary forget and add under the same stable ID can replace the
member between the two calls. Comparing the receipt's pin is too late.

## Decision

- Use `POST /v1/hosts/{id}/retirement/expected` with JSON `tls_fingerprint`
  (canonical SHA-256 pin, or `""` for no pin) and optional `enrollment_id`.
  Omission means no enrollment, not any enrollment. A request with no pin
  requires an enrollment ID. The fleet must match both fields under the same
  registry lock as the permanent retirement, or refuse with
  `409 predecessor_mismatch` without changing the registry.
- Use a separate route. Older fleets ignore a body on the unguarded route
  but do not serve this one. Never fall back to unguarded retirement.
- Record the enrollment identity in new tombstones, even for unguarded
  retirement. A matching guarded replay returns the same durable receipt.
  An old tombstone without recorded enrollment identity cannot prove a
  match. The receipt and floor read are unchanged.
- Reconcile an uncertain guarded POST with a guarded GET on the same route,
  passing the same fields as query parameters. It returns a receipt only for a
  committed matching tombstone. Unlike repeating the POST, it cannot retire a
  live member if the original request never arrived. A valid GET against a
  member returns `409 host_member` without attesting its identity.

## Consequences

This compares the identity the fleet recorded, not a unique registration
generation. The registry does not persist the daemon's intrinsic ID separately
from the stable fleet ID. Never reuse a stable ID, or reuse a pin and enrollment
ID for a different host. An ordinary receipt or floor read does not attest the
enrollment match. The guarded GET does, but does not confirm the floor.
