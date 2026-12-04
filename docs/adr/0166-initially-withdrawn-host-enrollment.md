# ADR 0166: Initially withdrawn host enrollment

Date: 2026-12-04 · Status: accepted

## Context

An ordinary host add can offer the new host to placement as soon as bootstrap
and its first heartbeat make it ready. An add followed by drain leaves an
admission gap before an operator has qualified the host.

## Decisions

- **Commit withdrawal on add.** Use a separate `POST /v1/hosts/initially-withdrawn`
  route with the ordinary add fields and a caller-chosen 32-digit lower-case hex
  enrollment ID. Require `initially_withdrawn_hosts: true` and the configured
  shared fleet API bearer. Keep unflagged adds unchanged. A fleet without the route
  must fail rather than accept an ordinary add. Ordinary bootstrap, heartbeat and
  host lifecycle operations do not release the guard.
- **Qualify through an explicit host route.** A trusted fleet administrator can
  send a normal `CreateMachineRequest` to the private
  `POST /v1/hosts/{id}/machines` route during withdrawal. This permits sequential
  qualification creates, not a general pin in the public machine-create API.
  Do not substitute an ordinary create or allow its unbound placement onto the
  withdrawn host. The existing `x-briqyard-placement-request-id` identifies a dispatch
  durably before forwarding; an unresolved dispatch prevents readmission.
  While withdrawn, forwarding admits only existing-resource writes and the dedicated
  create instruction. The fleet checks the daemon's parsed destination path against
  the selected route and follows no redirects.
- **Separate authorization from concurrency control.** The new routes use the
  configured shared fleet API bearer, not a new grant. The enrollment ID is a
  non-secret compare-and-set value for `POST /v1/hosts/{id}/readmit`, not enrollment
  holder authentication. The fleet neither verifies signed qualification evidence
  nor promises isolation from fleet or daemon administrators.
- **Read back durable local state.** `GET /v1/hosts/{id}/enrollment` returns the matching
  operation and current withdrawal state. A response is not remote backup evidence.
  Reconcile uncertain writes before retrying. Before restoring and serving or
  replacing a fleet, corroborate the registry externally; a version unable to
  enforce the withdrawal is not a safe downgrade.

See [Fleet operations](../FLEET-OPERATIONS.md#enroll-a-host-with-placement-withdrawn-adr-0166)
for the operator sequence.
