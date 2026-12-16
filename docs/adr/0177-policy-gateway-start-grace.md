# ADR 0177: A new policy gateway is kept running for a start grace

Date: 2026-12-17 · Status: accepted · Amends: [ADR 0016](0016-tenant-gateway.md) ("It runs while something needs it") · Builds on: [ADR 0143](0143-gateway-loaded-policy-readback.md)

## Context

ADR 0016 stops a gateway on the sleeper's tick (every 15 s) once no machine of its namespace
that sends through it is `starting` or `running`. ADR 0143 adds the loaded-policy readback,
`POST /v1/namespaces/{id}/gateway/policy-status`, which needs the gateway's live process.

A caller that makes a restricted machine puts its namespace's policy gateway with `start: true`,
reads its loaded policy back, and only then creates the first consumer: the readback is the
check before the consumer exists. Between the two, nothing needs the gateway, so a tick that
lands in that gap stops it and the readback answers 409 `gateway_policy_unverified`.

Observed on a 0.2.30 host: 2 of 14 restricted creates failed this way. In both, the sweeper
logged "gateway unused, going to sleep" 20 to 500 ms after the `PUT` answered 200, and the
readback came about 0.5 s later. In the 12 others the readback came before any tick and passed.
The caller does not retry the readback (a retry could read another incarnation); it bounds its
capability read and its readback at 5 s each.

## Decision

**A policy gateway is not idle-stopped within 30 s of entering `running`**
(`GATEWAY_START_GRACE`, `Record::in_gateway_start_grace`). The rule is in
`idle_stop_allowed`, the one gate every idle stop of a gateway passes, the sleeper's and the
stop's own admission under the record lock alike. `gateway_needed` is unchanged: it still says
only whether a consumer needs the gateway.

| Question | Answer |
|---|---|
| Which gateways | Those with `gateway_policy`; no readback follows a plain gateway's put, and a consumer's start wakes it |
| From when | The record's `state_changed_at` on entering `running`: an introduction, a replacement, a restart by `restart: always` or a wake by a consumer's start |
| The number | 30 s: three times the caller's own bound between the `PUT` and the readback (5 s + 5 s), and two sleeper ticks. An unused gateway lives at most 30 s plus one tick (45 s) longer than before |
| Daemon restart | The grace reads the stored record: an adopted gateway keeps what is left of its grace, never a new one |
| Wall clock | Elapsed time below zero (a clock that went back) is no grace: the gateway is stopped as before, never held |
| What it does not change | A stop for any other reason (user, host, destroy, replacement); idle protection (`idle_protection.rs`); a gateway's start for a consumer |

A consumer that attaches within the grace makes `gateway_needed` true anyway. One that attaches
and leaves within it keeps the gateway until the grace ends: a few seconds, not worth a second
state.

## Alternatives

- **Count a pending readback as a need.** The daemon cannot know a readback is coming before it
  arrives.
- **The caller retries on 409.** A retry hides the sleep; a woken gateway is another incarnation,
  and the readback is the proof of the one the consumer will use. The daemon owns the sleep.
- **A grace for every gateway.** Nothing reads a plain gateway back before its consumer; keeping
  the rule narrow keeps ADR 0016 as it is for them.

## Tests

- Unit (`machine/tests/gateway_policy.rs`,
  `a_new_policy_gateway_is_not_slept_within_its_start_grace`): a policy gateway put with
  `start`, no consumer: the next tick leaves it running and the readback answers; past the grace,
  the next tick stops it (`idle`). Without the rule, the first tick stops it.
- Native: `hack/qualify.sh`'s gateway-policy section reads each policy gateway back after its
  put and waits for the unused mismatch gateway to sleep, now past its grace (90 s, was 45 s:
  30 s of grace and a 15 s tick from the gateway's last start, with room); `hack/e2e.sh` keeps
  checking the sleep of a plain gateway once its consumer stops.
