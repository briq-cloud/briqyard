# ADR 0163: Report one bounded qualification failure ID

Date: 2026-12-03 · Status: accepted · Supplements [ADR 0095](0095-qualification-batch.md)

## Context

A failed native qualification job can show that the suite stopped without
identifying a failed assertion. Assertion messages and logs can contain values
that do not belong in a small failure receipt, such as command arguments,
addresses and measurements. Parsing those messages couples reporting to their
wording; line numbers and check ordinals also change when the suite is edited.

## Decision

Give operational assertions explicit, stable IDs in source. Record the first
observed assertion failure, not the last check that started. Isolation, traffic
and protection assertions all report `security_checks`; neither the receipt nor
its summary identifies a sensitive subcase. An ID identifies an observation, not
necessarily the root cause.

The suite writes private markers under the runner's temporary directory, outside
its log directory. After the existing journal, summary and log-upload steps, the
workflow reads only bounded, exact markers from that directory. It constructs
`{"failure_id":"…"}` from its own finite table rather than forwarding log lines,
arguments or helper output. The job summary and the `native-qualification-case`
artifact carry the same single field.

If no assertion ID can be attributed, use `setup` or `teardown` only when the
stage is known. Use `unknown` for ambiguous or malformed evidence, missing
instrumentation or a failed log capture. Keep the original exit codes, including
the log writer's precedence, and preserve existing checks, cleanup, timeouts
and cancellation. Reporting is best effort. A cancelled or lost runner may not
produce a receipt, and absence does not imply a pass.

## Verification

The implementation in [#312](https://github.com/briq-cloud/briqyard/pull/312)
passed its packetless receipt tests locally. They cover the first-failure rule, grouped IDs, malformed and nonregular
markers, shell signals, stage fallbacks and all four suite/log-writer exit
combinations with stand-ins. These tests verify reporting, not host qualification.
