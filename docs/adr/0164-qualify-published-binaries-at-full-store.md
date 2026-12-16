# ADR 0164: Qualify published binaries against a full legacy receipt store

Date: 2026-12-03 · Status: accepted · Supplements [ADR 0162](0162-retire-idle-protection-receipts.md)

## Context

The full-store regression in the native suite builds its own runtime. The
release's mixed-version upgrade test uses the published-artifact boundary but
does not fill the legacy receipt store for its standalone authority test.
Neither result establishes full-store retirement on already-published bytes.

## Decision

Add a manual-only, one-attempt qualification for the published v0.2.22 Linux
x86_64 artifacts. Require a reviewed main commit and a disposable KVM runner.
Verify the release and executable architecture before bootstrapping. The
fixture reads back the running daemon and standalone authority, the CLI, and
both guest PID 1 binaries against the published digests.

Apply an exact-preimage overlay to a disposable checkout of the release's
existing scoped fixture. Reuse its full legacy store, signed grant and
once-only guest effect instead of maintaining a second protocol driver. The
fixture must retire all eligible receipts and retain the deadline and envelope
witnesses unchanged. Build only the fixture client. Stop before the part of
the stock suite that exercises a source-built fleet callback.

## Consequences

The ordinary native and release workflows are unchanged. A successful test and
teardown produce a run-bound proof artifact; a skipped or ambiguous run does
not qualify. The result covers full-store retirement with the standalone
authority and the pinned guest init. It does not cover rollout continuity,
another release or architecture, the renewable callback, or a sweep concurrent
with a distinct in-flight operation pin.
