# ADR 0191: A refusal the caller retries is not counted

Date: 2026-12-24 · Status: accepted

## Context

A caller that waits for room sends a refused create again every few seconds (ADR 0190). Each try
counted in `briqyard_fleet_unschedulable_total`, so a create that was placed a moment later still
raised "Creates refused: no room", and one that gave up after 45 s counted about ten times. The
fleet cannot tell a retry from another create: a refusal stores nothing.

## Decisions

**The caller says it will ask again: `x-briqyard-will-retry: true`.** On `POST /v1/machines` and
on `PUT` of a placement admission. A `capacity` refusal the fleet makes itself is then logged,
with `will_retry`, and not counted. The caller leaves the header off its last try, so the counter
keeps its meaning: creates refused to someone who was told no.

**A host's refusal is always counted.** It carries no `dispatched: false`, so nothing promises the
caller may send the create again (ADR 0190).

**No new series.** The log line has every retried refusal. The alert and the counter's readers
change nothing.

**A header, not a field.** An older fleet ignores it and counts every try, as before. No
capability flag.

## Consequences

The count is the caller's word. One that says it will retry and then does not (it stopped, or the
create was cancelled) leaves that refusal uncounted. A region that turns creates away for less
than the callers' wait shows in the log only.
