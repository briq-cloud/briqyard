# ADR 0212: An alert reaches Slack when someone should act

2026-12-31 · Status: accepted; changes the timings of ADR 0054

## Context

Most notifications asked nothing of anyone: a single refused create, memory pressure that cleared in
minutes, one ongoing fault firing and resolving over and over.

## Decisions

| Rule | Before | Now |
|---|---|---|
| Creates refused: no room, host under pressure | at the first refusal (5-minute window) | refusals lasting 15 minutes (10-minute window); held 1 h |
| Creates refused with room to spare (new) | none | 5 memory refusals in 5 minutes while the largest slot is `LARGEST_SLOT_MB` or more; held 1 h |
| Host condition | any condition true for 1 minute | the same, but `memory_pressure` once held 15 minutes; held 1 h |
| Backup failure observed | first failure | the same; held 30 minutes |
| Largest slot too small | under the size for 10 minutes | for 1 h; held 1 h |

- **A real fault is as loud as before**: a host not answering, a backup failure and any condition other
  than `memory_pressure` fire when they did.
- **`keepFiringFor` makes one ongoing problem one firing episode.** A new one starts only after that
  long clear; `resolved` comes that much later. Grafana still repeats a firing alert every 4 hours.
- **`for` on a refusal needs refusals that go on.** One burst leaves the 10-minute window before the
  15 minutes are up. The counter and the dashboard still hold it.
- **`memory_pressure` is filtered in the expression**, so one rule keeps both delays.
  `min_over_time` judges only the samples it has, so the rule also needs one now and one 15 minutes ago:
  old samples of a host that stopped answering, or a series just appeared, raise nothing.
- **A burst of refusals with room to spare is a fault**, which the 15-minute delay would hide, so it
  has its own rule with no delay. Its threshold is 4.5: `increase()` extrapolates, and 4 refusals can
  read a little over 4. The room is the largest slot, the existing `LARGEST_SLOT_MB`; an ask
  of no region is held against any region's; `other` has no host and never matches.
- **What it also catches**: a namespace pinned to a full host, refused often while other hosts have
  room. The counter does not tell the two apart.
- **What it misses**: refusals before Prometheus first scrapes a series (just after the fleet starts,
  or for a new region): `increase()` counts only what follows. CPU and disk refusals.
