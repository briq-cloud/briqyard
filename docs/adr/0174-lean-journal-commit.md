# ADR 0174: A journal commit copies and serialises the state once

Date: 2026-12-10 · Status: accepted · Extends: [ADR 0149](0149-authority-journal-retirement.md), [ADR 0168](0168-host-journal-retirement.md) (the sweeps), [ADR 0144](0144-authority-journal-compaction.md) (compaction)

## Context

Every commit of the execution journals, the authority's and the host's, rewrites the whole
`journal.json`: temp file, write, fsync, rename, directory fsync. The cost of a commit grows
with the file, and so does the time the issuer lock is held, because the host's `Prepare` commit
runs inside it. Reading the code, a commit that carries a clock did much more than one write:

- Two or three deep copies of the whole state: the transition's own, the sweep's (`retire`
  always returned a copy), and the reserve's.
- Four or five full `serde_json::to_vec` passes: `near_capacity`, `over_capacity`, the
  reserve's, `over_capacity` again in `persist`, then the bytes written.

Only the transition's copy and the last serialisation are needed. None of the rest changes
what is written.

## Decision

The default commit path makes one copy (the transition's) and one serialisation.

| Step | Before | Now |
| --- | --- | --- |
| Sweep of the state | `retire` returns a copy | `retire_in_place` edits the state the commit owns |
| Capacity checks (75 % compaction, cap) | `near_capacity` and `over_capacity` serialise | derived from the one serialisation's length and the collection lengths (`capacity_at`) |
| Write | `persist` serialises again | writes the same bytes |
| Reserve (installations only) | retired by copy, serialised for its own check | retired in place, serialised for its own check only |

- **`journal.json` is byte-identical** to the previous path for the same sequence of actions.
  Retirement keeps its rule, compaction runs under the same condition, `Full` is refused by
  the same checks. A compaction still serialises again for the compacted state.
- **The durability sequence and the poisoning are unchanged:** create, write, fsync, rename,
  directory fsync, and a poisoned writer on any uncertain write.
- **One switch for one release.** `BRIQYARD_JOURNAL_COMMIT=legacy` restores the previous path
  in the authority and in the daemon. Unset or `lean` is the default. Each service reads it once
  at startup with the same parser, logs the mode it holds (`execution authority journal commit`,
  `execution host journal commit`), and takes the default, with a warning, for any other value.
  The switch exists to roll the change back without a new release; it and the legacy code go in
  the release after the first one that ships this.

## Measured

A 50-way exec burst, five commands each, on production-class KVM hosts, with the authority's
journal at 1.95 MB and the host's at 1.40 MB at the start (one run per arm, three controls within
3 %): time to first result p50 18.5–19.0 s to 14.8 s (−21 %) and p95 26.4–27.8 s to 19.8 s
(−27 %); grant p50 −34 %; exec prepare `lock_held` −35 % and `lock_wait` −40 %; journal sizes at
the end identical across arms. At 25-way with the authority's journal at 2.8 MiB the time to
first result was −24 % and the grant p50 −29 %, with the switch on in the authority only. With a
fresh journal there is no difference. The measurements ran the prototype this ADR productionizes;
the 50-way run had the switch on in both services.

## Alternatives rejected

- **An append-only log** keeps the cost from growing with the file, but changes the format,
  rollback and every script that reads `journal.json`. Considered after this change shows how
  much of the cost is left.
- **Writing exec commits together** (6 commits of an exec prepare become 2): at 25-way −26 to
  −27 % of the time to first result against −24 % for the lean commit alone, at the price of
  a crash leaving no record of an exec that today leaves its intent. Not taken: the gain over
  this change is small.
- **Keeping the checks as they are** and only dropping the copies: the serialisations are the
  larger share at megabyte sizes.

## What remains

- A commit still rewrites the whole file: its cost still grows with the journal.
- A commit that compacts (at 75 % of a cap) serialises twice.
- The switch and the legacy path go in the release after the first that ships this.

## Tests

- Byte-identical `journal.json` on both paths: authority installs and removals that retire,
  a host exec that finishes and retires, a compaction at the edge of the cap, and a `Full`
  refusal that leaves the file and the state as they were.
- Every durability boundary poisons the writer, on the default path with pre-serialised bytes
  and on the legacy path.
- The sweep in place removes exactly what the copying sweep removes.
- The api and fleet suites pass on both paths (`BRIQYARD_JOURNAL_COMMIT=legacy cargo test`
  runs a suite on the legacy path).
