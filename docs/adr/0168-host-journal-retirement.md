# ADR 0168: Retire host execution evidence by expiry

Date: 2026-12-10 · Status: accepted · Extends: [ADR 0149](0149-authority-journal-retirement.md) (the authority's sweep) to the host role

## Context

The host execution journal (`journal.json` of the scoped-execution host role) keeps every
admission it ever consumed. Each exec adds an `admissions` entry (consume), a `prepared` entry
and, for a renewable exec, an `active_operations` entry. Each grant adds a delegation version,
a policy and two allocations. Nothing removes them: `Journal::prune` has no caller, the sweep
of ADR 0149 and the compaction of ADR 0144 run for the authority role only
(`host_state_is_never_compacted`), `prepared` is cleared only by a host registration and
`allocations` only by an open or a fence change. At the cap (16,384 records in a map or
16 MiB) `persist` refuses with `Full`, so every exec on that host fails, and a restart frees
nothing. This is the failure class of the authority journal that filled staging (ADR 0149).

## Decision

Before every host commit that carries a clock, one pure sweep removes the records no reader
can use again. It is ADR 0149's rule applied to the host's records: a record goes only when
every reader of it already refuses through an expiry, and everything it references goes with
it or stays.

| Class | Records | Retired when |
| --- | --- | --- |
| Per exec | `admissions[id]`, `prepared[id]`, `active_operations[id]`: one unit per admission id, over whichever exist | the latest of the permit expiry, the prepared expiry, the lease expiry, the operation deadline and the operation's protection expiry is not after the horizon |
| Protections | `protections[p]` | its expiry is not after the horizon, and no retained operation holds `p` |
| Per grant | `allocations`, older `delegation_versions`, `operation_policies` | allocation: its expiry. Version: its expiry, unless it is the newest of its ID. Policy: its delegation version is no longer kept (current or in the history) and no retained operation carries its grant digest |
| Kept | `registration` and highwater, `ownership` and its highwater, `delegations`, `delegation_tombstones`, `fences`, `retired`, `clock_floor`, the newest version of every delegation ID | never by this sweep |

The horizon is `(min(clock.now, clock_floor) - uncertainty) * 1000 - 3,600,000` ms. An anchor
in seconds is multiplied by 1000, one beyond `MAX_SAFE_INTEGER` never retires.

- **The floor is the safety.** `check` refuses a clock below the persisted `clock_floor`, so
  once a commit stored a floor `F`, no later action runs before `F`, and every record
  expired before `F` minus the margin stays unusable. The sweep takes the lower of the
  action's clock and the floor, so a commit made with the floor alone (a guarded invalidation
  or revocation, uncertainty 0) never retires more than any later action could refuse. A
  clock that jumps ahead retires records of operations still live in real time, and then the
  floor refuses every commit until real time catches up, by which point those permits have
  expired.
- **Why expiry suffices.** `consume`, `prepare`, `mark_dispatched`, `acknowledge`,
  `continue_operation` and an allocation install refuse an expired permit, lease or
  allocation on their own. Only `finish` has no expiry check: it needs an operation the host
  just ran, bounded by the deadline plus the command's timeout and 10 s, far inside 1 h. A
  permit's ID is never reissued, and the authority retires its own record at the same horizon.
- **Units over the union of keys.** A registration clears `prepared` and `protections` but
  keeps the other records, a non-renewable exec has no active operation, and a prepare that
  was never consumed has only `prepared`. The guarded finish reads `prepared`, `status` and
  `active_operation` together, so an ID keeps all of its records until its last anchor passed.
- **Versions and policies.** A new version must exceed every earlier version of its ID and
  carry a new grant digest. The newest version stays as that floor; an older one only checks
  digest reuse, and an expired grant cannot be installed again. A policy is read for an
  operation's grant digest, so a retained operation keeps its policy, and a policy of a kept
  version is kept.
- **Why 1 h.** The authority's margin (handler timeout, in-flight dispatch, late status read),
  held as the host's own constant. Every commit rewrites and fsyncs the whole file, so the
  retention sets both the file size and the commit latency. It is not the safety argument.
- **Fencing stays.** Registration, ownership and delegation highwaters, tombstones, retired
  epochs and `clock_floor` are one entry per installation, delegation ID or epoch, and each
  is the only thing that refuses a late installation. They are not touched.
- **Reads after retirement.**
  - The host's status read answers `prepared: false, dispatched: false, journal: none`. The
    authority promotes evidence only on `dispatched: true` and never reads absence as
    non-execution (`Coordinator::observe`). The authority also anchors on undelivered renewal
    attempts, so it can hold an intent the host no longer knows: benign.
  - `/active` answers `Unknown` with no evidence. The fleet reads it only for IDs in its
    live set before the initial expiry, so a retired ID never gets there.
  - `record_protection_after_retirement` inserts a protection whose old entry is gone, which
    is what its compare on the old expiry allowed.
- **Every commit with a clock.** The sweep runs before `persist`, in the commit that adds the
  record, so a journal at the cap recovers on its next action, before `Full` is evaluated. A
  commit without a clock (`refuse_installation_readiness`, `end_active_operation`) does not
  sweep.
- **Open stays strict.** `Journal::open` still refuses a file larger than the cap: nothing
  writes one, since `persist` refuses first, and a larger file is unexplained state that must
  not be read into memory unbounded. The cost is that it stops the whole daemon
  (`briqyardd` opens it with `?`), not only exec; a later release that lowers a cap must
  migrate the file first. A journal at the cap opens: `over_capacity` is `>`, and the rotation
  removes the registration and the allocations, which are larger than what it adds (the
  `Recovered` phase is three bytes longer than `active`). Tolerating an over-cap rotation
  would add an opened but never written state, and its trigger (hundreds of live operations
  at a crash on a file within that many bytes of 16 MiB) is not reachable in practice.
- **No downgrade barrier of its own.** The sweep only removes map entries: the journal stays v1.
  [ADR 0175](0175-append-only-execution-journals.md) changes the rollback rule: every runtime
  from its release opens every journal; an earlier runtime opens a journal that was stopped
  cleanly or folded, and refuses a live one rather than misreading it.

## Signals

- A WARN `execution journal near capacity after retirement` with the fullest cap in percent,
  `diagnostic = "execution_journal"`, after an exec whose journal is at or above 75 % of a
  cap once swept (the authority's signal).
- An ERROR `execution journal full`, same diagnostic, `stage = "admission"`, when an exec's
  consume is refused with `Full`. The client still gets the existing 409 with no cause.

## Capacity

Measured on the unit fixtures (signed-size tokens), in JSON bytes, keys excluded:

| Record | Bytes |
| --- | --- |
| admission 828 + prepared 611 | 1,439 per exec |
| active operation (renewable exec only) | 1,439 |
| protection (per idle grant) | 238 |
| delegation version 301 + policy 234 + two allocations 690 | 1,225 per grant |

A non-renewable exec costs about 1.5 KB with its keys and a renewable one about 3.1 KB, so
bytes bind before the 16,384 records: about 11,000 and 5,400 live execs. A record stays for
the permit's life, at most a few minutes, plus 1 h, so the ceiling is about 3 and 1.4 execs a
second sustained on one host. Above it `Full` returns, but it is transient: it ends as the
oldest anchors pass the horizon, instead of permanent. The WARN comes at 75 %.

Before this change the same execs were a total, not a rate: about 11,000 non-renewable or
5,400 renewable execs over a host's life, minus whatever a registration cleared.

## Not done

`ownership_highwater`, `delegation_tombstones`, `retired`, the newest version and the policy
of every delegation ID, and the current `delegations` grow with installations, IDs and
epochs, not execs, and only an invalidation removes some. They stay at 16,384 entries per
map; the WARN shows the approach. A rule for them waits for a measurement of IDs per host.
