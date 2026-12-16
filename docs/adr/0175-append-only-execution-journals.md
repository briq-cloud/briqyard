# ADR 0175: Append-only execution journals

Date: 2026-12-10 · Status: accepted · Amends: [ADR 0149](0149-authority-journal-retirement.md) and [ADR 0168](0168-host-journal-retirement.md) (the rollback sentence) · Builds on: [ADR 0174](0174-lean-journal-commit.md), [ADR 0144](0144-authority-journal-compaction.md)

## Context

Every execution-journal commit, the authority's and the host's, clones the state, serialises all
of it and rewrites `journal.json` with an fsync, a rename and a directory fsync
(`admission/storage.rs`). ADR 0174 removed the extra copies and passes; the write still grows
with the file. The daemon's two Prepare commits run inside the authority's issuer lock.

Measured on the nested KVM harness at 25-way:

- **Host journal:** each MB adds 20–24 ms of `rpc_locked` and 1.1 s of time to first result (p50).
- **Authority journal:** about 2.8 s of time to first result per MiB in control and 1.7 s with ADR 0174 (a two-point derivation).
- **Growth:** one 25-way burst adds 0.5–0.7 MB to the host journal and 0.93 MiB to the authority's.
- **IO alone (production disk):** a whole-file write takes 0.9 ms at 16 KiB, 4 ms at 1 MiB and 49 ms at 12 MiB; an append plus `fdatasync` takes 0.22 ms.

## Decision

An append-only log beside a snapshot, shipped in two releases. **N** reads logs and writes only
today's v1 file; **N+1** writes logs. This ADR records both and the format they share; N+1's
switch-on is a separate change.

### Files

| File | Content |
| --- | --- |
| `journal.json` | **v1**: today's state, byte for byte, when no log is live. **v2**: `{"v":2,"format":1,"seq":N,"state":<v1 state>}` while `journal.log` holds frames. |
| `journal.log` | Exists whenever the snapshot is v2: created and fsynced before the first v2 snapshot is renamed in, never unlinked while the snapshot is v2. After a snapshot at N it holds only frames above N. Absent or empty when the snapshot is v1. |
| `journal.next`, `writer.lock` | unchanged |

The directory is `0700` and every file `0600`, opened with `O_NOFOLLOW` under the owner checks of
`journal.json`. A v2 wrapper embeds the v1 state, so a fold writes the inner state back. A
runtime older than N parses a v2 file as a `State` and fails on its first unknown key
(`deny_unknown_fields`): it refuses it with `Persistence` and never misreads it.

### Frame

One line: `<sha256 hex of the payload> <payload>\n`, with the payload compact JSON:

```
{"f":1,"seq":N,"instance":"<state.instance>",
 "set":{"<collection>":{"<key>":<value>}},"del":{"<collection>":["<key>"]},
 "scalars":{"clock_floor":…,"registration_highwater":…,"registration":<value or null>}}
```

- **Physical diff.** It is computed at the commit choke point by comparing the state with the
  final `next`, after retirement and compaction, key by key. A changed key carries its whole new
  value; `uncertain_installations`, a set, uses `set` with `null` values and `del`.
- **Typed, closed.** One optional upsert map and one removal list per `State` collection,
  `deny_unknown_fields`. An unknown collection or format version refuses replay. `diff` names
  every `State` field, so adding a field stops compiling until a frame carries it.
- **Scalars.** A key absent from `scalars` is unchanged and a key present is set, `registration`
  to `null` included.
- **Never in a frame:** `v`, `role`, `instance`, `sealed_authority`.
- **Replay never runs a transition.** It sets and removes keys; a removal of an absent key
  refuses.
- **Complete** means ends in `\n` and the digest matches.

### Commit, snapshot and size

- **Commit.** Retirement, compaction and capacity checks as today, on the running size; then the
  diff, then one `write` to the `O_APPEND` fd and an `fdatasync`. A short write, a write error or an
  `fdatasync` error poisons the writer and is never retried (a retried fsync can report success
  for lost data). The in-memory state does not advance.
- **Snapshot.** A commit whose frame would take the log past `LOG_SNAPSHOT_BYTES` (4 MiB) writes
  a v2 snapshot at its seq instead, through today's `journal.next` sequence, then
  `ftruncate(journal.log, 0)` and an fsync. A crash between the two is row 4. Open snapshots too.
- **Reader bound.** A reader refuses a log over `LOG_READ_BYTES` (32 MiB, twice the journal cap)
  with `LogTooLarge`. It is a bound of the format a release reads, separate from the writer's
  snapshot threshold, so a later release can raise its threshold up to it. **A release's writer
  threshold must stay at or below the reader bound of every release it can roll back to**:
  a rollback reads the log the newer release left, and refuses one over its own bound.
- **Caps** keep their meaning: 16 MiB and 16,384 records, on the **v1 canonical size**, kept
  incrementally. Compact JSON is additive over `BTreeMap` and `BTreeSet` collections, so a
  commit changes the size by the serialised changed entries and the `{}` / `,` of the collections
  that became empty or non-empty. Every snapshot compares the v1 bytes it serialises with the
  counter, re-bases the counter on them, and logs an ERROR `execution journal size drift`
  (`diagnostic = "execution_journal"`, both numbers) on a mismatch. An over-cap snapshot is refused
  before it is written.

### Recovery at open

Deterministic; it never guesses and never truncates. N is the snapshot's `seq`.

| # | Found on disk | Outcome |
| --- | --- | --- |
| 1 | v1, no log or an empty log | today's open |
| 2 | v1, non-empty log | **refuse** |
| 3 | v2, no `journal.log` | **refuse** |
| 4 | v2, empty log or only frames ≤ N | accept; skip the frames without checking their instance (a crash between a snapshot and its truncate) |
| 5 | v2, frames N+1…M consecutive, each carrying the snapshot's instance | replay, then today's open |
| 6 | frames ≤ N followed by frames > N | **refuse** |
| 7 | a seq gap, a frame above N of another instance, a bad digest before the last line, an unknown collection or format | **refuse** |
| 8 | the last line without `\n`, or with a bad digest (a **torn tail**) | **refuse**; never truncate |
| 9 | `journal.next` retained | refuse, as today |
| 10 | no `journal.json`, `journal.log` present | **refuse** |

After replay, open validates as today (`validate_state`, `over_capacity`) and always writes its
own snapshot with the new instance, so frames above a snapshot always carry its instance.

- **A complete last frame is applied.** Its commit returned an error or never returned, so its
  caller made no external effect. It is today's rule for a rename that landed before a failed
  directory fsync. **Narrowing:** the complete frame of a failed `fdatasync` is applied at the
  next open, where today a failed write leaves `journal.next` and refuses.
- **A torn tail refuses**, because a frame acknowledged and then torn by a disk that lied looks
  like one that was never acknowledged. `journal repair-tail` archives the bytes after the last
  complete frame and truncates, on an operator's decision.
- **The refusal window shrinks, but not to zero.** A crash needs to fall inside one `write` of
  one frame, but a frame starts at an arbitrary offset, so even a 1.5 KB frame crosses a page
  boundary about a third of the time and a kill can stop a buffered write between pages. The
  kill tests cover small frames that cross a page boundary.
- **First log after a v1 file or an empty directory:** the v1 file is written first when there is
  none, the empty log is created and fsynced with its directory, then the v2 snapshot is renamed
  in. A crash before that rename leaves the fresh or v1 state (no log, or an empty one), or row 9 when `journal.next` is retained; after it, row 4.

### Close

`Journal::close(&mut self)` moves the journal to a terminal `Closed` state: every commit and read
after it, through any view or reader, returns `Closed`. A journal that writes a log then **folds**,
in two writes: a v2 snapshot at the current seq followed by an empty log, then `journal.json` as
v1 and `journal.log` unlinked. Every crash point is row 4, row 1 or a v1 file.

It runs **on SIGTERM only**: the daemon after its machines are closed, the authority after its
server drained, under the issuer lock. A SIGUSR2 hand-over ends in `process::exit` and runs
nothing: the next process replays at most one log (4 MiB at the writer's threshold). A close that fails leaves v2 and a log, which
the next open accepts. A runtime that writes no log (N) and opens a v2 journal replays it and
folds it at once, so it goes on in v1.

### Release N

N carries the whole reader and the complete writer. **The writer is unreachable in production:**
the only constructor that gives a `Journal` a log is `Journal::open_logged`, compiled for this
crate's tests. There is no switch, environment variable or config field, and `open`,
`open_guarded` and every service call leave the log off. A test opens, commits and closes through
every production path and finds no `journal.log`.

| In N | |
| --- | --- |
| Open | v2 and the log, the ten rows above, one fixture each |
| Close | on SIGTERM in the daemon, the authority and the fleet's own execution listener |
| Writer | frames, snapshots, the incremental size and its re-base check, format `f: 1`, `format: 1`; tested, not reachable |
| Probe | `execution-journal-capabilities` answers `execution-journal-log-v1` in `briqyardd` and `briqyard-fleet`; N requires it of no candidate |
| Verbs | `briqyard-fleet journal read`, `repair-tail`, `fold`; `authority journal-project` on a directory |
| Guarded open | accepts only a v1 `journal.json` with no log, or an empty log (no frames); a guarded authority never appends |
| Not in N | any log written by a service; the install reserve as a delta (N+1 computes the reserve's size by the full serialisation it does today) |

### Operator verbs

- **`journal read <dir>`** prints the folded v1 state with every credential string (a delegation
  intent's grant and allocation tokens) replaced by its digest, plus `seq`, `log_bytes`, `bytes`
  (the exact v1 size, credentials included) and `incomplete_tail`. It **never takes `writer.lock`**:
  taking it, even briefly, can make a starting writer's `try_lock` fail and stop a daemon during a
  roll. It opens `journal.json` and `journal.log`, replays, and fails with `journal_changed` when
  `journal.json` was replaced under the read. It accepts euid 0 or the owner of the directory, and
  checks the files' owner against the directory's. It reports an incomplete tail and does not
  decide: a caller that knows the unit is stopped fails closed on it; on a running unit it is a
  writer mid-append.
- **`journal repair-tail <dir>`** takes the lock, archives the bytes after the last complete frame
  into `journal.tail-<seq>-<unix time>` (`0600`, fsynced), then truncates. It refuses a journal
  with no torn tail and one damaged anywhere but its end.
- **`journal fold <dir>`** takes the lock and writes a stopped v2 journal as v1, without changing
  its instance or allocations.
- **`authority journal-project`** accepts a directory and projects its folded v1 state.

### Rollback and probes

A live log makes `journal.json` a v2 file that every earlier runtime refuses, so a rollback below
the release that reads logs needs the journal folded first.

- **Release N** reads logs and writes v1. It answers the new probe and requires nothing new.
- **Release N+1** writes logs. It requires the probe of every daemon candidate and of the fleet
  candidate (the authority runs that binary).
- **`scoped-execution-capabilities` is unchanged** (`scoped-execution-v2`): every hand-over checks
  the candidate byte for byte against the running daemon's own answer, so changing it would make
  an older daemon refuse N and N refuse a rollback to N−1.

| Transition | Result |
| --- | --- |
| earlier → N | allowed: the older daemon does not know the new probe |
| N → earlier | allowed: N requires nothing new and wrote only v1 |
| N → N+1 | allowed |
| N+1 → N | allowed, automatic rollback included: N reads logs |
| N+1 → below N | refused by the installer; by hand, only after a clean stop (which folds) or `journal fold` |

Every runtime from N opens every journal. An earlier runtime opens a journal that was stopped
cleanly or folded, and refuses a live one rather than misreading it. This replaces "every earlier
runtime opens it" in ADR 0149 and ADR 0168.

N+1's roll is gated on every reader of `journal.json` outside this repository reading a v2
journal through `journal read`. Two of them read a wrapper as an almost empty state without
failing, so calendar order is not a gate.

### Both roles

The host role's `consume` and `mark_dispatched` are durable when they return, because their frame
was `fdatasync`ed. Dispatch sends no guest frame before then, so a crash leaves either no frame,
or the admission consumed with nothing sent: today's rename-then-crash state.

## Alternatives

- **One log per collection, or sharded snapshots:** a cross-file commit protocol.
- **An embedded KV store:** a new dependency and a format no operator tool reads.
- **Logical per-action records:** replay would depend on the transition logic of every past version.
- **An off-lock snapshot thread:** two log files, a thread, and poisoning across threads, for a p99 never measured.
- **Folding on hand-over:** unreachable before `process::exit`, and a late commit after the fold would leave v1 with a non-empty log.
- **Changing the existing capability probe:** blocks the forward roll.
- **Writing logs in the first release:** a rollback after a crash would fail closed until an operator folds, and automatic rollback cannot fold.
- **A permanent downgrade floor:** no rollback below N for a change to recovery code.
- **No barrier:** a silent highwater regression on rollback.

## Consequences

Per-commit IO and serialisation stop growing with the journal once N+1 turns the writer on. The
clone, the sweep and the diff stay linear in journal size; the effect is not claimed here and is
measured with the writer on, per role. A snapshot costs about one of today's commits per 4 MiB of
log. Operators gain three verbs and runbook entries for a retained `journal.next`, a torn tail
and a fold before a rollback below N.

## Verification

- Replay and fold equivalence over random walks of every collection kind; the running size equals the serialised size after every commit; the drift re-base.
- A fixture for each of the ten rows; failure injection at every checkpoint of an append, a snapshot, an open and a close.
- Kill tests: a child aborted mid-`write` of small frames at a page boundary, and killed at random; every acknowledged commit is there at the next open, and nothing after a torn frame is accepted.
- The v2 wrapper does not parse as a v1 state; the older runtime's refusal is recorded in the PR.
- `scoped-execution-capabilities` unchanged; the transitions above, as far as one tree can test them.
- Guarded-open refusals; no production path creates `journal.log`.
