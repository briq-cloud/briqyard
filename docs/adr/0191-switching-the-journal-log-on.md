# ADR 0191: A host switches the execution journal log on

Date: 2026-12-24 · Status: accepted · Amends: [ADR 0175](0175-append-only-execution-journals.md) (release N+1)

## Context

ADR 0175 shipped the append-only journal in two releases. Release N, the reader and the writer
compiled for tests alone, is v0.2.28 and every release since. No service writes a log, so every
commit still rewrites the whole journal.

## Decision

**A setting per process, off by default.** `BRIQYARD_JOURNAL_LOG`, read once before the journal
opens, by the daemon (the host journal) and by the regional authority (its journal).

| Value | A journal opens |
| --- | --- |
| unset, `off` | as before: a v2 journal it finds is folded back to v1 |
| `on` | as a log writer: a v1 journal becomes a v2 snapshot and an empty log |
| anything else | a WARN, and `off` |

An environment variable, not a config field: a runtime that does not know it ignores it, so the
host's files stay readable by every release that reads logs. A guarded authority never writes a
log, whatever the setting.

**One release, not two.** Every release from v0.2.28 reads a log, so the release that carries
the switch can roll back to any of them with a live log. No conversion step runs by hand: the
open converts, and an open with the setting off converts back.

**The probe.** `execution-journal-capabilities` answers a second line,
`execution-journal-log-writer-v1`: the runtime can write a log, whether or not a host has the
setting on. What installs a runtime asks for it before it puts a writer beside scripts that
read `journal.json` alone.

**Hand-over.** While the daemon writes the log, its candidate check also requires the line
`execution-journal-log-v1`. With the setting off the checks are the previous ones: the journal is
v1 and any runtime takes it.

**Installer.** The host installer requires the reader line of every daemon it installs or
restores, and of the `briqyard-fleet` put beside it (the authority opens its journal with that
one), whatever is installed and whatever the setting. A live log outlives the runtime that
wrote it: the authority is not restarted by an install, and one that is stopped folds nothing. So
what is installed now does not say what is on disk. The floor of this installer is v0.2.28.

| Transition with a live log | Result |
| --- | --- |
| this release → v0.2.28 or later | reads the log, folds it, goes on in v1 |
| any runtime → before v0.2.28 | refused by this release's installer; by hand the older runtime refuses the v2 file and leaves it |

**Caps at open.** Opening retires the current fences. Where that passes the record cap, a log
writer's conversion and a fold now refuse before writing, as a v1 open already did: the files stay
as they were.

**Room to retire.** A log writer refuses, as full, a commit whose retired epochs plus current
fences pass the record cap. Releases that only read the log fold it without counting records, and
would write a file that the next open refuses.

**One write per frame.** A short count stops the writer, as ADR 0175 says; the rest of a frame is
never sent.

## What an operator sees

A write that fails part way (a full disk) stops the writer and can leave an incomplete last
frame. The next open refuses it, as for a crash inside one append: free space, then
`journal repair-tail`. Before, the same failure left `journal.next`, moved aside by hand.

## Verification

- A child process that admits and finishes commands, killed at 12 points, and one whose write
  fails at 5 file sizes: every acknowledged admission is there at the next open and none can be
  admitted again. The same failing writes on a full file system (tmpfs) once, by hand.
- The hand-over check, both settings.
- ADR 0175's fixtures and failure injection are unchanged.
