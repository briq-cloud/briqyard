# ADR 0162: Retire idle-protection receipts after their effects end

Date: 2026-12-03 · Status: accepted · Amends [ADR 0124](0124-durable-execution-admission.md) and [ADR 0156](0156-handover-fence-witness.md)

## Context

A host that has written 4,096 idle-protection receipts refuses its next protection,
even when every command has finished. Restarting reloads the same files. Removing
all expired receipts is unsafe: their maximum expiry is the start of each machine's
idle window, not the end of that window. A renewable operation can also outlast its
initial protection.

## Decisions

**Retain coverage in the existing format.** Keep an original receipt at the maximum
expiry for each surviving machine, and one receipt of the strongest schema the
store contains. A receipt can cover more than one machine. This preserves the
idle calculation across later changes to the sleep window, without rewriting
machine use or its version. The retained evidence also lets an older reader
reconstruct the same maxima and the required protocol if the floor marker is lost.

**Prove both lifetimes before unlinking.** A fresh protection commits a qualified
lower wall-clock bound to the namespace fence before the receipt store can sweep.
The old expiry must be more than the fence's permitted rollback (5 s) behind that
bound. The command must also have drained on the monotonic clock, including any
renewable extension. Opening the store proves neither: startup consumes its witness
or takes the full drain before serving grants. Uncertain writes still fence
acknowledgements, idle stops and hand-over.

**A pending owner outlives its timer.** The installer holds the receipt through its
journal write. A dispatch holds the initial receipt and every accepted continuation
receipt until its terminal write finishes or the sole dispatch future is abandoned.
One operation finishing cannot release another's pin. Abandonment doesn't shorten
either clock bound or clear the independent consumed admission. Pins are local
to the incarnation: a restarted journal cannot finish or resume its predecessor's
guest command.

**Delete only redundant files.** Select the receipts to retain before deleting any,
so every prefix of a sweep leaves the coverage intact. Make machine absence
durable before relying on it, and sync the receipt directory before acknowledging
a grant that uses a freed slot. No replacement record or extra slot is needed to
recover a full directory. Sweep under normal grant traffic as well as under count
or byte pressure; a store full of indispensable evidence still refuses.

At startup, a crash during a renewable stamp can leave 4,096 committed files
and unpublished temporary files. An old daemon could inherit up to 4,096
temporary files and leave one more at its next failed write. Count those
separately from the 4,096 committed receipts. A bounded pass checks names and
types before removing regular writer temporaries and syncing the directory.
Temporary bytes are never interpreted as a receipt. The strict inspection of
committed records keeps its original count, byte and time bounds.

**The ID binding lasts through retirement, not forever.** While the receipt is
retained, the same admission ID must match its original targets and expiry. After
retirement the original expired request still fails. A fresh binding of that ID
needs the normal authenticated installation, current ownership, valid targets and
deadline, and a journal acknowledgement. Removing a receipt doesn't forget a
prepared or consumed dispatch, restore an allocation, or issue a permit. Retaining
every arbitrary ID forever would reintroduce unbounded history.

When the native receipt is gone but its old journal row remains, the installer
returns the old deadline it saw under the journal lock alongside the pinned new
receipt. The journal replaces only that deadline, strictly past its own lower
clock bound, after checking current ownership and the new binding. A delayed
acknowledgement cannot replace a newer row.

## Consequences

Disk use follows outstanding commands and the machines whose deadlines still
matter, rather than all past grants. The 4,096-entry and 32 MiB limits, startup
inspection, and schema 5/6 downgrade rules remain unchanged. An older compatible
daemon can read the surviving receipts but won't retire subsequent history.
