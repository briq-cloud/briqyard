# ADR 0192: A sealed sandbox seed stops on request

Date: 2026-12-24 · Status: accepted

## Context

A sandbox seed (ADR 0076) keeps running after its memory is sealed, and reserves its size plus
256 MB for as long as it does. Its clones do not use that process: they map the sealed memory
file and clone the sealed disk snapshot, and clone admission asks nothing of the source's state
but that it is not being destroyed. A service template already stops its source after sealing
(ADR 0127). A sandbox builder could not be stopped: it permitted status, memory seal and destroy.

## Decisions

**A sandbox builder with a sealed memory artifact accepts a plain stop.** A request's stop only:
no suspend, and no other operation is added. Its reservation is released like any stopped
machine's. Its disks, sealed files and readers are untouched, and new clones start from it.

**Nothing starts it again.** `start`, `restart` and `wake` stay refused, and no restart policy
applies to a stop on request. The way back to a running seed is a new seal.

**The daemon's start never boots a sandbox seed**, although it boots again what the host stopped.
A sealed one has no use for the process, and a daemon that died in the middle of a stop on request
records the seed as stopped by the host, with its seal or, if that was deleted meanwhile, without
it. So a seed still running at a host reboot stays stopped after it. One the reboot stopped before
its seal stays stopped too: its seal run has failed.

**Sealed means recorded, with its bytes verified.** A seal writes its record before the record
in memory names the artifact, so one that failed to write it leaves none. Once the record is
renamed into place it is the truth, as for a clone, even if the directory sync then failed: the
artifact's bytes were synced first. Sealed does not mean a new clone would be admitted: a seed sealed by an earlier
build (another guest init or boot identity) may admit none while its existing clones read it,
and that is the one to stop.

**It is deleted as before:** `destroy` is refused while a clone reads it.

**Sealing does not stop it.** The caller decides when, so a seed can be checked first and one
sealed earlier can be stopped too.
