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

**Nothing starts it again.** `start`, `restart` and `wake` stay refused. It is stopped on request,
so the daemon's start does not boot it as it boots what the host stopped, and no restart policy
applies. The way back to a running seed is a new seal.

**It is deleted as before:** `destroy` is refused while a clone reads it.

**Sealing does not stop it.** The caller decides when, so a seed can be checked first and one
sealed earlier can be stopped too.
