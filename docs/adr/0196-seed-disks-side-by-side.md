# ADR 0196: A seed create makes its two disks side by side

Date: 2026-12-24 · Status: accepted

## Context

A seed create with a `/work` volume cloned the root disk, waited for its device, then made the
data volume and formatted it. Neither needs the other. In a nested KVM guest the clone and its
wait took about 70 ms and the format about 55 ms of a 565 ms create.

## Decisions

**The two run at once.** Their common parent dataset is made first, so the two `zfs` commands do
not race to make it. The create goes on only when both ended, whatever either answered: a failed
create destroys no dataset a command still works on.

Nothing else changes: the record is durable before either starts, a failed or cut create is
cleared as before (destroying the machine removes the parent dataset and whichever disks are in
it), and each volume still gets its own filesystem with a random UUID.
