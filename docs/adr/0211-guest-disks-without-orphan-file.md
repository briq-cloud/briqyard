# ADR 0211: Guest disks are made without ext4's orphan_file

Date: 2026-12-30 · Status: accepted

## Context

Ubuntu 26.04's `mke2fs` turns ext4's `orphan_file` on. The guest kernel reads that file whole,
one block at a time, at every mount: 2 MiB on the 10 and 20 GiB disks measured here. A cold boot
mounts the root disk and each volume; a create from a seed mounts its fresh volume. A memory wake
mounts nothing.

## Decision

The daemon formats every guest disk with `-O ^orphan_file` (`image::mkfs_ext4`).

The image cache's key does not change. A root disk built before keeps the feature until the image
is built again (a new init, or after the image was collected). A new key would end the eligibility
of seeds and templates, which are matched by it.

Existing disks are never converted.

## Numbers

A disposable GitHub `ubuntu-26.04` KVM runner (nested virtualization), 30 rounds, old and new
disks alternating, to the first command's answer. Root disk 20 GiB, volume 10 GiB. Medians:

| | with | without | saved (paired, 95 %) |
|---|---|---|---|
| Cold boot, root | 366 ms | 321 ms | 44 ms (38–48) |
| Cold boot, root and volume | 419 ms | 346 ms | 74 ms (71–80) |
| Create, image cached | 700 ms | 650 ms | 52 ms (47–54) |
| Create, image cached, volume | 962 ms | 867 ms | 97 ms (88–101) |
| Create from a seed, volume | 603 ms | 555 ms | 55 ms (46–59) |

Each block read is a VM exit, which costs more under nested virtualization: expect less on bare
metal. Not measured there.

## What is lost

`orphan_file` spreads the list of files deleted or truncated while open over several blocks, so
that many CPUs can add to it at once. Without it the list is the older one in the superblock,
under one lock. A guest that does this heavily on many vCPUs may see contention; not measured.
Crash recovery is the same: the journal is replayed and the orphans are removed at the next mount.

## Compatibility

The kernel reads both forms, and each disk says which it is. Checked on the runner with the real
daemon before and after this change: old disks boot under the new daemon, new disks under the old
one, a snapshot suspended under one resumes under the other, a killed VMM leaves a journal and an
orphan that the next boot clears, and `e2fsck` then finds both kinds of disk clean.
