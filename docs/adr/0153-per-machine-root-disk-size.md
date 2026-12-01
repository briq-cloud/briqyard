# ADR 0153: The root disk's size is the machine's, chosen from the host's list

2026-12-01 · Status: implemented candidate; native validation pending

## Context

Every root disk was `root_disk_gb` of the host (8 GB, ADR 0002): one value for the whole host,
in the image key (`sha(digest|init|root_gb)`), in the image's zvol and `mkfs.ext4 -d`, in the
recipe of every sealed seed (ADR 0076, 0091) and in the charge of a warm slot (ADR 0074). A control
plane that sells larger root disks per plan (8, 25 and 50 GB) had no way to ask for one. The roots
are thin (only written blocks take space), unbilled and outside a namespace's disk quota (ADR 0040):
that does not change.

## Decisions

**The caller chooses the root size on create, from a list the host offers.** `CreateMachineRequest.root_disk_gb`
is optional; absent is the host's `root_disk_gb`. The daemon's `root_disk_sizes_gb` (default
`[root_disk_gb]`, which it must contain, each 1 to 256) is the cap, the opt-in and the bound on the image
variants a host builds: any other size is 400 `invalid`, naming the sizes offered. A daemon from before
the field ignores it (the wire has no `deny_unknown_fields`), so a caller that needs the size reads
`root_disk_gb` on the machine it got. The machine view echoes the size; a record from before the field
reads as the host's default (`migrate`), so an upgraded host is unchanged and its image keys are the
ones it already has.

**The image is built at the size; nothing grows after the clone.** `images.ensure(image, root_gb)` and
`key(digest, root_gb)` take the size: the key was already a hash of it, the image zvol is created and
formatted at it, and a machine's root is a plain clone of the image's `@base`, born at the right geometry.
Growing after the clone would need the init to resize the filesystem at boot, and a changed init changes
its digest: every image would rebuild and every seed would seal again (ADR 0076, 0101). A live grow of a
root disk has the same cost and a memory snapshot fixes the geometry the guest saw. The price is one
image variant per (digest, size) a host is asked for, built on first use like any image and removed with
the others when unused (`image_keep_days`).

**A machine keeps its root for life.** `remake_root` (an image change, ADR 0024), the assigned root swap
and the live creation checks use the record's size. A fork keeps its source's (a ZFS clone keeps the
volume size) and a restore the backup's recorded size (a backup from before the field restores at the
host's default); both refuse the field, as a named memory clone and a warm slot do.

**Seeds are sealed per root size.** ADR 0091's rule stands: the request names the shape, nothing is adapted.
A `templates.sandbox_recipes` entry gains an optional `root_disk_gb` (default: the host's, so existing
configs are unchanged; one of the host's sizes), part of the recipe's identity: one image, size and volume may
be approved at several roots. The builder is created with `root_disk_gb` like any create and the seal writes
the builder record's root into `artifact.recipe.root_disk_gb`. A create against a seed names the seed's root
(absent: the host's default); another is refused, never served cold. The fleet's seed check, the admission
requirement and the create body carry the same `root_disk_gb`, and the host's snapshot listing says the
sealed root (`clone_root_disk_gb`). Unbound warm slots are made at their seed's root and a slot is claimed only by
a create at it; configured warm slots keep the host's default (no change to their charge, which is
already the recipe's root, ADR 0074).

**The create's pool check counts the root.** ADR 0040's check (admits, reserves nothing) now asks for the
root plus the volume instead of the volume alone, so a create is refused 503 `capacity` when the pool's
free space is under the sum. The root does not enter the namespace's `disk_gb` quota, the placement's disk
need, nor `disk_pressure`.

## Consequences

**Thin overcommit.** A root disk of 50 GB written to the end takes 50 GB; the pool check is a floor at
admission, not a reservation, so many large roots can overcommit a pool as large volumes can. The
unchanged `disk_pressure` condition (free space under `conditions.disk_free_pct`) and the image removal under
it are the brake. Unmeasured: how full real workloads fill a 25 or 50 GB root; the time to build an image at
25 or 50 GB (`mkfs.ext4 -d` into a larger volume, writes are of the content, not the size); the extra pool
space of the variants; usage's `root_gb_hours` for a non-default root. No benchmark backs this ADR: the
unit tests run on the fake ZFS, the native suites are pending (below).

**Reopen** if a host needs more than a few sizes (the variants multiply images), if a root must grow for a live
machine (it would need an init change, with its rebuild), or if roots are billed or counted in quotas.

**Validation pending:** `hack/e2e.sh` and `hack/fleet-smoke.sh` with a host listing two sizes, a create at the
second, a seed sealed at it and a mixed-root restore were not run; they need the VMs.
