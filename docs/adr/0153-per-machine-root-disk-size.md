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
reads as the host's default. The record stores the size only when the create named one: `0` (absent
on the wire, never serialized) means "the host's default", and `Record::root_gb(default)` is the one
reading of it (image key, remake, root swap, geometry checks, sealing, the view). Nothing rewrites a
record at start-up, so the bytes of every record, journal and fingerprint from before the field are
unchanged, an assigned run's journal replays as written, and an upgraded host keeps the image keys it
already has. The host's own default is in `GET /v1/status` (`root_disk_gb`; absent from a daemon from
before it, whose default is 8).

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
volume size). A restore keeps what the backup's stream carries: after the disks are received the root
volume's size is read back, in whole GB, and the record stores it as its root, always explicit: a size
learned from a stream is a fact, so a later change of the host's default does not change the machine
(a backup from before the field, made on a host whose default was another, restores at the size it
had). The create's pool check runs before anything is received and asks for the backup record's root;
a record from before the field names none, and the check asks for the host's default. The same holds
for a named memory clone, whose root is its sealed artifact's. Only a create that names no root stores
`0`. Both refuse the field, as a named memory clone and a warm slot do.

**Seeds are sealed per root size.** ADR 0091's rule stands: the request names the shape, nothing is adapted.
A `templates.sandbox_recipes` entry gains an optional `root_disk_gb` (default: the host's, so existing
configs are unchanged; one of the host's sizes), part of the recipe's identity: one image, size and volume may
be approved at several roots. The builder is created with `root_disk_gb` like any create and the seal writes
the builder record's root into `artifact.recipe.root_disk_gb`. A create against a seed names the seed's root
(absent: the host's default); another is refused, never served cold. The fleet's seed check, the admission
requirement and the create body carry the same `root_disk_gb`, and the host's snapshot listing says the
sealed root (`clone_root_disk_gb`). The fleet compares both against the host's default when one is
absent: a seed is offered when its root equals the requirement's, or the host's default for a requirement
that names none. A daemon from before the fields reports neither its default root nor its seeds' roots,
and ignores a root it is asked: its default may be any size, so with either unknown a seed serves only a
requirement that names no root (as before the field), never an explicit one, which places cold. A
requirement or an admission with `root_disk_gb: 0` is 400. Rolling upgrade: creates that name a root place
cold on a host not yet upgraded, and are served by its seeds only after it is; a caller that names roots
only once every host is upgraded never sees it. Unbound warm slots are made at their seed's root and a slot is claimed only by
a create at it; configured warm slots keep the host's default (no change to their charge, which is
already the recipe's root, ADR 0074).

**The create's pool check counts the root.** ADR 0040's check (admits, reserves nothing) now asks for the
root plus the volume instead of the volume alone, so a create is refused 503 `capacity` when the pool's
free space is under the sum. A warm slot keeps the old check (its volume only): the warm policy already
admits its full root and volume against sampled free space (ADR 0074), and the extra `zfs get` per slot
made the parked-worker warm test miss its 5 s bound in 3 of 8 runs under load, none of 16 without it. The sum
and the comparison are in `u64` (a volume of `u32::MAX` GB is refused for the pool, never wrapped). The root does not enter the namespace's `disk_gb` quota, the placement's disk
need, nor `disk_pressure`.

## Consequences

**Thin overcommit.** A root disk of 50 GB written to the end takes 50 GB; the pool check is a floor at
admission, not a reservation, so many large roots can overcommit a pool as large volumes can. The
unchanged `disk_pressure` condition (free space under `conditions.disk_free_pct`) and the image removal under
it are the brake. Unmeasured: how full real workloads fill a 25 or 50 GB root; the time to build an image at
25 or 50 GB (`mkfs.ext4 -d` into a larger volume, writes are of the content, not the size); the extra pool
space of the variants; usage's `root_gb_hours` for a non-default root. No benchmark backs this ADR: the
unit tests run on the fake ZFS, the native suites are pending (below).

**The fleet places a root only where the host lists it.** `GET /v1/status` also reports `root_disk_sizes_gb`
(the host's list, always holding its default). The fleet keeps both per host and a placement (a create, a
requirement, a legacy admission; cold or seeded) considers only hosts that list the root it names, so a
host without the size is skipped like any other unfit host (503 `capacity` when none lists it) instead
of answering 400 and being chosen again. A daemon from before the field reports no list and no default,
ignores a root it is asked, and so takes only a create that names none. A namespace already bound to a
host that lacks the size gets the daemon's 400, which names the sizes it offers. A host's sizes are an
operator setting (`root_disk_sizes_gb` in its config, added through the runtime operation before a caller
starts naming roots); bootstrap leaves the list unset, which offers the default alone.

**Config bound.** `root_disk_gb` itself is 1 to 256, whether or not `root_disk_sizes_gb` lists it.

**No daemon rollback below this ADR once a machine has a non-default root.** An older daemon reads
every record as the host's default root, so it would boot such a machine on an image and a root swap at
the wrong geometry. The record is the one new durable fact: a rollback is safe only while every machine
is at the default. [OPERATIONS](../OPERATIONS.md#upgrade) says so; nothing in the code enforces it.

**Reopen** if a host needs more than a few sizes (the variants multiply images), if a root must grow for a live
machine (it would need an init change, with its rebuild), or if roots are billed or counted in quotas.

**Validation pending:** `hack/e2e.sh` and `hack/fleet-smoke.sh` with a host listing two sizes, a create at the
second, a seed sealed at it and a mixed-root restore were not run; they need the VMs.
