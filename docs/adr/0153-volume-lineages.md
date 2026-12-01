# ADR 0153: Volume lineages: a data disk that later machines start from

Date: 2026-12-01 · Status: proposed · Amends ADR 0128 (a create from a lineage is admitted, with the lineage's host as a preference) · Builds on ADR 0002 (zvols, clones), ADR 0026 (one encryption root), ADR 0031 (swap, promote, tidy), ADR 0056 (a fork's namespace on its source's host), ADR 0092 (copy consistency) · Measured: [research/2026-12-01-volume-lineage-probe.md](../research/2026-12-01-volume-lineage-probe.md)

## Context

A machine's data volume (`<pool>/m/<id>/data`) is destroyed with the machine. Some workloads want their data disk to outlive the machine and come back in the next one: a CI runner's dependency caches (package stores, build caches, image layers), downloaded again on every run today. Many such runners run at once, each for minutes. The control plane wants:

- a named data disk, a **lineage**, that outlives machines;
- each new machine starting from a copy-on-write clone of the lineage's current content, so machines running at once never share a writer;
- a machine that ends cleanly able to make its disk the lineage's new content, a **publish**;
- the root disk unchanged: from the image (or a seed), never from the lineage.

A fork cannot do it: it clones the source's root disk as well (ADR 0002), so the machine would boot the source's root rather than its image.

Measured on an encrypted file-backed pool (ZFS 2.2.2, x86_64 runner; [research](../research/2026-12-01-volume-lineage-probe.md)):

| What | Result |
|---|---|
| A new volume (`create -s`) | `refreservation none`, 0 MB used; 403 MB used after 400 MB written |
| A clone of it | 0 MB used; 121 MB after 120 MB rewritten |
| Clone, rename from `m/<id>/data` into `v/`, device link | 28–37 ms, 19–25 ms, 54–55 ms (p50 of 20, two runs) |
| Promote of the new head; the tidy after it | 35–46 ms; 160–209 ms. A publisher two generations behind: 835 ms (one sample) |
| 20 publishes at 30 % churn, with promote and tidy | 1 dataset, 3 snapshots, pool 780 MB; head and every reader byte-exact |
| Two and three publishers of one generation; a publisher two generations behind with a reader pinning the middle; a delete with no reader | 1 dataset and 1 snapshot after each; the reader exact; 0 left after the delete |
| `volmode=none` | inherited from the parent at a rename: the device node stays; set on the volume: the node goes |
| The same without promote or tidy | 21 datasets, 21 snapshots, pool 2852 MB; the first generation cannot be destroyed (`volume has children`) |
| `destroy -r` of a lineage while a reader lives | refused (`dependent clones`) |
| Promote when both sides hold a snapshot of the same name | refused (`conflicting snapshot`) |
| 16 clones of one generation at once | 315–400 ms; 16 synced 100 MB writers, 144–365 MB/s in total on shared runners |

## Decisions

**A lineage is a host resource beside machines.** `<pool>/v/<lineage>/<generation>`: sparse zvols like every disk, one per generation, each sealed by a snapshot `@p-<generation>`. A generation is named after the machine that published it (machine ids are generated, `machine/mod.rs`), so seal names never collide on a promote. The lineage's record (`state/lineages/<id>.json`): id (the caller's, validated as a machine id is), `team`, `size_gb` (the largest published), `head`, generations with the machine that published each, `readers` (machine → generation), `publishing` (machines between their rename and their recorded head), `state` (`live` or `deleting`). One lock per lineage. Lock order: a machine's lock, then the lineage's; nothing else is taken under the lineage's. A lineage lives on one host; **the caller names the host** in every call about it, and the fleet keeps no index of lineages (the control plane decides which host holds one, and may hold a stale copy on another host until it deletes it).

**A create may start its volume from a lineage.** `volume: {size_gb, mount, from: {lineage, empty?}}`. Every create that may publish into a lineage names it; `empty: true` (a miss in the caller's admission) gives an empty volume without reading the head, and records `volume_from` with a `null` generation, so its machine can still publish (that is how a lineage is born or re-homed).

1. In one short section under the lineage's lock, after the create's existing-request lookup (ADR 0048: a retried create writes no second reader) and before the pool check (`room_on_pool`, `create.rs`), released before the namespace and `add_machine`: the lineage is `live` and its `team` equals the machine's `team` label, else 400 `invalid` (the daemon cannot own the tenancy, ADR 0056, but it refuses a mismatch it can see); the head and its size are read and the machine written to `readers`. A head larger than the request's `size_gb` is not cloned: the create gets an empty volume of the size asked and `volume_from` with a `null` generation and `reason: size`, so the caller's disk accounting holds exactly what it admitted. Every later failure of the create removes the reader (a drop guard covers each error exit); a crash leaves one the start-time drop removes. The record carries `volume_from: {lineage, generation, team}`; the team is copied, since the label can change later (`update.rs`).
2. The make path for a lineage start is its own (`Make::Lineage`, no `mkfs`): it retakes the lineage's lock, finds the dataset that holds `@p-<generation>` now (a publish since step 1 may have moved it by a promote), runs `zfs clone` alone (36 ms measured; the device wait is outside the lock), releases the lock, waits for the clone's link by name (ADR 0046), then grows it with `fit_volume` when the record's size is larger than the head's. A reader's generation is kept by the tidy whether or not its clone exists yet.
3. A lineage that is missing or `deleting` at step 1 gives a fresh empty volume and `volume_from: {lineage, generation: null, team}`: a cache that is gone is not an error.

Every path that drops a machine without a destroy (the create's rollbacks, `create.rs`) removes its reader; `create_failed_locked` keeps the record and so the reader, until its destroy. At start, readers whose machine has no record are dropped, then datasets under `v/` that no lineage record names (as a generation or in `publishing`) and no machine's `publishing` intent names are destroyed. That sweep runs only when every file under `state/lineages` was read and parsed; otherwise it is skipped and logged, as the reader sweep defers on an unreadable record. `from` is refused with `fork`, `restore`, `sandbox_seed`, template builds and a backup policy, and a machine with `from` gets no backup policy from the host's default (`default_every`) (a seeded destination gets a fresh disk, ADR 0076; a later ADR may relax it).

**A machine with `volume_from`, `empty` included, is neither a fork source nor snapshotted nor backed up** (409): its disk becomes lineage history at a publish, and a clone of it would pin a generation outside the lineage's record.

**A publish is part of a destroy.** `DELETE /v1/machines/{id}?publish=<lineage>`, checked before the machine is marked `destroying` (`shutdown.rs`):

1. The machine is `stopped` and its last stop is `filesystem` (ADR 0092, `consistency.rs`); a publish never stops a machine. A suspended machine (a memory snapshot kept) is refused by an explicit check, since the stop evidence does not read it. Which of a team's machines may publish is the caller's policy: the daemon checks the team, not trust. Running, or any other evidence: 409 `unclean`, nothing changes; the caller destroys without `publish`.
2. The lineage is the one its `volume_from` names (a `null` generation included): anything else, or no `volume_from`, is 409. A disk smaller than the lineage's size is a destroy without publish (a lineage never shrinks). Publishing a clone of lineage X into Y would make Y depend on X for good.
3. The lineage is `live` and its team is the one `volume_from` recorded, or it does not exist on this host: then the publish creates its record (the recorded team, the machine's size). A lineage that went `deleting` gives a destroy without publish, and the answer says `published: null`.
4. The intent `publishing: <lineage>` and the state `destroying` are written in one save (`write_private`, atomic). The destroy goes on; where it destroys the disks (after the last usage sample, `final_meter`), under the lineage's lock: the lineage's record is created if step 3 found none, the machine joins its `publishing`, then `rename m/<id>/data v/<lineage>/<id>` (one encryption root, ADR 0026) without waiting for a device link, `volmode=none` on it, `snapshot @p-<id>`, `promote` until the origin is outside the lineage, `head = <id>`, the generation recorded, `publishing` cleared, the reader dropped; then the rest of the disks go as today, then the tidy.

A crash is finished, not undone, as a restore is (ADR 0031): a retry or the daemon's start follows the intent, not the checks, and completes the step it finds (`m/<id>/data` still there, or `v/<lineage>/<id>` without its `volmode`, its seal, its promote or the head). At start, publishes are finished before any lineage's tidy. A lineage that went `deleting` in between gets the generation destroyed instead. The answer carries `published: {lineage, generation}`. A retried DELETE after the machine is gone answers success as today; the generation's `published_by` in the lineage's record is how a caller that lost the answer learns it.

Last publish wins on a host: the order the lineage's lock takes them. Each publish gets a `seq`: the host's clock in microseconds (an integer below 2^53, exact as a JSON number), made strictly greater than the lineage's last, so it keeps rising across a pruned tombstone or a lost record. It is returned in `published` and kept with the generation in `published_by`, so a caller that records answers out of order, or lost one, can tell which is the head.

**A tidy per lineage, repeated until nothing goes**, after a publish, a reader's destroy and at the daemon's start: a dataset that is neither the head nor in `publishing` and holds no snapshot is destroyed; a snapshot that is not the head's seal, not a reader's generation and that nothing clones (`clones` empty or `-`) is destroyed. It decides under the lineage's lock and runs each `zfs destroy` outside it, so a create never waits on a busy retry (`zfs/snapshot.rs`); the candidates are re-read under the lock before each one. Measured: two and three publishers of one generation, a publisher two generations behind with a reader pinning the middle one, and a delete all end at the expected datasets and snapshots with exact bytes ([research](../research/2026-12-01-volume-lineage-probe.md)).

**Deleting a lineage.** `DELETE /v1/lineages/{id}?host=`: `state: deleting` written first (a create from it gets an empty volume, a publish into it is a destroy without publish), then the tidy with no head destroys all it can; what a reader's clone depends on goes when that reader is destroyed. The answer and `GET /v1/lineages/{id}` say `deleting` with the readers left. The deletion time (when `deleting` was written) is kept on the lineage's record as a **floor**: when nothing else is left the record stays as a tombstone (id, team, floor). A publish from a machine created before the floor (both times on the host's clock) is a destroy without publish, so a deleted lineage never comes back with old content; a machine created while the delete was starting counts as older and costs one cold run. A machine created after it starts empty (a create from a tombstone is a create from a missing lineage), and its publish makes the lineage live again with the floor kept, so a re-home onto a host the lineage once left is never blocked and an older machine still cannot publish into it. The floor, and a tombstone with it, is dropped once no machine on the host created before it names the lineage in `volume_from`. `GET` answers a tombstone as `deleted`. Missing is success.

**Listing**: `GET /v1/lineages` (`team` filter), through the fleet from every host: id, host, team, size, head, used bytes (`used`), readers, state. A host that does not answer fails the listing or is named unanswered, as machine listings are (ADR 0114).

**Device nodes.** No guest opens a lineage's disks, so a generation needs no device: the publish sets `volmode=none` on it after the rename (an inherited value does not remove the node at a rename; set on the volume, it does, measured). A clone into `m/` inherits the default from `m/` and gets its device; its link is checked by name (ADR 0046).

**Accounting.** A lineage's liability on its host, in admission and the pool guard, is `size_gb` for the head plus `size_gb` for each older generation a reader pins: a pinned generation can hold that many unique blocks. Its readers' volumes count as theirs do today. A lineage belongs to no namespace, so no namespace quota (ADR 0025) counts it: its bounds are the host's free disk, which placement counts (ADR 0006), the pool check a create makes (`room_on_pool`: free space against the size asked) and the pool guard, and the caller's own per-team limit on disk, lineages included. Usage reports a lineage's `used` bytes; a reader is charged its own writes (usage reads `m/`).

**Capability and versions.** A host advertises `volume_lineage_v1`. An older daemon accepts unknown `VolumeSpec` fields (`types/spec.rs`): the caller sends `from` and `publish` only to a host that advertises it, and reads an absent `volume_from` or `published` as a miss or as unpublished.

**Admission (amends ADR 0128).** A consumer requirement may carry `volume_from: {lineage, host}`, with the capability `volume_lineage_v1` required of the fleet and the field part of the request's fingerprint. The walk answers `volume: hit` on the lineage's host when the namespace is new or already pinned there, the host has the capability, the requirements fit there (gateway and consumer together), the host's region is in the request's `regions` (ADR 0128's allowlist), and the host is not `busy`: when `placement.spill_waves > 0`, its boot queue at or above that many waves (ADR 0130), whatever the request's spill flag and region count; with `0`, or on a host that reports no boot queue, only capacity counts. An unknown host, or one without the capability, is `host_unavailable`. Otherwise `volume: miss` with a reason (`capacity`, `busy`, `host_unavailable` for a host down, draining or upgrading, `namespace` for a namespace pinned on another host) and the ordinary walk, which may still pick the lineage's host. When the ordinary walk after a miss places the machine on the lineage's host anyway, the answer is a `hit`: the cache is local. A create carries `from` under a `hit`; under a miss, the caller decides whether the machine may publish (a `capacity` or `busy` miss should not, or a loaded host would replace a warm head with a cold one) and sends `from` with `empty: true` only then. The admission record's `volume` field is optional with a default, and a fleet release that reads it ships before the one that writes it, so a fleet rolled back past this change still loads its registry (as ADR 0130 did for `busy`). The decision is the record's, replayed as any admission's. A fleet rolled back below this change refuses the field (unknown capability) and the caller falls back to a create without `from`. Step 2 ("a fork, restore or volume source keeps today's path") no longer covers a lineage.

**CLI**: `briqyard lineage ls`, `lineage rm --host`; `machine rm --publish <lineage>`; a `FROM` column on `machine ls`.

Rejected, one line each:

- Attaching the same zvol to one machine at a time (rename it in and out): one writer for a workload that runs many at once, and a crashed machine holds it.
- Clones of clones without promote: the probe's control; space grows with every publish and the first generation can never go.
- Fixed seal names (`@sealed`): a promote refuses the collision (measured).
- A fleet index of lineage → host: a second authority beside the caller's, two copies of one id during a re-home, and nothing in the registry's backup.
- Cloning after the lock is released, as a named clone does: a publish's promote and tidy move or destroy the snapshot meanwhile.
- A lineage as a stopped holder machine: a machine slot, a namespace and a root disk for a disk.

## Consequences

- A machine starts from a lineage in about a clone and a device link (90 ms measured), plus its boot.
- A publish adds a rename, a snapshot, a promote and a `volmode` change to the destroy of a machine the caller stopped first: about 60–80 ms measured for a publisher of the head, 835 ms in one sample for a publisher two generations behind (the promote moves more snapshots). The promote runs under the lineage's lock, so a create from that lineage waits about that long; the build measures it again, with the `volmode` change.
- A lineage on a host that is lost is lost: lineages have no backups; the control plane reads that as a miss.
- Seeded starts from a lineage need a later ADR: the seed's sealed `/work` capacity and the fresh-disk rule (ADR 0076, 0091).
- Native e2e adds a lineage section (create from, publish, readers across publishes, delete with a reader, a crash between rename and promote); the stress driver adds lineage churn.
