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
| Clone, rename from `m/<id>/data` into `v/`, device link | 35–36 ms, 24 ms, 55 ms (p50 of 20) |
| Promote of the new head | 43 ms |
| 20 publishes at 30 % churn, with promote and tidy | 1 dataset, 3 snapshots, pool 780 MB; head and every reader byte-exact |
| The same without promote or tidy | 21 datasets, 21 snapshots, pool 2852 MB; the first generation cannot be destroyed (`volume has children`) |
| `destroy -r` of a lineage while a reader lives | refused (`dependent clones`) |
| Promote when both sides hold a snapshot of the same name | refused (`conflicting snapshot`) |
| 16 clones of one generation at once | 400 ms; 16 synced 100 MB writers, 319 MB/s in total on that runner |

## Decisions

**A lineage is a host resource beside machines.** `<pool>/v/<lineage>/<generation>`: sparse zvols like every disk, one per generation, each sealed by a snapshot `@p-<generation>`. A generation is named after the machine that published it, so seal names never collide on a promote. The lineage's record (`state/lineages/<id>.json`): id (the caller's, validated as a machine id is), `team` (the owner label the control plane sets on machines, ADR 0055 in briq), `size_gb`, `head`, generations with the machine that published each, `readers` (machine → generation), `state` (`live` or `deleting`). One lock per lineage. Lock order: a machine's lock, then the lineage's; nothing else under the lineage's.

**A create may start its volume from a lineage.** `volume: {size_gb, mount, from: {lineage}}`. Under the lineage's lock: the lineage is `live` and its `team` equals the machine's `team` label, else 400 `invalid` (the daemon cannot own the tenancy, ADR 0056, but it refuses a mismatch it can see); the head is read and the machine is written to `readers` before the create is answered. The clone runs after the lock is released, as a named clone's does (`make_disks`): a reader is what keeps a generation from being tidied. `m/<id>/data` is the clone, grown to `size_gb` when that is larger (ADR 0040). The machine's record and view carry `volume_from: {lineage, generation}`. A lineage that is missing or `deleting` gives a fresh empty volume and `volume_from: {lineage, generation: null}`: a cache that is gone is not an error. `from` is refused with `fork`, `restore`, `sandbox_seed` and template builds (a seeded destination gets a fresh disk, ADR 0076; a later ADR may relax it).

**A machine that started from a lineage is neither a fork source nor snapshotted.** A fork of it, a named snapshot and a backup are refused (409): its disk becomes lineage history at a publish, and a clone of it would pin a generation outside the lineage's record.

**A publish is part of a destroy.** `DELETE /v1/machines/{id}?publish=<lineage>`:

1. Under the machine's lock: the machine is stopped and its last stop is `filesystem` (ADR 0092's exit evidence), else 409 `unclean` and nothing changes; the caller destroys without `publish`. The data dataset has no snapshot and no clone of its own (the rule above). The lineage, when it exists, is `live` and of the machine's team.
2. The intent `publishing: <lineage>` is written in the machine's record, then, under the lineage's lock: `rename m/<id>/data v/<lineage>/<id>` (one encryption root, ADR 0026), `snapshot @p-<id>`, `promote` until the origin is outside the lineage, `head = <id>`, the generation recorded. A publish from a fresh disk (no origin) creates the lineage record at its size.
3. The destroy goes on as today; the machine's reader entry goes with it; then the lineage's tidy.

A crash at any step is finished, not undone, as a restore is (ADR 0031): the intent is in the record, and the next destroy or the daemon's start sees `m/<id>/data` or `v/<lineage>/<id>` and completes the step it finds. The answer carries `published: {lineage, generation}`. A retried DELETE after the machine is gone answers success as today; the generation is in the lineage's record (`published_by`), which is how a caller that lost the answer learns it.

Last publish wins on a host: the order the lineage's lock takes them. Which host holds a lineage is the control plane's to decide (briq ADR 0055).

**A tidy per lineage**, under its lock, after a publish, a reader's destroy and at the daemon's start: destroy every non-head dataset that holds no snapshot, then every snapshot other than the head's seal that nothing clones (`clones` empty). The probe's 20 publishes keep the lineage at one dataset and three snapshots; without it the chain grows by a dataset per publish and keeps every overwritten block.

**Deleting a lineage.** `DELETE /v1/lineages/{id}`: `state: deleting` written first (a create from it gets an empty volume, a publish into it is refused and its machine destroyed unpublished), then the tidy destroys all it can; what a reader's clone still depends on goes when that reader is destroyed. The answer and `GET /v1/lineages/{id}` say `deleting` with the readers left; the record is removed when nothing is left, then `GET` is 404. Missing is success.

**Listing**: `GET /v1/lineages` (`team` filter): id, team, size, head, used bytes (`used`), readers, state.

**Accounting.** A lineage's `size_gb` is disk liability on its host, in admission and the pool guard, as a machine's volume is; its readers' volumes count as theirs do today. Usage reports a lineage's `used` bytes.

**The fleet indexes lineage → host** from creates, publishes and listings, routes `/v1/lineages/*` and creates with `from` there, and lists every host for `GET /v1/lineages`.

**Admission (amends ADR 0128).** A requirement may carry `volume_from: {lineage}`, as a consumer may carry seeds today. The walk prefers the lineage's host: it answers `volume: hit` there when the namespace is new and the host fits and is not `busy` (ADR 0130's threshold, on one host); otherwise `volume: miss` with a reason (`capacity`, `busy`, `host_unavailable` for a host down, draining or upgrading, `namespace` for a namespace pinned elsewhere) and the ordinary walk. The decision is the record's, replayed as any admission's. Step 2 ("a fork, restore or volume source keeps today's path") no longer covers a lineage.

**CLI**: `briqyard lineage ls`, `lineage rm`; `machine rm --publish <lineage>`; a `FROM` column on `machine ls`.

Rejected, one line each:

- Attaching the same zvol to one machine at a time (rename it in and out): one writer for a workload that runs many at once, and a crashed machine holds it.
- Clones of clones without promote: the probe's control; space grows with every publish and the first generation can never go.
- Fixed seal names (`@sealed`): a promote refuses the collision (measured).
- `zfs destroy -d` on a deleted lineage's snapshots: deferral the record already gives, with no listing of what waits.
- A lineage as a stopped holder machine: a machine slot, a namespace and a root disk for a disk.

## Consequences

- A machine starts from a lineage in about a clone and a device link (90 ms measured), plus its boot.
- A publish adds a rename, a snapshot and a promote (about 70 ms measured) to a destroy that already stops the machine.
- A lineage on a host that is lost is lost: lineages have no backups; the control plane reads that as a miss.
- Seeded starts from a lineage need a later ADR: the seed's sealed `/work` capacity and the fresh-disk rule (ADR 0076, 0091).
- Native e2e adds a lineage section (create from, publish, readers across publishes, delete with a reader, a crash between rename and promote); the stress driver adds lineage churn.
