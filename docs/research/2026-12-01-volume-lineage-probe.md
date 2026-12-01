# Volume lineage probe (2026-12-01)

`hack/probe-volume-lineage.sh`, run by the `native-probe` workflow on its x86_64 runner: [run 46639472345](https://github.com/briq-cloud/briqyard/actions/runs/46639472345). Host side only, no guest. A file-backed pool made as the bootstrap makes it (aes-256-gcm, lz4, ashift 12); volumes as the daemon makes them (`create -s -V 1G -b 16K`). Every figure below that a decision rests on is asserted by the script (a failed check fails the run); the timings are one run on one shared runner, relative figures, not host figures. ZFS 2.2.2 here; ADR 0046 measured 2.4.1.

Earlier runs agree on space, counts and bytes: [46634538196](https://github.com/briq-cloud/briqyard/actions/runs/46634538196), [46636742474](https://github.com/briq-cloud/briqyard/actions/runs/46636742474), [46637276292](https://github.com/briq-cloud/briqyard/actions/runs/46637276292) (the first two timed a reader's checksum inside the tidy). The 16-writer throughput varied between runs on the same runner type: 365, 315 and 144 MB/s.

# Results

Pool: file-backed, aes-256-gcm, lz4, ashift 12. Volumes: 1 GiB, `create -s -V 1G -b 16K` as the daemon makes them. Working set 400 MB of random bytes, 120 MB rewritten per publish, 20 publishes. Kernel 7.0.0-1020-azure, zfs-2.2.2-0ubuntu9.5.

## Footprint

- new 1 GiB volume: refreservation none, used 0 MB
- after 400 MB written: used 403 MB, referenced 403 MB
- clone of it, nothing written: used 0 MB, written 0 MB
- clone after 120 MB rewritten: used 121 MB, written 121 MB; pool 526 MB allocated
- first publish (rename from the machine into the lineage): 18 ms, device link after 54 ms

## Lineage with promote and tidy

Tidy ms is the tidy alone (the reader's checksum and destroy are outside it).

| gen | clone ms | link ms | rename ms | link ms | promote ms | tidy ms | datasets | snapshots | alloc MB |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 268 | 54 | 19 | 54 | 37 | 91 | 1 | 2 | 527 |
| 2 | 28 | 54 | 20 | 54 | 34 | 107 | 1 | 3 | 650 |
| 3 | 209 | 54 | 20 | 54 | 36 | 162 | 1 | 3 | 772 |
| 4 | 28 | 54 | 20 | 54 | 34 | 164 | 1 | 3 | 772 |
| 5 | 33 | 54 | 20 | 54 | 36 | 159 | 1 | 3 | 772 |
| 6 | 28 | 54 | 22 | 54 | 35 | 180 | 1 | 3 | 773 |
| 7 | 36 | 54 | 20 | 54 | 35 | 486 | 1 | 3 | 773 |
| 8 | 31 | 54 | 19 | 54 | 36 | 166 | 1 | 3 | 774 |
| 9 | 28 | 54 | 20 | 54 | 35 | 160 | 1 | 3 | 774 |
| 10 | 29 | 54 | 19 | 54 | 35 | 160 | 1 | 3 | 775 |
| 11 | 29 | 54 | 20 | 54 | 43 | 161 | 1 | 3 | 775 |
| 12 | 29 | 54 | 20 | 54 | 35 | 161 | 1 | 3 | 776 |
| 13 | 28 | 54 | 21 | 54 | 35 | 161 | 1 | 3 | 776 |
| 14 | 29 | 54 | 20 | 54 | 35 | 179 | 1 | 3 | 777 |
| 15 | 28 | 54 | 19 | 54 | 35 | 162 | 1 | 3 | 778 |
| 16 | 28 | 54 | 20 | 54 | 35 | 159 | 1 | 3 | 778 |
| 17 | 28 | 54 | 20 | 54 | 34 | 191 | 1 | 3 | 778 |
| 18 | 28 | 54 | 20 | 54 | 35 | 392 | 1 | 3 | 779 |
| 19 | 29 | 54 | 21 | 54 | 35 | 161 | 1 | 3 | 779 |
| 20 | 28 | 54 | 19 | 54 | 35 | 160 | 1 | 3 | 780 |

Head after 20 publishes matches the reference bytes; every reader kept its generation's bytes.

Live readers at the end: 2; lineage used 645 MB, pool 780 MB allocated.

## Delete with a live reader

- `destroy -r` of the lineage with a live reader: refused (`cannot destroy 'lineageprobe/v/a': filesystem has dependent clones`)
- after its readers are destroyed: `destroy -r` in 224 ms; pool 12 MB allocated

## Control without promote or tidy

After 20 publishes: 21 datasets, 21 snapshots, pool 2852 MB allocated.
- destroy of the first generation: refused (`cannot destroy 'lineageprobe/v/b/c0': volume has children`)

## Promote over an equal snapshot name

- promote: refused (`cannot promote 'lineageprobe/v/b/x': conflicting snapshot 'same' from parent 'lineageprobe/v/b/c20@same'`)

## Several publishers

- 2 publishers of one generation, published in turn, tidied after each: 1 datasets, 1 snapshots, head bytes exact
- 3 publishers of one generation, published in turn, tidied after each: 1 datasets, 1 snapshots, head bytes exact
- a publisher two generations behind (publish 835 ms, tidy 349 ms), a reader of the middle one still exact: 2 datasets, 3 snapshots
- after the reader goes: 1 datasets, 1 snapshots, head bytes exact
- delete with no reader (the tidy with no head): 0 datasets, 0 snapshots left, 211 ms

## volmode=none under v/

- rename into a volmode=none parent: 24 ms; device node after settle: present; volmode none inherited from lineageprobe/v/d
- volmode=none set on the renamed volume itself: device node after settle: absent
- clone into m/: 28 ms, device link after 54 ms; volmode default default

## 16 clones of one generation

- 16 clones made at once: 315 ms, every device link present after 377 ms
- 16 writers of 100 MB each, direct and synced, at once: 11070 ms, 144 MB/s in total
- each clone after its write: used 100 MB; pool 4480 MB allocated
