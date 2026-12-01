# Volume lineage probe (2026-12-01)

`hack/probe-volume-lineage.sh`, run by the `native-probe` workflow on its x86_64 runner: [run 46637276292](https://github.com/briq-cloud/briqyard/actions/runs/46637276292). Host side only, no guest. A file-backed pool made as the bootstrap makes it (aes-256-gcm, lz4, ashift 12); volumes as the daemon makes them (`create -s -V 1G -b 16K`). One run on one shared runner: relative figures, not host figures. ZFS 2.2.2 here; ADR 0046 measured 2.4.1.

Earlier runs: [46633964765](https://github.com/briq-cloud/briqyard/actions/runs/46633964765) had a tidy bug (a snapshot with no clones reads `-`, not empty); [46634538196](https://github.com/briq-cloud/briqyard/actions/runs/46634538196) and [46636742474](https://github.com/briq-cloud/briqyard/actions/runs/46636742474) timed the tidy with a reader's checksum inside it, and the promote with one in the second. Their space, counts and bytes agree with this run.

# Results

Pool: file-backed, aes-256-gcm, lz4, ashift 12. Volumes: 1 GiB, `create -s -V 1G -b 16K` as the daemon makes them. Working set 400 MB of random bytes, 120 MB rewritten per publish, 20 publishes. Kernel 7.0.0-1020-azure, zfs-2.2.2-0ubuntu9.5.

## Footprint

- new 1 GiB volume: refreservation none, used 0 MB
- after 400 MB written: used 403 MB, referenced 403 MB
- clone of it, nothing written: used 0 MB, written 0 MB
- clone after 120 MB rewritten: used 121 MB, written 121 MB; pool 526 MB allocated
- first publish (rename from the machine into the lineage): 25 ms, device link after 55 ms

## Lineage with promote and tidy

Tidy ms is the tidy alone (the reader's checksum and destroy are outside it).

| gen | clone ms | link ms | rename ms | link ms | promote ms | tidy ms | datasets | snapshots | alloc MB |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 296 | 55 | 26 | 56 | 45 | 125 | 1 | 2 | 527 |
| 2 | 37 | 56 | 25 | 56 | 46 | 147 | 1 | 3 | 650 |
| 3 | 39 | 56 | 26 | 55 | 47 | 212 | 1 | 3 | 772 |
| 4 | 38 | 55 | 26 | 55 | 48 | 209 | 1 | 3 | 772 |
| 5 | 38 | 55 | 26 | 55 | 46 | 209 | 1 | 3 | 772 |
| 6 | 37 | 55 | 25 | 56 | 47 | 210 | 1 | 3 | 773 |
| 7 | 37 | 56 | 25 | 55 | 47 | 211 | 1 | 3 | 773 |
| 8 | 37 | 55 | 26 | 55 | 45 | 209 | 1 | 3 | 774 |
| 9 | 37 | 55 | 25 | 55 | 46 | 212 | 1 | 3 | 774 |
| 10 | 37 | 56 | 25 | 55 | 45 | 209 | 1 | 3 | 775 |
| 11 | 37 | 55 | 26 | 56 | 48 | 215 | 1 | 3 | 776 |
| 12 | 37 | 56 | 25 | 55 | 46 | 213 | 1 | 3 | 776 |
| 13 | 38 | 56 | 25 | 55 | 47 | 210 | 1 | 3 | 777 |
| 14 | 38 | 56 | 25 | 56 | 46 | 210 | 1 | 3 | 777 |
| 15 | 37 | 55 | 26 | 55 | 47 | 212 | 1 | 3 | 777 |
| 16 | 39 | 55 | 26 | 55 | 47 | 209 | 1 | 3 | 778 |
| 17 | 36 | 55 | 25 | 55 | 46 | 207 | 1 | 3 | 778 |
| 18 | 37 | 55 | 26 | 55 | 46 | 206 | 1 | 3 | 779 |
| 19 | 39 | 55 | 25 | 55 | 45 | 209 | 1 | 3 | 779 |
| 20 | 38 | 56 | 24 | 55 | 44 | 197 | 1 | 3 | 780 |

Head after 20 publishes matches the reference bytes; every reader kept its generation's bytes.

Live readers at the end: 2; lineage used 645 MB, pool 780 MB allocated.

## Delete with a live reader

- `destroy -r` of the lineage with a live reader: refused (`cannot destroy 'lineageprobe/v/a': filesystem has dependent clones`)
- after its readers are destroyed: `destroy -r` in 277 ms; pool 12 MB allocated

## Control without promote or tidy

After 20 publishes: 21 datasets, 21 snapshots, pool 2852 MB allocated.
- destroy of the first generation: refused (`cannot destroy 'lineageprobe/v/b/c0': volume has children`)

## Promote over an equal snapshot name

- promote: refused (`cannot promote 'lineageprobe/v/b/x': conflicting snapshot 'same' from parent 'lineageprobe/v/b/c20@same'`)

## Several publishers

- 2 publishers of one generation, published in turn, tidied after each: 1 datasets, 1 snapshots, head bytes exact
- 3 publishers of one generation, published in turn, tidied after each: 1 datasets, 1 snapshots, head bytes exact
- a publisher two generations behind (publish 80 ms, tidy 176 ms), a reader of the middle one still exact: 2 datasets, 3 snapshots
- after the reader goes: 1 datasets, 1 snapshots, head bytes exact
- delete with no reader (the tidy with no head): 0 datasets, 0 snapshots left, 268 ms

## volmode=none under v/

- rename into a volmode=none parent: 24 ms; device node after settle: present; volmode none inherited from lineageprobe/v/d
- volmode=none set on the renamed volume itself: device node after settle: absent
- clone into m/: 37 ms, device link after 56 ms; volmode default default

## 16 clones of one generation

- 16 clones made at once: 393 ms, every device link present after 471 ms
- 16 writers of 100 MB each, direct and synced, at once: 5069 ms, 315 MB/s in total
- each clone after its write: used 100 MB; pool 4481 MB allocated
