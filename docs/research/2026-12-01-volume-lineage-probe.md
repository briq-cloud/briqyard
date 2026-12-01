# Volume lineage probe (2026-12-01)

`hack/probe-volume-lineage.sh`, run by the `native-probe` workflow on its x86_64 runner: [run 46634538196](https://github.com/briq-cloud/briqyard/actions/runs/46634538196). Host side only, no guest. A file-backed pool made as the bootstrap makes it (aes-256-gcm, lz4, ashift 12); volumes as the daemon makes them (`create -s -V 1G -b 16K`). One run on one shared runner: relative figures, not host figures. The first run ([46633964765](https://github.com/briq-cloud/briqyard/actions/runs/46633964765)) had a tidy bug (a snapshot with no clones reads `-`, not empty) and is not used.

Pool: file-backed, aes-256-gcm, lz4, ashift 12. Volumes: 1 GiB, `create -s -V 1G -b 16K` as the daemon makes them. Working set 400 MB of random bytes, 120 MB rewritten per publish, 20 publishes. Kernel 7.0.0-1020-azure, zfs-2.2.2-0ubuntu9.5.

## Footprint

- new 1 GiB volume: refreservation none, used 0 MB
- after 400 MB written: used 403 MB, referenced 403 MB
- clone of it, nothing written: used 0 MB, written 0 MB
- clone after 120 MB rewritten: used 121 MB, written 121 MB; pool 526 MB allocated
- first publish (rename from the machine into the lineage): 23 ms, device link after 54 ms

## Lineage with promote and tidy

| gen | clone ms | link ms | rename ms | link ms | promote ms | tidy ms | datasets | snapshots | alloc MB |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 157 | 54 | 24 | 55 | 40 | 79 | 1 | 2 | 527 |
| 2 | 35 | 55 | 24 | 55 | 41 | 90 | 1 | 3 | 649 |
| 3 | 36 | 55 | 24 | 55 | 45 | 861 | 1 | 3 | 771 |
| 4 | 36 | 55 | 24 | 55 | 43 | 745 | 1 | 3 | 772 |
| 5 | 36 | 55 | 24 | 55 | 43 | 685 | 1 | 3 | 772 |
| 6 | 34 | 55 | 24 | 55 | 43 | 659 | 1 | 3 | 773 |
| 7 | 35 | 55 | 24 | 54 | 43 | 777 | 1 | 3 | 773 |
| 8 | 35 | 55 | 24 | 55 | 43 | 820 | 1 | 3 | 774 |
| 9 | 35 | 55 | 24 | 55 | 43 | 691 | 1 | 3 | 774 |
| 10 | 36 | 55 | 25 | 55 | 44 | 709 | 1 | 3 | 775 |
| 11 | 36 | 55 | 25 | 55 | 44 | 720 | 1 | 3 | 775 |
| 12 | 35 | 55 | 24 | 55 | 44 | 866 | 1 | 3 | 776 |
| 13 | 35 | 55 | 25 | 54 | 43 | 789 | 1 | 3 | 776 |
| 14 | 36 | 55 | 24 | 54 | 48 | 714 | 1 | 3 | 777 |
| 15 | 36 | 55 | 25 | 55 | 43 | 704 | 1 | 3 | 777 |
| 16 | 36 | 55 | 26 | 55 | 43 | 757 | 1 | 3 | 778 |
| 17 | 35 | 55 | 25 | 55 | 43 | 648 | 1 | 3 | 778 |
| 18 | 35 | 55 | 24 | 55 | 45 | 679 | 1 | 3 | 779 |
| 19 | 36 | 54 | 25 | 55 | 44 | 734 | 1 | 3 | 779 |
| 20 | 36 | 55 | 24 | 55 | 43 | 747 | 1 | 3 | 780 |

Head after 20 publishes matches the reference bytes; every reader kept its generation's bytes.

Live readers at the end: 2; lineage used 645 MB, pool 780 MB allocated.

## Delete with a live reader

- `destroy -r` of the lineage with a live reader: refused (`cannot destroy 'lineageprobe/v/a': filesystem has dependent clones`)
- after its readers are destroyed: `destroy -r` in 265 ms; pool 12 MB allocated

## Control without promote or tidy

After 20 publishes: 21 datasets, 21 snapshots, pool 2852 MB allocated.
- destroy of the first generation: refused (`cannot destroy 'lineageprobe/v/b/c0': volume has children`)

## Promote over an equal snapshot name

- promote: refused (`cannot promote 'lineageprobe/v/b/x': conflicting snapshot 'same' from parent 'lineageprobe/v/b/c20@same'`)

## 16 clones of one generation

- 16 clones made at once: 400 ms, every device link present after 472 ms
- 16 writers of 100 MB each, direct and synced, at once: 5005 ms, 319 MB/s in total
- each clone after its write: used 100 MB; pool 4477 MB allocated
