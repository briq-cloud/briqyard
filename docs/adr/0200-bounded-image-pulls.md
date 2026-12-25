# ADR 0200: Image pulls are bounded in size and time

Date: 2026-12-25 · Status: accepted; amends ADR 0048 (pull turns)

## Context

A host runs four pulls at once, and their scratch is on the pool with the daemon's records and every disk. Each pull is bounded in size and time, and lasts only while a caller wants its image.

## Decisions

| Bound | Value | Why |
|---|---|---|
| One layer's download | what its manifest declares, the root disk's size at most | a layer of a tree that fits the root is no larger |
| All layers' downloads | twice the root disk | |
| All layers unpacked, counted as written: the decompressed stream plus 4 KiB an entry and a directory | twice the root disk | an image that rewrites each of its files once (`chown -R`) still builds |
| One entry's headers | 1 MiB | the archive reader holds long names in memory |
| Image config | 8 MiB | held in memory |
| A tag's digest, asked before the turn | 2 minutes | the image already on the host then serves |
| Layers | 512 | Docker's builder stops at 127 |
| From the turn to the last layer unpacked | 30 minutes | a mirror's first copy takes up to 10; the largest image measured took 4 minutes in all |

- Declared sizes over a bound are refused before a layer is pulled. What is written is counted all the same.
- The deadline asks the build to stop: the download is dropped, the extraction fails at its next read, and the build's own error path removes its scratch and dataset. `mkfs` and `zfs` commands run to their end, as a `zfs` command always does (ADR 0046).
- A destroyed create stops waiting at once and gives back its boot-queue place. A build counts the callers that want it and stops when none does; one that is left goes on for the others.
- A mirror that sends more than a layer declares, or a config over its bound, is left for the registry and not asked again in that pull: its one failed try adds at most one layer to the download. A write the host refused is not tried again elsewhere.
- A sparse entry is passed over without making up its holes, and one whose PAX record gives another size than its header is refused; the directories a hard link asks for are counted.
- An image whose record cannot be written leaves no disk.
- The builder removes `extract-*` at start: a daemon that died mid-pull left them.

## Measured

35 images built against a real pool, `root_disk_gb: 20`, under these values (before a layer was also held to its declared size, which a digest requires anyway):

| | Largest |
|---|---|
| Compressed | 2.7 GB |
| One layer | 1.0 GB |
| Layers | 32 |
| Root disk used | 8.9 GB |
| Scratch peak | 5.7 GB |
| Pull and build | 249 s |
