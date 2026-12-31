# Host memory a guest's VMM is charged beyond the guest

For [ADR 0213](../adr/0213-nested-vmm-headroom.md).

## Method

A hosted x86_64 runner with `/dev/kvm` as the host (kernel 7.0, AMD EPYC 7763, no swap, no KSM, transparent huge pages `madvise`), stock Firecracker 1.19.0 in a cgroup of its own, the `nested` class's kernel as the guest, all guest memory resident (`init_on_free=1`). The figure is `memory.current` less page cache less the guest's size.

| Guest, in order of load | 1 | 2 | 4 | 8 | 12 GiB |
|---|---|---|---|---|---|
| no guest of its own ever started (any machine) | 5 | 10 | 17 | 34 | 50 MiB |
| guests of its own starting and stopping | 11 | 19 | 35 | 68 | 103 |
| every shadow table in use, one entry each | 34 | 96 | 196 | 390 | 584 |
| tables full, all mapping one 64 MiB buffer | 76 | 150 | 296 | 464 | 731 |
| each page of a large buffer mapped about 15 times | | | 377 | 753 | 1129 |

The last three rows come from a KVM program in the guest that reads many guest-physical addresses backed by one buffer, so that the host's shadow tables reach their cap.

The VMM's own anonymous memory was 0.3 MiB with 4 vCPUs and 1 MiB with 32.

## Under a ceiling

| Ceiling | Result |
|---|---|
| guest + 256 MiB | the 4, 8 and 12 GiB nested runs were group-killed |
| guest + 256 MiB + a sixteenth | no kill; the last row at 8 GiB crossed `memory.high` 410 times |
| guest + 256 MiB + a tenth | no kill and no `high` event at 4, 8 and 12 GiB (last row) and at 1 and 12 GiB (all the others) |

## The bound, per GiB of nested guest

From Linux 7.0's x86 MMU: shadow pages are capped at one per 50 guest pages (`KVM_MEMSLOT_PAGES_TO_MMU_PAGES_RATIO`).

| Structure | MiB |
|---|---|
| shadow page tables (2%) | 20.5 |
| their side arrays | 20.5 |
| their headers | 1 |
| reverse-map chains, at worst (128-byte descriptor of 14 entries, pages mapped 2 and 15 times) | 52 |
| the guest's own second-level table, host page tables, reverse-map and write-tracking arrays | 6.5 |
| total | 101 |

## Limits

The runner is itself a virtual machine: what the kernel allocates is the same, but everything runs far slower, so the guests of the guest churned little. One CPU model, no Intel. A bare Firecracker rather than the jailer and daemon, with no drives, network or balloon, and no long uptime. A 16 GiB guest was not run: the runner has 16 GB.
