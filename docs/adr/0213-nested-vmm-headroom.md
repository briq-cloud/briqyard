# ADR 0213: Room for a nested guest's page tables under its VMM's ceiling

Date: 2026-12-31 · Status: accepted; extends [ADR 0065](0065-oom-protection-and-physical-memory.md) and [ADR 0088](0088-runtime-classes.md)

## Context

A VMM's ceiling is guest memory + 256 MiB, and a guest's memory ends up resident, so what the host's kernel holds for the machine has to fit in the 256. A `nested` guest runs its own hypervisor, and the host shadows the tables that hypervisor builds: KVM allows shadow pages up to 2% of guest memory, each a 4 KiB table, a 4 KiB side array and reverse-map entries, none of it reclaimable. A nested guest using its memory can be group-killed by its own ceiling. [Measured](../research/2026-12-31-nested-host-memory.md): up to 94 MiB of host memory per GiB of nested guest, about 4 per GiB for any other guest.

## Decisions

**A nested guest's VMM gets guest memory + 256 MiB + a tenth of guest memory (rounded up).** A tenth covers the most the kernel's structures can take, 101 MiB per GiB by its source (about 104 with cases not measured: a guest that runs its own guests without nested paging, shadow pages with several parents), which holds with the 256 MiB up to about 117 GiB. A sixteenth does not cover a guest whose pages are each mapped about 15 times, as many guests resumed from one memory file do.

**Every other machine keeps guest memory + 256 MiB.** Its host page tables are about 4 MiB per GiB. Whether 256 MiB always covers what else the host's kernel holds for it under heavy disk and network use is not settled here.

**The larger ceiling is accepted before it is given.** A daemon that adopts a VMM marks `memory_protection` when the live ceiling is not the expected one, and the fleet then places nothing on the host. This release launches every VMM as before, and on adoption finds a nested guest's VMM healthy at either ceiling, charged at the live one. The ceilings accepted beside the launch one are one list, by kind of machine (`also_accepted_vmm_mb`): another raise, for any kind, is listed there a release before it is given. The next release launches nested guests with the larger one; going back from it lands here, with nothing degraded and no machine stopped. Its cost: nested guests keep the old ceiling for one more release.

**Host accounting keeps its wire form.** `memory_policy` stays version 1 with 256 MiB: a host whose policy differs from the fleet's takes no placement, so a new value would refuse every host of another version.

## Consequences

- The next release must not be installed on a host that has not run this one: going back from it to an older daemon marks the host until its nested machines stop.
- A live ceiling that is neither of the two, and any larger ceiling on a machine that is not nested, is reported as before.
- Rejected: a fixed larger allowance (too small for a large guest, or waste for a small one); more for every guest; a per-host switch; stopping machines before going back. Lowering KVM's shadow-page cap from the VMM would shrink the bound, needs a Firecracker patch and costs the inner guests speed: reopen if the capacity matters.
