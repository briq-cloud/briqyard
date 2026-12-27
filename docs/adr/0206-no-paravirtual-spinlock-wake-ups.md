# ADR 0206: No paravirtual spinlock wake-ups in guests

Date: 2026-12-26 · Status: accepted

## Context

A Linux guest that sees `KVM_FEATURE_PV_UNHALT` (CPUID leaf `0x40000001`, EAX bit 7) halts a vCPU
that waits for a contended spinlock, with interrupts off, and wakes it with a hypercall. KVM can
lose that wake-up. The vCPU then sleeps for ever and the guest hangs.

| | Fact | Source |
|---|---|---|
| 1 | KVM keeps a pending wake-up in `pv_unhalted` | `arch/x86/kvm/x86.c` |
| 2 | Since Linux 6.15, a page that arrives from disk for a vCPU clears it (`kvm_arch_async_page_present` calls `kvm_set_mp_state`). Page arrivals are most frequent just after a restore | Linux `e9cb61055fee`; the same in 7.0 and in Ubuntu's 7.0.0-43 and 7.0.0-48 |
| 3 | A snapshot does not hold a wake-up that is pending for a vCPU not yet halted | `KVM_GET_MP_STATE`; Firecracker 1.19.0 saves nothing else for it |
| 4 | Firecracker restores the CPUID saved in a snapshot, and applies no template on a load | Firecracker `arch/x86_64/vcpu.rs` |

Guests with one vCPU are not concerned. The hang was found by reading. It did not reproduce here:
0 of 512 restores as shipped and 0 of 528 with the bit hidden (2 vCPUs, memory from a file). That
load had few page arrivals per guest, so it is weak evidence.

Throughput with the bit hidden, against the bit shown, under nested KVM. Each guest has as many
vCPUs as the host has CPUs, so 4 guests ask for four times what there is. Ratio of the medians of
3 runs (4 vCPUs) and of 5 (8 vCPUs):

| | 4 vCPUs, 1 guest | 4 vCPUs, 4 guests | 8 vCPUs, 1 guest | 8 vCPUs, 4 guests |
|---|---:|---:|---:|---:|
| Contended lock | 1.09 | 1.10 | 2.22 | 1.10 |
| Create and delete files | 1.11 | 1.07 | 1.10 | 1.13 |
| Map and unmap memory (noisy) | 0.99 | 0.96 | 1.00 | 0.99 |
| Pipe ring | 0.97 | 1.00 | 0.98 | 1.04 |

These runs show no consistent loss for the guests themselves. A neighbour can lose: a waiting vCPU
now spins where it gave its CPU back. A guest of 1 vCPU that only computes kept 0.81 of its speed beside 4 guests of 8
vCPUs on the contended lock, 0.90 beside one, and 0.98 to 1.02 beside the other loads.

## Decisions

**Every x86_64 cold boot clears the bit**, in the CPU template of ADR 0087. A `nested` class (ADR
0088), which had no template, gets one with this bit only. aarch64 has no such feature.

**Not `nopvspin`.** That kernel argument makes the guest use fair queued locks, which stall when the
next waiter is not running: 0.02 of the throughput on the contended lock with 4 guests. Without the
bit alone, the kernel falls back to a lock that any running vCPU may take.

**A machine's own memory outlives the change.** The template is part of the boot identity, so the
change alone would boot every suspended machine cold. A suspended machine, or its own memory
snapshot, also resumes when its identity differs only by having the template of the release
before (`BootIdentity::resumes`). Fact 4 makes it safe: the guest keeps the CPUID it was started
with. Its record keeps the older digest, through any number of suspends, until a cold boot. A test
pins that digest.

**Seeds, warm slots and other shared memory stay strict** (`BootIdentity::compatible`). They are made
again after the upgrade, as in ADR 0087: accepting them would start new machines with the bit.

## Consequences

- A machine that runs or resumes with the older template can still hang until it boots cold.
- After a rollback, a machine suspended with the new template boots cold: files kept, memory lost.
- A release that also changes the host kernel, the guest kernel or Firecracker still boots
  suspended machines cold.
- An assigned cold start that was recorded but not yet launched is bound to the exact template.
  An orderly hand-over refuses while the host holds such state. If the older daemon dies between
  the replacement of its binary and the hand-over, the new daemon refuses to start. This is so for
  any change of the boot identity, and this ADR does not change it. Putting the older release back
  does not by itself make the host eligible for the upgrade again; `briqyard warm-maintenance`
  (ADR 0123) reports whether it is.
- Only one older template is accepted. The next change of the template replaces it.
