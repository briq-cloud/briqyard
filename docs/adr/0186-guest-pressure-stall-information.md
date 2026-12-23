# ADR 0186: Guests have pressure stall information

Date: 2026-12-23 · Status: proposed; adds one boot argument to those of ADR 0093

## Context

A guest short of memory can hang without an OOM kill: the kernel drops the program's own pages, reads them back from disk and drops them again. Every command waits, the machine stays `running`, and nothing inside can tell. Free memory does not say it: a healthy guest full of page cache looks the same.

Linux measures it: `/proc/pressure/memory` gives the share of time tasks were stalled waiting for memory (`some`, `full`, over 10, 60 and 300 seconds), and the same for `cpu` and `io`. The guest kernel is built with it and leaves it off (`CONFIG_PSI=y`, `CONFIG_PSI_DEFAULT_DISABLED=y`, x86_64 and aarch64), so the files are missing.

## Decision

**`psi=1` in the boot arguments of every machine**, before the operator's `kernel_args`. It is the kernel's own switch: no other kernel build, no config field, nothing in the init or the image. Any program in the guest can read the files, root or not. `kernel_args: "psi=0"` turns it off on a host (and, as any `kernel_args`, its seeds and named templates with it).

Who gets it:

| Machine | When |
|---|---|
| New | At once |
| Existing | At its next cold boot. The host sends the command line, so the root disk does not matter |
| Asleep with a memory snapshot | Not at the wake: the kernel in memory was booted without it. The next cold boot |
| Made from a seed, a warm slot or a named template | Once that seed or template is sealed again: the clone's kernel is the one in its memory. The old one stays valid and gives machines without it |

Going back to an older daemon is safe. The argument is in no record and no digest; a machine booted with it resumes under a daemon that does not send it, and loses it at its next cold boot.

## Measurements

Kernel 6.18.54, Firecracker 1.19, one 512 MiB guest with one vCPU under nested virtualization, boots alternating with and without `psi=1`.

| | n per arm | Off p50 / p90 | On p50 / p90 |
|---|---|---|---|
| Cold boot to the init's answer, ms | 50 | 516.3 / 543.0 | 515.2 / 548.4 |
| Wake from memory to the init's answer, ms | 100 | 29.7 / 33.5 | 30.3 / 34.5 |
| Exec of an empty program, ms | 1000 | 1.03 / 1.15 | 1.03 / 1.18 |
| Fork and exec inside the guest, µs | 50 | 547 / 578 | 552 / 583 |
| Computing alone, ms | 50 | 75.3 / 78.7 | 75.6 / 81.6 |
| One byte there and back between two processes, µs | 50 | 1.60 / 1.66 | 1.71 / 1.77 |

The cost is in the scheduler: about 50 ns per switch between tasks, 7 % of a program that does nothing else. The rest is within the spread.

The signal, in a 256 MiB guest with 100 MiB of its own memory in use and four programs reading 200 MiB of mapped file at random: no OOM kill, and after 11 s `some avg10=23.24`, `full avg10=13.37`. Idle, both are 0.

## Not done

The host does not read it: nothing in the API, the events or the metrics says a guest is short of memory.
