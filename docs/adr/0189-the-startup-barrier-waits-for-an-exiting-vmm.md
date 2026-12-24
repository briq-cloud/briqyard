# ADR 0189: The startup barrier waits for a VMM that is exiting

Date: 2026-12-24 · Status: accepted · amends ADR 0068 and ADR 0102

## Defect

A daemon that starts while a killed VMM is still exiting finds that machine's cgroup populated
with no member (or a member already exiting). The startup barrier failed at once: no machine
was adopted, no worker started, and most routes answered 503 until another restart. One cause
of a daemon crash that also takes a VMM is enough. On a disposable KVM host, killing the daemon
and a 4 GiB VMM together did it in 12 of 12 rounds
([run 51515763849](https://github.com/briq-cloud/briqyard/actions/runs/51515763849)).

## Decision

- The barrier looks again at a leaf whose process is exiting, for 60 s across the whole
  inventory. Only that reading is retried: a populated leaf with no member, or one member with
  the kernel's exiting flag. Every other refusal stands at once, as before: a foreign or
  second member, a change of member.
- The same holds at its last look: a VMM that began to exit since the first one is waited for,
  and its leaf, empty, is accepted as gone.
- While it waits the daemon answers nothing; a fleet may treat the host as a suspect.
- A VMM not gone by then closes the host, as before. The machine, pid, process state and time
  waited are logged.

## Not done

A VMM that stays stuck (hung I/O) still closes the host. Opening around it needs that machine
fenced from every later operation: API calls, the workers that walk the machines, the orphan
sweep and memory admission. The refusal to open is what does that today. Skipping the machine
without the fence could destroy the disks of a live VMM.
