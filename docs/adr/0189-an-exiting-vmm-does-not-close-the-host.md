# ADR 0189: An exiting VMM does not close the host

Date: 2026-12-24 · Status: accepted · amends ADR 0068 and ADR 0102

## Defect

A daemon that starts while a killed VMM is still exiting finds that machine's cgroup populated
with no member (or a member already exiting). The startup barrier failed as a whole: no machine
was adopted, no worker started, and most routes answered 503 until another restart. One cause
of a daemon crash that also takes a VMM is enough. On a disposable KVM host, killing the daemon
and a 4 GiB VMM together did it in 12 of 12 rounds
([run 51515763849](https://github.com/briq-cloud/briqyard/actions/runs/51515763849)).

## Decision

- The barrier looks again at a leaf whose process is exiting, for 10 s across the whole
  inventory. Only that reading is retried: a populated leaf with no member, or one member with
  the kernel's exiting flag. A foreign, live or second member still closes the host, as before.
- A leaf still exiting then does not close the host. Its machine's launch stays unproven: it
  cannot start or be destroyed until its leaf is seen empty, which is its proof of death.
- At startup, a machine or orphan whose process cannot be proven gone is left as recorded and
  logged; the others are adopted and the host opens. This also covers a recovered VMM that
  does not die within its 10 s.
- Such a machine is settled by the next start. A stop asked of it meanwhile is refused.
