# ADR 0216: Placement by memory and CPU

Date: 2027-01-01 · Status: accepted; amends ADR 0132, 0184 (ordering)

## Context

A new namespace goes to the host with the lowest share of memory used (ADR 0132). Hosts of the same memory can differ in threads, clock and load, and that order cannot tell.

## Decisions

**A host is as good as its scarcer resource: free memory, or idle CPU. Memory has priority 1.5 to 1, because a sleeping machine can only wake where it is. A ready seed is worth a quarter of the largest candidate's memory.**

`placement.balance_cpu` (default `false`: the order is the one before). On, for the candidates of a new namespace, in a placement and in an admission alike:

| Term | Value |
|---|---|
| room | the host's memory free after this machine's reservation, holds counted, over the memory of the largest candidate |
| compute | free = (threads − busy − just placed − this machine) / threads; free × speed, or free / speed when free is negative |
| speed | the host's highest clock over the highest among the candidates; 1 for all if one does not say |
| score | min(room, 1.5 × compute), + 0.25 for a validated seed on the host |

- room compares memory in MB, not each host's share: a wake needs its memory on its own host, however large that host is. A smaller host takes new work once the larger ones have no more memory free than it has, or are short of CPU. So CPU counts for less among hosts with less memory than the largest: one of half its size has at most 0.5 of room, and CPU ranks it only once about two thirds of its threads are taken.
- CPU amounts are reservations (`cpu_millis` / 1000), not vCPUs.
- compute is not floored at 0, so saturated hosts stay ordered. A negative share is divided by the speed, so a slower host still ranks below a faster one with the same share.
- Highest score wins; then more room, then the lower id.
- The keys above the share keep their order: suspect (0169), nested (0088), boot waves (0130), avoided (0133), second choice (0184). The seed stops being a key of its own and is the +0.25; a host deep in boot waves gets none.
- If one candidate reports no CPU figures, the whole decision uses the order by memory, seed key included. Chosen per candidate set, never pair by pair, so the order stays total.
- Filters, limits, pinned namespaces, forks and lineage hits are unchanged.

**The daemon reports `cpu`** on its heartbeat and `/v1/status`: `threads`, `busy_millis` (busy threads × 1000) and `max_mhz`. `threads` is the number of `cpuN` lines of `/proc/stat`, and busy the time of its `cpu` line that is neither idle nor iowait, as a share, times those threads, so both are of the same CPUs; over the last 60 s, each reading 5 s after the one before, off the threads that serve the API. No figure before two samples, once the newest is over 15 s old, or without `/proc/stat`. The fleet keeps it in memory only; a report without it clears it.

**The fleet counts what it has just placed.** The CPU of every hold made in the last 60 s counts on its host besides the reported busy figure, a report listing the create or not. A gateway `PUT` is counted only when it places a namespace or first dispatches an admission's gateway, and a retry is not counted again: a gateway made or resized by another `PUT` is seen once the host's busy figure catches up, and a repeated `PUT` leaves no lasting penalty. A create that does not happen takes it back; a dispatch that takes an admission's hold over counts the machine once, its 60 s starting again then, since the machine starts at dispatch and admission can precede it by minutes. A machine already busy is counted partly twice: intended, as padding against a burst.

**The rule was chosen by [replaying placements](../research/2027-01-01-placement-replay.md):** a weight of 1.5 or 2 did about as well; at 1, and with room as each host's own share, more wakes found no room.

## Alternatives rejected

- A weighted sum of memory and CPU: idle CPU would outweigh short memory.
- room as the share of the host's own memory: equal shares of unequal hosts are unequal room for wakes.
- The reported busy figure alone: it is a minute's average, so a burst would all land on the host it showed idle, undoing the gain.
- A measured speed benchmark: one more thing to run and keep; the highest clock needs nothing.

## Consequences

- One log line per new placement while on: `rank=score` with `score`, `room`, `compute`, `seeded`, or `rank=memory` with the host `lacking` figures.
- A daemon just started has no figure for its first heartbeat, and a fleet just restarted has none until reports arrive: those decisions use memory.
- The highest clock says nothing of the work done per cycle.
- Starts, wakes and forks take no hold, so they count only once the busy figure shows them.
- A create with a seed outside an admission goes to the seed's host, as before; the score does not apply to it.
- Turning it on: compare `max_mhz` across hosts in `/v1/status` first, since cpufreq drivers can report different clocks for the same hardware.
- A fleet before this ADR ignores `cpu` and refuses `balance_cpu` in its configuration: set it after the fleet is upgraded, remove it before going back.
