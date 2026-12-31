# ADR 0214: A report says which creates it counts

Date: 2026-12-31 · Status: accepted; amends ADR 0044

## Context

ADR 0044: a create is held in the fleet until a report received after its answer, and a report takes every other hold again. The daemon counts a create from the moment it records it, before it answers (ADR 0048). So a report taken during creates counted each of them twice, once in `used` and once in its hold.

A test reproduces it: a host with room for 4 machines, 3 admitted creates recorded and unanswered, one report, and the 4th admitted create is refused as full (503 `capacity`). A placement admission does not walk to another host at dispatch (ADR 0128), so the caller saw a refusal while other hosts had room.

The same rule could also miss a create: a report composed before the machine was recorded, received after the answer, dropped the hold.

Time cannot tell the two apart. Only the daemon knows what its figure includes.

## Decisions

**The caller names its request, the daemon says when it counted it.** The fleet sends `x-briqyard-count-token` with a create and a gateway `PUT`. Each heartbeat and `/v1/status` carries `counted`: `epoch` (the daemon process), `since` (when it started), `seq`, and the `tokens` whose memory `used` includes. The figure and the list are read under one lock of the machines.

| Request | Listed |
|---|---|
| in flight, a machine of its name committing at least the size asked | yes |
| in flight otherwise (not recorded yet, or a gateway about to grow) | no |
| succeeded | for 60 s after its answer |
| failed | no |

An unanswered request is never forgotten for its age: a create can take minutes. The daemon follows 4096 at most and then forgets the oldest, which only over-counts. A token is 1 to 64 of `0-9a-f` and `-`; any other is ignored.

**The fleet counts each create once.**

| A report | The hold |
|---|---|
| lists the token, create unanswered | takes its disk only; a thin volume does not show in the pool's free space |
| lists the token, create answered | dropped |
| does not list it | taken again, until a report 60 s past the answer |
| from a daemon without `counted` | ADR 0044's rule |
| a lower `seq` than a status probe that overtook it | `used`, free disk and boot queue kept; namespaces, conditions and the rest taken |
| a lower `seq` than the last heartbeat or poll of its `epoch` | ignored whole |
| from a process started earlier, within 60 s of the last one heard | ignored whole |

A report is never refused for good: a daemon whose clock was set back between two processes is heard 60 s after the old one's last report. Status reads time out within seconds, far under that.

Tokens start with a number the fleet draws when it starts, so a restarted fleet takes no earlier token for its own.

**A doubtful hold stays.** A lost report, a daemon hand-over (a new `epoch` lists nothing from the old process) and an old daemon keep it.

## What is left

- With an older daemon or an older fleet the rule is ADR 0044's, its late report included: one composed before a create was recorded and received after its answer drops the hold until the next report.

- A dispatch still does not walk to another host: a wake or a start between an admission and its create can fill the host, and the retry replays the same decision. With the count right, a burst overflows at admission, cold, to another host.
- Starts, wakes and forks take no hold, so this changes nothing for them: the host refuses them from its own figure.
- `queued` (ADR 0130) still counts every hold, listed or not.
- A quota write holds as before.
- A report without `counted` cannot be ordered: one from an older daemon delayed past its upgrade is applied, as before.
- A fleet restarted while a create has not been recorded yet has neither a hold nor a figure for it.
