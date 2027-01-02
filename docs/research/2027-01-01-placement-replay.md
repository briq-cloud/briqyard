# Placement by memory and CPU: a replay (ADR 0216)

Question: can a new namespace be ranked by CPU as well as memory without more sleeping machines finding no room on wake?

## Method

A week of creates, sleeps and wakes of a fleet with hosts of unequal memory and threads, replayed through a model of placement, one region at a time. The traffic is not published; ratios only, against the order by share of memory used.

- Modelled: CPU use per machine, jobs slowed on a busy or slower host, the busy figure's lag, the seed.
- Varied: the lag, the cost of a shared core, speed differences between hosts, arrival times, two time steps: 144 variants per region and rule.
- Measured: time a host is short of CPU while another has room, refused wakes, refused creates, create time, seed hits.

## Rules compared

`cpu` is the idle share of threads (ADR 0216).

| Rule | CPU-short time | Refused wakes, region short of memory |
|---|---|---|
| weighted sum of free memory share and `cpu` (smaller run, 24 variants) | a quarter to nearly all | more |
| min(free memory share of the host, 1.5 × `cpu`) | under a tenth | a little fewer in the median, more in many variants |
| min(free MB / largest host, `cpu`) | under a tenth | a little fewer |
| **min(free MB / largest host, 1.5 × `cpu`)** | under a tenth | about half |
| min(free MB / largest host, 2 × `cpu`) | about a tenth, above 1.5's | about half |

With the chosen rule:

- Refused creates fall to about a fifth where there were any. Create time is slightly lower.
- In a region not short of memory, half of the variants refuse one wake in the week where the order by memory refuses none. Seed hits fall by several points.
- Without the CPU of the machines just placed, bursts land on one host and the gain is gone.

## Limits

- A model, not a measure: the gain is to be checked on a running fleet.
- Refused wakes are rare. Runs of 24 variants disagreed with each other on the order of the rules; 144 agreed at both time steps.
