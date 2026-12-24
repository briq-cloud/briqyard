# ADR 0193: The host binaries are built at opt-level 3

Date: 2026-12-24 · Status: accepted

## Context

The release profile optimises for size (`opt-level = "s"`) for every binary. The guest init is
where size counts; the daemon, the fleet and the CLI run on hosts with memory to spare.

## Decision

`Cargo.toml` says `opt-level = 3`, so every build of the daemon, the fleet and the CLI has it, the
tests and dev builds included: what is tested is what ships. The commands that build the init set
`CARGO_PROFILE_RELEASE_OPT_LEVEL=s`, so it is built as before and keeps its digest (ADR 0101);
`hack/test_release.py` fails on a release build of the init without it. Thin LTO, one codegen unit
and the generic CPU baseline stay.

The native jobs' cache key (ADR 0108) becomes `native-o3`: the pinned rust-cache hashes the member
manifests, not the workspace's, so the old entry would still hit and never be replaced.

## Numbers

A 4-vCPU KVM CI runner (EPYC 7763), one host with 100 stopped machines and one running, the builds
installed in turn over five rounds. Medians.

| | `s` (before) | 3 | 2 | 3, full LTO | 3, x86-64-v3 |
| --- | --- | --- | --- | --- | --- |
| daemon CPU per exec, ms | 0.283 | 0.250 | 0.253 | 0.243 | 0.247 |
| daemon CPU per exec, 25 at once, ms | 0.280 | 0.248 | 0.254 | 0.246 | 0.248 |
| daemon CPU per create, ms | 46.5 | 44.5 | 45.0 | 45.0 | 44.5 |
| daemon CPU per list of 100, ms | 0.71 | 0.57 | 0.62 | 0.56 | 0.58 |
| fleet CPU per exec, ms | 0.265 | 0.240 | 0.240 | 0.235 | 0.240 |
| fleet CPU per list of 100, ms | 1.64 | 1.30 | 1.30 | 1.27 | 1.28 |
| CLI CPU per `machine ls`, ms | 4.10 | 3.86 | 3.92 | 3.82 | 3.91 |
| exec p50 / p99, ms | 1.23 / 1.45 | 1.21 / 1.45 | 1.21 / 1.39 | 1.20 / 1.42 | 1.21 / 1.41 |
| exec p50 / p99, 25 at once, ms | 19.5 / 26.9 | 19.3 / 25.9 | 19.5 / 26.4 | 19.1 / 25.8 | 19.3 / 26.9 |
| execs per second, 25 at once | 1282 | 1296 | 1290 | 1311 | 1296 |
| create p50, ms | 700 | 700 | 702 | 702 | 701 |
| list / fleet list p50, ms | 1.58 / 3.17 | 1.43 / 2.69 | 1.48 / 2.73 | 1.43 / 2.65 | 1.44 / 2.67 |
| daemon resident / anonymous, kB | 35244 / 18320 | 39408 / 18280 | 39476 / 18780 | 39296 / 18332 | 39784 / 18680 |
| daemon / fleet / CLI, MB | 19.1 / 12.7 / 5.6 | 25.3 / 15.7 / 6.7 | 24.8 / 15.2 / 6.4 | 24.2 / 15.1 / 5.8 | 25.7 / 15.8 / 6.7 |
| host build from nothing, s | 318 | 468 | 467 | 501 | 466 |

- **The gain is CPU, not latency.** The CPU rows are outside the spread between rounds, but for
  creates the gain is small (4%). Exec latency and throughput barely move and p99 is noise.
  Listing gets 10 to 15% faster.
- **The cost** is 4 MB of resident code in the daemon, larger binaries and a build 2.5 minutes
  longer.
- **3 over 2:** less CPU per list for the same build time.
- **Full LTO and x86-64-v3** add nothing worth their cost.
- **The init** at 3 was 2.63 MB instead of 1.99 MB and moved nothing: it stays at `"s"`.
