# ADR 0154: A bootstrapped host gets a 20 GB root and a pool guard at 80 %

2026-12-01 · Accepted

## Decision

`hack/bootstrap/install.sh` writes `root_disk_gb: 20` and `conditions.disk_free_pct: 20` into the configuration of a host that has none. The daemon's defaults stay at 8 and 10, and no config key is added. A host that already has a configuration keeps it byte for byte.

## Why

One uniform root for every machine, whatever its plan or size, is two existing keys. A root of 20 GB is thin, so it costs the pool only what a machine writes. The guard moves from 90 % to 80 % of the pool used, so `disk_pressure` starts before the pool is short of room for those roots: the fleet places no new namespace there and answers 503 `capacity` for creates in namespaces pinned to it.

## Consequences

- This changes new hosts only. An existing host changes its two values by hand: clear its sealed seeds, edit the configuration, roll the runtime, seal the seeds again under a new namespace, then restore them.
- `root_disk_gb` is part of every image key (digest, init, root size). Changing it on a host invalidates its sealed seeds and named templates, like a new init digest. A machine keeps the root it was made with.
- The host condition blocks a runtime roll while true, so the pool's use is measured before one.

## Verification

`hack/test_bootstrap.py`: a fresh install writes both values and the validated candidate carries them; an install over an existing configuration adds neither.
