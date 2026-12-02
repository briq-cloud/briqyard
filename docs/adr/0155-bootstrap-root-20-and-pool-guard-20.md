# ADR 0155: A host gets a 20 GB root and a pool guard at 80 %

2026-12-01 · Accepted

## Decision

`hack/bootstrap/install.sh` writes `root_disk_gb: 20` and `conditions.disk_free_pct: 20` into the configuration of a host that has none. The daemon's defaults stay at 8 and 10, and no config key is added.

The same installer migrates an existing configuration while it prepares the candidate of a `host upgrade` (`runtime_disk_defaults`, after `runtime_config`):

| Key | Before | After |
|---|---|---|
| `root_disk_gb` | absent | `root_disk_gb: 20` appended |
| `root_disk_gb` | the plain scalar `8` | the scalar replaced by `20`, in place; a trailing comment stays |
| `root_disk_gb` | any other value | unchanged |
| `conditions` | absent | `conditions:\n  disk_free_pct: 20` appended |
| `conditions` | a block mapping without `disk_free_pct` | `disk_free_pct: 20` inserted as a line before the mapping's first key, at its indentation |
| `conditions.disk_free_pct` | any value | unchanged |

Appended text goes at the end of the file, or before an explicit document end (`...`), after a newline if the file lacks one; `root_disk_gb` first, then `conditions`. Every other byte is kept, line endings and comments included. The installer refuses, before activating anything, a `conditions` that is a flow mapping, empty, anchored, aliased or holds a merge key, a duplicate key, a root merge, or a `root_disk_gb` of `8` that is anchored or aliased. A second upgrade changes nothing. The candidate is then validated by the staged daemon, as before.

## Why

One uniform root for every machine, whatever its size, is two existing keys. A root of 20 GB is thin, so it costs the pool only what a machine writes. The guard moves from 90 % to 80 % of the pool used, so `disk_pressure` starts before the pool is short of room for those roots: the fleet places no new namespace there and answers 503 `capacity` for creates in namespaces pinned to it.

The runtime receiver refuses a host whose configuration file differs from what its daemon loaded. A hand edit before a roll is therefore not possible, and applying the keys inside the upgrade makes the configuration after the roll a function of the one before it.

## Consequences

- `root_disk_gb` is part of every image key (digest, init, root size). The upgrade that lifts it invalidates the host's sealed seeds and named templates, like a new init digest. Follow the init-digest procedure around that release. A machine keeps the root it was made with.
- The migration lifts only an absent or `8` value. A host that must stay at 8 needs a release, or a per-host procedure, that does not lift it.
- A rollback through the current bootstrap keeps the two keys: it prepares the live configuration, which already carries them, and a retained daemon reads both. The upgrade test compares the restored configuration with the retained one after `runtime_disk_defaults`, the installer's own function, so every other difference still fails, and a roll forward again leaves the file byte-identical.
- The host condition blocks a runtime roll while true, so the pool's use is measured before one.

## Verification

`hack/test_bootstrap.py`: a new host's config carries both values; an absent pair is appended; an 8 becomes 20 in place; 16 and an existing guard stay; a `conditions` block with other keys gains the line; a second upgrade is a no-op; a flow mapping, an empty or anchored block, an anchored 8 and a duplicate key are refused with the configuration untouched.
