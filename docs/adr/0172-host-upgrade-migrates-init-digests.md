# ADR 0172: `host upgrade` moves the init digests of a host's configuration to the init it installs

2026-12-10 · Accepted · Follows: [ADR 0155](0155-bootstrap-root-20-and-pool-guard-20.md) (the same pattern, for the disk defaults); [ADR 0101](0101-the-inits-digest-changes-only-when-the-init-does.md) (the init's digest)

## Context

A host's configuration binds the init it runs in two places: `templates.sandbox_recipes[*].init_sha256` and `templates.init_ready_init_sha256` (which also gates `service-ready-v1`). The daemon offers `sandbox-ready-v1` only while a recipe's digest equals the digest of its loaded init, and `init-ready-v1` and `service-ready-v1` only while `init_ready_init_sha256` does. A release whose init has another digest (v0.2.23 changed it) therefore leaves a host with the old values without those profiles, and a rollout that requires the host to keep serving a profile refuses a host that lost it.

A rollout also refuses a registered host whose configuration file differs from the bytes its daemon loaded (ADR 0155). The values cannot be edited ahead of the roll, and editing them after the new daemon started needs a restart nobody runs by hand. The only edit that fits is the one the release's own `host upgrade` makes while it prepares the candidate configuration: the daemon loads it at the hand-over, and the file on disk equals the loaded configuration until then.

## Decision

`hack/bootstrap/install.sh` calls `runtime_init_digests "$candidate" <sha256 of the init it installs>` on the candidate, before `runtime_config` rewrites `init:`. The function:

1. Reads the `init:` path of the candidate (still the running host's configuration) and hashes that file: the digest of the init the host runs now.
2. Replaces every `templates.init_ready_init_sha256` and `templates.sandbox_recipes[*].init_sha256` value that equals that digest by the digest of the installed init, in place. The quote style and trailing comments stay, every other byte stays.
3. Leaves every other value alone. A value that is not the running init's digest was not serving a profile before the upgrade (a stale digest, another architecture's, an operator's own build); the migration does not turn a profile on or off.

There is no table of published digests: the running init is read from the host, so an operator's build is covered, a cross-architecture value is never touched, and a table cannot lack the entry that matters.

The rule is symmetric. When the installer is run with an older release (a rollback through the current bootstrap, [OPERATIONS.md](../OPERATIONS.md#upgrade)), the running init is the newer one and the installed init the older one, so the values go back. An automatic rollback after a failed activation restores the retained configuration byte for byte and needs nothing. When both digests are equal, which is every upgrade whose init did not change, nothing is read beyond the init and nothing is written. A second run changes nothing.

The function refuses, with a message and before anything is activated, when the configuration holds a digest key and:

- the running init cannot be read (no `init:` key, a relative or symlinked path, no file): which digests to move is unknown, and after a drain the file of a registered host cannot be edited;
- a digest key holds something other than a scalar, or a digest that has to change is written other than as a plain, single- or double-quoted 64-hex scalar;
- `templates` holds an anchor or an alias, a merge key, a complex key, or a duplicate key under `templates` or a recipe.

A configuration without `templates`, with an empty one, or without any of the keys is not read further.

### Sealed seeds

The migration does not clear seeds, and nothing has to: an init digest is part of every image key and of each seed's birth record, so the daemon refuses a seed sealed on the previous init at launch (HTTP 400) and a control plane that names seeds in its creates can start that sandbox cold. Reseal after the roll, as for any init change. Running machines keep their init and are adopted as before.

### The configuration digest

The daemon hashes the bytes it parses at start. The fleet-side prediction of a host's configuration digest after an upgrade applies the bootstrap's functions to a copy of the host's file, byte for byte; it has to apply this one too, with the init digest of the target release and the digest of the file at the copy's `init:` path, before `runtime_config`. Without it the prediction and the host disagree, and a rollout that compares them refuses the host.

## Consequences

- No operator edits `init_sha256` of a registered host; `runtime-op.sh recipes-digest` remains for a host the fleet does not know yet and for a saved copy. It never touched `init_ready_init_sha256`.
- The release that changes the init needs no table entry, no list and no release note step beyond ADR 0101's: the seeds are sealed again.
- A host whose configuration the function refuses fails its upgrade before activation, as for the disk defaults: a rollout may already have drained it, nothing is activated, and recovery is an operator decision for that host.
- Between the rename of the configuration and the hand-over, the old daemon may restart (`Restart=on-failure`): it then runs the new binary with the migrated file, a matching pair. The disk defaults have the same window.

## Verification

`hack/test_bootstrap.py`: recipes and `init_ready_init_sha256` equal to the running init move to the installed init, with each quote style and trailing comment kept; a value that is not the running init's stays; a second run and a release with the same init change nothing; a downgrade moves the digests back; no recipes means the init is not read; an unreadable init with digests, an anchor, an alias, a merge key, a duplicate key, a block scalar, an escaped scalar and a non-list or non-mapping shape are refused with the configuration untouched and nothing handed over. `hack/native-ci-upgrade.sh` checks after the upgrade that every digest equals the head's init and that the host still offers `init-ready-v1` and `sandbox-ready-v1`; dispatch it with a `previous` release whose init differs from the head's (for example `v0.2.22` against a head from v0.2.23 on) to run the migration for real.
