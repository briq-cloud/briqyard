# ADR 0156: The start does not hash the memory templates; clone reads wait for each template's bytes

Date: 2026-12-02 · Status: proposed · Complements: [ADR 0124](0124-durable-execution-admission.md) (the start's order), [ADR 0154](0154-hold-the-host-kernel.md) (what a refused template means)

## Context

A daemon start serves nothing until `Manager::new` returns: the listeners open after it. On a hand-over measured on a staging host the gap was 86 to 91 s. The retained-protection drain is about 60.5 s of it, the "backing recovery" phase 19.4 s, network recovery 1.9 s and adoption 8.7 s. The phase had no sub-step timing.

One step of that phase is known by reading to be unbounded in the size of the host's data: `verify_clone_artifacts` hashes (SHA-256) the state and memory file of every sealed memory template, one after the other, on the async runtime's thread. Memory templates are gigabytes each. It is the likeliest bulk of the 19.4 s, not a measured one: the sub-steps are timed from this change on, and the first measurement settles it.

The hashing exists so that clone reads start only from bytes that match the manifest: `checked_clone_artifact` refuses a template that is not in `verified_templates`. What the start needs is that gate, not the hashing finished before the listeners open.

## Decision

**The start path does not hash templates.** `verify_clone_artifacts_in_background` runs the same pass in `spawn_blocking` once adoption is done, before the sleeper starts, and inserts each template into `verified_templates` as its own bytes pass. The gate is unchanged: no clone read of a template before it verifies. Nothing at start reads the set: adoption, assigned runs and `recover_warm_slot` check the reader records, not the set.

**The refusal says whether to retry.** While the pass runs, an unverified template is refused with `Conflict` (409, `memory template is still being verified after the daemon's start; retry`). Once the pass is over, it is refused with `Invalid` (400) as before: corrupt bytes, or a template that failed, are not retried. A flag on the manager (`template_verification`) tells the two apart.

**The warm pass waits for the verification.** `warm_step` asks `pool_current` whether a pool's template is still valid, and when it is not, destroys the pool's unused slots and records the error. An unverified template fails that check, and the first tick runs right after the start. So `warm_step` returns, touching nothing, while the flag is set. Without it every hand-over would drain every warm pool. Claims and unbound selection need no gate: they are refused or skip the pool, and destroy nothing.

**The pass ends when the process stops.** Runtime teardown waits for a blocking task and cannot cancel one, and the 60 s shutdown cap covers only the async part. `stop_template_verification` is called at the start of an ordinary stop or hand-over, before the machines are suspended. The hashing checks the flag before each template and before each 256 KiB read, ends with an error, and leaves the remaining templates unverified. A stop that ends the pass is not logged as corruption. The next daemon verifies again from the start. A stopped pass keeps the in-progress flag set: the templates it did not reach are unverified, not failed, and the ticks that still run until the process ends would otherwise take them for failed and destroy their unused warm slots. A pass that ends by itself clears the flag. A panic in the pass leaves the flag set; in release builds `panic = "abort"` makes it abort the daemon, so no running daemon is left with the flag stuck.

**Each sub-step of the start is timed.** One `startup phase` log line each, with `phase` and `elapsed_ms`: `initialize_recovery`, `refresh_memory_host`, `recover_assigned_update_backing`, `prepare_assigned_reboot_exits` and `verify_assigned_run_backing`, beside the existing lines. `verify_clone_artifacts` logs when the background pass ends, with `templates`, `verified` and `stopped`.

## Consequences

- For the seconds to tens of seconds the pass takes on a host with large templates, clone reads, sandbox creates from a template and warm claims for it get a retryable 409. Before, nothing was served during the start, so these calls failed anyway. A caller that retries on 409 sees no failure.
- A template deleted while it is hashed is not reported as corrupt: the error is logged only if the snapshot is still listed with the same generation.
- Not decided here: the retained-protection drain, which stays as ADR 0124 says, and the adoption's fence tickets (one per machine, two durable commits each). Batching them changes the fence contract and needs its own ADR.
- Not measured yet: how much of the 19.4 s this removes. The phase lines of the next staging start answer it.
- Reopen if a start-path consumer needs a template verified before the listeners open: that part stays synchronous.
