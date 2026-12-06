# 0168: Observe receipt maintenance input without opening the daemon

At 4,096 committed receipts, a legacy daemon refuses new protections. Normal startup
may discard unpublished stamps and writes host state. It is not an inventory reader.

On Linux, `briqyardd --config <path> receipt-maintenance-inspect --expect-host <id>
--expect-boot <id> --expect-config-sha256 <digest>` binds a read to the native host, host boot
and exact config bytes. It
acquires the existing official machine-domain lock without creating it and checks its inode
again before answering. It refuses a held, missing or replaced lock, unpublished receipt
stamps, and state outside the existing startup inspection bounds. It never modifies the
store, runs startup, starts a service, or retires a receipt.

The answer reports committed count, available count, normalized receipt bytes and a hash
over ordered IDs and parsed committed receipts, framed with lengths. This is an inventory
hash, not the native hand-over witness's raw-byte hash. No receipt contents are returned.

A lock observation is not proof that a legacy daemon or a second authority is excluded.
The lock is released on return. This command grants no custody or permission to proceed.
Any eventual maintenance writer must prove both predecessor writers fenced under one
durable owner, hold the necessary locks across the effect, and verify the clock, drain and
retention conditions in [ADR 0162](0162-retire-idle-protection-receipts.md). Inspecting is
not a shortcut around a refused startup.
