# Pristine sandbox seeds

`templates.sandbox_recipes` defaults to an empty list. Keep it empty until native
Firecracker/kernel qualification in ADR 0076 passes. A recipe pins `image` (explicit
registry and manifest digest), `image_config_digest`, `init_sha256`, exact `size` and
`volume_gb` (required; `0` is a recipe without a data volume, see below). API authentication, the jailer and matching boot/CPU identities are required;
private registry credentials are rejected for its registry. The operator builder is
`template_build: sandbox-ready-v1` without caller configuration. Its internal raw data
device is never mounted and is charged to the operator namespace. It is not a team source.

A recipe is image, size, init and volume. The same image and size may be approved with and
without a volume (`volume_gb: 2` and `volume_gb: 0`); each shape is its own builder, seed and
pool (ADR 0091). The builder names its shape as a create does: `volume: {size_gb, mount: "/work"}`
for the recipe with a volume, no `volume` for the volume-free one. A volume-free seed has two
drives (root, config) and its guest has no `/dev/vdc`.

After qualification, seal the builder with the existing full-memory template operation.
Snapshot status includes `clone_generation`; the CLI displays it. Normal create may
select `sandbox_seed: {machine_id, snapshot, generation, request_id}` with the exact
approved image/size, `start:true` and the seed's own volume shape: a fresh volume at `/work`
whose capacity matches the recipe, or no `volume` for a volume-free seed. A volume request
never claims a volume-free seed, and a create without one never claims a volume seed; both
are refused. Other capacities need separately qualified topology. The admin bearer owns
destination assignment; metadata does not establish tenant authorization.

A sealed seed may be stopped (`briqyard machine stop`, ADR 0192): it then reserves no memory or
CPU, and clones of it keep running and new ones start from it. A suspend, a start and a restart
are refused, so running it again means sealing a new one. A daemon's start does not boot a sandbox
seed either, sealed or not: one running at a host reboot stays stopped, and serves its clones all the same. It is destroyed as before, once no
clone reads it.

A request ID is durable within its destination namespace. Preserve it on retries and
preserve the entire create body. A different body conflicts, and destroy does not reset
consumption. A lost response or interrupted bind never authorizes a second slot or
cold fallback. The fleet stores routing intent before dispatch and never sends that
request ID again, including when lookup cannot confirm acceptance. Keep the same
machine/reservation for reconciliation. An unresolved dispatch fences namespace
cleanup, unpin, host removal and relocation durably. Matching validated acceptance
settles it; absence or timeout cannot. A host's refusal
(503 `capacity`, 400, 401, 403, 415, 422) followed by its direct lookup of the request missing settles the route as
refused (not for an exact-host create): it fences nothing, and its request ID is not dispatched again within the replay window (ADR 0181).
Without either answer, explicit operator reconciliation is required (no termination reconciliation API
is provided).
Same-host creates on the existing pin remain available. After settlement, empty
namespace/network cleanup and host removal remain available; durable request routing/index tombstones hold no live
resources. A new request ID can place elsewhere after cleanup, while old IDs remain
fenced. Startup/readiness
probes retain normal semantics. Existing configured warm pools are not rebound.

The daemon-only authenticated `POST /v1/sandbox-requests/lookup` reads a client
`{namespace, request_id, create_sha256}` without allocating resources or reading a
source. Matching records return public machine status; changed or consumed/unavailable
records conflict. Only `sandbox_request_unknown` denotes authoritative absence, and an
existing fleet dispatch intent still prohibits another dispatch after that miss.
