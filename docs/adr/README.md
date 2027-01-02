# Architecture decision records

One file per decision, numbered, never rewritten: a changed decision is a new ADR that supersedes the old one. Research and measurements that drove a decision are in `../research/`, linked from the ADR.

ADRs before 0055 say "tenant" for what is now a namespace (ADR 0055); they keep their text.

Format: `# ADR NNNN: Title`, `Date · Status`, `## Context` (the problem, in a few lines), `## Decisions` (each one bold, then why), `## Consequences` (what it costs, what it rules out, when to reopen).

| ADR | Decision |
|---|---|
| [0142](0142-dns-query-namespace-admission.md) | DNS gateways reject foreign-subnet and non-machine source addresses before lookup or forwarding; host pins authenticate guest addresses |
| [0065](0065-oom-protection-and-physical-memory.md) | Fixed OOM preferences, per-VMM containment and physical memory admission |
| [0068](0068-cgroup-retirement.md) | Positive process settlement and checked nonrecursive cgroup retirement under lifecycle ownership |
| [0074](0074-warm-catalog-admission.md) | Operator catalog ceilings, full warm resource charges, admission headroom and pressure-aware refill/draining |
| [0001](0001-own-runtime-on-firecracker.md) | A runtime of our own: Firecracker, a daemon per host, Rust, AGPL |
| [0002](0002-disks-on-zfs.md) | Disks: ZFS zvols on the host's NVMe, Writeback, an image to a root disk once |
| [0003](0003-tenant-network.md) | Network: a bridge and a /24 per tenant, nftables, the host's DNS, the ingress as the only way in |
| [0004](0004-guest-init-and-vsock.md) | The guest: a static init, a config drive, vsock for exec and files |
| [0005](0005-sleep-and-suspend.md) | Sleep: stop on idle, wake on connect, a memory snapshot for a quarter-second resume |
| [0006](0006-fleet-tenant-per-host.md) | Fleet: a tenant on one host, calls forwarded, listings never partial (machines: optional, 0114) |
| [0007](0007-hosts-from-providers.md) | Hosts from providers: dry-run provisioners, bootstrap over SSH, OVH Eco first (superseded in part by 0042: the bootstrap stays) |
| [0008](0008-backups-zfs-send.md) | Backups: ZFS streams to an object store, incremental, restore is a create |
| [0009](0009-load-controls.md) | Load: boots take turns, a tag's digest is remembered |
| [0010](0010-testing.md) | Testing: unit tests with fakes, shell suites in `hack/`, a stress driver with invariants |
| [0011](0011-transitions-as-tasks-and-error-codes.md) | Transitions run detached from the request; a boot the image fails is 409 `boot_failed`, not 500 |
| [0012](0012-host-exposure-and-forwarding-policy.md) | The host exposes its ports to `allowed_clients` only and refuses a public bind without them; forward drops by default; every TAP pinned to its address |
| [0013](0013-fleet-trust-and-capacity.md) | Fleet: one token per host, capacity reserved at placement, a tenant released by hand |
| [0014](0014-jail-and-snapshots-on-the-pool.md) | Machine files: jails and memory snapshots on the pool, everything the daemon writes for itself alone |
| [0015](0015-egress-policy.md) | Egress per machine: open, via a gateway machine, or none; enforced on the host, never by the guest |
| [0016](0016-tenant-gateway.md) | A tenant's gateway is a machine of the daemon: declared on the tenant, named by `via: gateway`, running while something needs it |
| [0017](0017-usage-not-costs.md) | briqyard reports usage per machine in hourly buckets (compute, disk, object storage, network); prices live in the control plane |
| [0018](0018-egress-limits.md) | Egress limits per machine (blocked ports, a connection rate, a bandwidth cap) on its internet traffic, in nftables, host defaults with per-field overrides; drops counted |
| [0019](0019-events-watch-versions.md) | An event log per host (closed reasons, `seq` per host), a watch from a cursor, and a version on every machine checked by `If-Match` |
| [0020](0020-api-tls.md) | The daemon's API serves TLS with a self-signed certificate made once; the fleet pins its SHA-256, read at bootstrap over the pinned SSH connection |
| [0021](0021-metrics-and-conditions.md) | Per-machine series on `/metrics` from the tick, host conditions (memory and disk pressure) that keep the fleet off a host, image removal under disk pressure, the console rotated by size, `top` from the last two ticks |
| [0022](0022-probes.md) | Probes in the daemon (startup, readiness, liveness: exec, TCP, HTTP), a `ready` that `/wait`, the ingress and the gateway follow, and a restart backoff doubling to 5 minutes |
| [0023](0023-scheduled-backups.md) | Backups on a schedule per machine (`every`, `keep`), run by the daemon's tick; every `keep`-th backup whole and whole chains pruned; delete; a destroyed machine's backups kept, listed and counted for `keep_destroyed_days` |
| [0024](0024-changes-at-next-boot.md) | A PATCH of the image, command, env, files, size, ports or restart is kept as `pending` and applied at the next start: a new image re-clones the root disk, the volume stays, a memory snapshot of the old spec is dropped; `POST /restart` applies it now |
| [0025](0025-scheduling-labels-quotas-logs.md) | Placement within a create's region, a tenant never across regions; `?label=` selectors on listings; quotas per tenant checked at create and at a start's reservation; logs followed as NDJSON |
| [0026](0026-pool-encryption.md) | The pool is encrypted at its creation (ZFS, AES-256-GCM), one key per host made and kept by the fleet and loaded by the daemon at start (or a file on a single host); everything of a machine on the pool; no swap |
| [0027](0027-host-upgrade-and-version-skew.md) | Every binary and the init say `0.1.0+<commit>`; the wire is additive; SIGUSR2 hands the machines over to the next daemon, a stop suspends them and the next start boots them again; `host upgrade` runs the bootstrap script with a release and waits for the new version; drain is not retire |
| [0028](0028-first-real-host.md) | A real host: the pool a mirror of two devices (the free space of the OS's disks), a server bought by hand added and bootstrapped as an ordered one (`host add`), the API and endpoints on the private network with the public interface closed to all but SSH, the ZFS cache capped, a private repository's release read with a token |
| [0029](0029-exec-sessions-tty.md) | Exec sessions over a WebSocket (`GET …/exec`, Kubernetes' channel bytes): stdin streamed, a terminal with resize, the exit last; the host's close ends any exec; a session is use; the fleet relays bytes |
| [0030](0030-disk-limits.md) | Disk limits per machine (MB/s, IOPS, a burst) by Firecracker's rate limiter on the root disk and the volume, a rate per vCPU from the host's config under the machine's own, live by PATCH; disk bytes and throttling on `/metrics`; `cpu.weight` by size |
| [0031](0031-snapshots-and-restore.md) | Snapshots in the record, named, with memory as an option; a restore swaps each disk for a promoted clone of its snapshot, the replaced disk retired while newer snapshots or forks need it, so the backup base stays in the disk's history |
| [0032](0032-fleet-registry-backup.md) | The fleet's registry written to the object store once a minute when it changed and before a pool key is served, encrypted with age to a recipient whose identity is kept off the fleet's host; `briqyard-fleet restore` |
| [0033](0033-untrusted-input-through-maintained-parsers.md) | What someone else writes is parsed by a maintained crate fuzzed upstream: the gateway's DNS by `hickory-proto`, the ingress's request head by `httparse` (strict `Host`); what stays ours fuzzed by hand (`fuzz/`) |
| [0034](0034-object-store-crate.md) | The object store is Apache Arrow's `object_store` (S3 and a directory, one code path) on the workspace's reqwest: multipart with four parts in flight, retries with backoff, a get that resumes; errors keep the object's URL and the S3 error code, never a credential |
| [0035](0035-raw-backups.md) | Backups are raw sends (`zfs send -w`): the bucket holds ciphertext; the record carries the pool key's id, a restore asks for that key (its own file, or the fleet: served once, for a restore the fleet forwarded; a forgotten host's key kept as retired), receives, loads it and inherits the pool's key; backups in clear still restore |
| [0036](0036-registry-mirror.md) | A pull-through mirror per registry (Zot per region), tried first and the registry after it; a tag resolved by the registry with a `HEAD`, content checked by digest, so a mirror can only fail, never substitute |
| [0037](0037-firecracker-1-17.md) | Firecracker 1.17: the writable drives take discards and the guest's disks are mounted with `discard`, so deleted blocks go back to the pool; a suspend's snapshot stays synced (a torn memory file must never resume), a memory snapshot's is synced after the resume (the pause 42 % shorter); #6100 covers the failed-snapshot resume |
| [0039](0039-extraction-in-root-openat2.md) | Image layers written through one descriptor of the root: every path resolved by the kernel inside it (`openat2`, `RESOLVE_IN_ROOT`), every write an `*at` call that never follows the last name; Linux only |
| [0040](0040-volume-growth.md) | A PATCH grows a volume: its disk at once (`zfs set volsize`, the quota and the pool checked as at a create, never smaller), its ext4 filesystem in the guest at the next boot (the init, online), `pending` until then and that start cold; a fork, a restore or a restore in place never leaves a disk smaller than its record |
| [0041](0041-host-credentials-env-file.md) | The daemon's unit reads `/etc/briqyard/briqyardd.env` (root's, `0600`, optional) for its credentials, as the fleet's reads `fleet.env`; the operator writes it, briqyard never does; a change is read after a hand-over (ADR 0027), never a `systemctl restart` |
| [0042](0042-no-autoscaler-in-the-fleet.md) | No autoscaler in the fleet: placement counts each refusal by what ran out (memory or disk: a new host fixes it; pressure: the tenant's own host must be freed) and region, and shows each region's free room and largest slot on the fleet's `/metrics`, in `/v1/status` and `host ls`, for an external scaler that adds hosts with `host add`; the provisioners, `host order` and the release at the provider removed, `provisioner.bootstrap` now `bootstrap:` (the old place read for one release, with a warning) |
| [0043](0043-fleet-registry-writes.md) | The fleet's registry written one write at a time, each with the registry as it is when its turn comes (an async turn, the bytes compared with the last write's, synced before and after the rename); a write that fails after a host acted is logged and the host's answer stands; a machine call matched by its path, not its query |
| [0044](0044-placement-holds.md) | A placed create holds its memory and disk until a report received after its answer counts it; a refusal or no answer gives the hold back at once; a destroy's answer waits for the host's own figures; the capacity signals read the same |
| [0045](0045-backups-after-a-move.md) | Through the fleet, a destroyed machine's backups are reached on the host that holds them (every host asked at once for that machine's, `?machine=`), and a tenant's backups listed from every host; a host's listing reads the store 16 requests at a time and skips a record deleted meanwhile; a host's own pool key needs no forwarded restore, from its source or by id |
| [0046](0046-zvol-devices-checked-by-name.md) | A zvol's device is used only once `zvol_id` names it the disk, and a change event is sent for a device whose link is wrong (udev drops events, ZFS renames and removes devices after `zfs` returned); a rename waits for its device and link; `storage_stalled` while a `zfs` command runs past a minute; a backup racing a destroy answers 404/409, an exec on an exiting guest 409 |
| [0047](0047-repeats-folded-probe-timing-bookmarks.md) | Repeats of a use, a refusal or a readiness flip within 10 minutes of its line fold into one later line (`count`, `first_at`); a folded flip still takes a seq, its version; probes on a fixed period, the first run spread over a period just after a daemon start; a quiet watch sends `{"bookmark": seq}`; the probe timeout stays 5 s, Kubernetes's is 1 s |
| [0048](0048-create-answers-at-record.md) | A create answers 201 once the machine is recorded (`creating`), its name, address, quota and memory taken; the pull (four images at once, one build per image), the disks and the boot follow in a task of its own; `/wait` answers `not_ready` at a timeout on the way, `pull_failed` or `create_failed` with the machine; a failure stays in `error` with `error_reason`, never retried; a name taken answers 409 with its machine; a create from an image cut by a daemon's restart is taken up again, a fork's or a restore's is `create_failed` |
| [0049](0049-tests-end-what-they-start.md) | A test ends what it starts, on any exit: a test binary exits once its parent is gone or after 6 minutes (`briqyard-testing`, installed by `#[ctor]`), the fake tools' waits end with their parent, the stand-ins' waits give up after 10 s; each shell suite cleans up in one trap on EXIT, INT, TERM and HUP (its own children by pid, what it changed put back, what it made destroyed) |
| [0050](0050-no-unplanned-restarts.md) | needrestart never restarts `briqyardd` or `briqyard-fleet` (`override_rc` in `/etc/needrestart/conf.d/briqyard.conf`, written by the bootstrap), since Ubuntu's apt hook restarts services without asking; unattended upgrades never reboot a host (`Automatic-Reboot` left false); `doctor` warns on either |
| [0051](0051-upgrades-without-downtime.md) | A host upgrade refuses nothing: every listener (API, HTTP ingress, TCP endpoints, the fleet's) kept in systemd's fd store while no daemon runs, the hand-over an automatic restart, the old daemon draining for 2 s; use and endpoint bytes counted by nftables; the kernel path for ready machines its own ADR later |
| [0052](0052-daemon-memory-arenas.md) | The daemon's RSS grew with churn from glibc's per-thread arenas (each at least a 2 MB huge page, never unmapped), not from a leak: jemalloc as its allocator and glibc limited to one arena, `process_resident_memory_bytes` on `/metrics`, `hack/stress.py --churn` fails on growth after the first cycles; the ingress resyncs its listeners when it missed endpoint events |
| [0053](0053-a-connection-is-use-until-delivered.md) | A connection is use from its arrival until it reaches the program (through a wake, readiness and the port); an open connection after that is not; a wait ends when its machine stops; an exec is use from the call |
| [0054](0054-monitoring-beside-the-fleet.md) | Prometheus and Grafana beside the fleet, optional, on loopback behind the operator's proxy: the fleet lists the hosts for HTTP discovery (`/v1/metrics/targets`, labels that never change with a host's state) and relays each host's `/metrics` over its pinned TLS; the metrics token or the API's opens a scraper's paths; 90 days kept; dashboards and Slack alerts provisioned from the repository |
| [0055](0055-tenant-is-now-namespace.md) | "Tenant" is now "namespace", the Kubernetes word: one isolated network per group of machines on a host, and several per team; the API, the CLI, the metrics and the docs say it; records, heartbeats and the registry read the old name through serde aliases, the host's `state/tenants/` directory keeps its name, and `tenant` is still accepted as input (body, query, `/v1/tenants`, `--tenant`) until the control plane has moved |
| [0056](0056-move-a-machine-between-namespaces.md) | A machine changes namespace through `POST /v1/machines/{id}/move`: alone in its namespace and into a new one, a rename (same address, no restart); into one that exists on the host, a restart on its network with a new address; through the fleet into one pinned to another host, refused (`other_host`; across hosts is not yet, with what it needs); a fork may name another namespace of its source's host |
| [0057](0057-cpu-limits-in-millis.md) | Optional CPU-time limits in millis, independent of guest topology; cgroup enforcement, exact admission and placement, quotas and usage; fractional limits require the jailer |
| [0058](0058-small-gateway-profile.md) | Reference128MiB/250m isolated gateway with bounded application admission; measured CPU/latency tradeoff, failures and validation limits |
| [0059](0059-join-tokens-and-one-line-install.md) | A server joins on its own with a kubeadm-style bootstrap token (`<id>.<secret>`, only the secret's SHA-256 kept, reusable until its `--ttl` ends (24 h by default, 0 never) or it is revoked, each use counted and the last recorded, optional `--address` restriction), `POST /v1/hosts/join` answers the settings `host add` sends over SSH, the call must come from the address the host serves at; `install.sh` (served by the fleet) joins and runs the one bootstrap script; TLS or `ALLOW_INSECURE_HTTP=1`; a joined host pins its certificate at its first heartbeat |
| [0060](0060-the-fleet-ships-as-an-image.md) | The fleet ships as an image (`ghcr.io/briq-cloud/briqyard-fleet`, amd64 and arm64, from the release's binaries, non-root, state and config on volumes, a health check); the host daemon stays a systemd service because it owns ZFS, KVM, the firewall, the bridges and machines that outlive it; no file descriptor store in a container, so a restart refuses calls for about a second |
| [0061](0061-streaming-files.md) | Raw single-file GET/PUT streams through HTTP and vsock, bounded at 1 GiB, with atomic uploads, descriptor-relative paths, cancellation and no guest shell dependency |

| [0075](0075-sandbox-destination-binding.md) | One-way complete sandbox guest configuration before main, with durable consumption and replay fencing |
| [0076](0076-operator-sandbox-seeds.md) | Operator-produced pristine sandbox topology, ordinary-create receipts and exact destination acknowledgment; native qualification gates enablement |
| [0077](0077-immutable-warm-launch-identity.md) | Immutable warm-slot launch identity and durable source allocations; unbound consumption remains disabled |
| [0078](0078-warm-data-volume-liability.md) | Full logical warm data-volume budgets, shared pool-space liability and reservation telemetry |
| [0079](0079-dev-checked-release-bundle.md) | Local upgrade releases verify and include the checked runtime bundle |
| [0080](0080-assigned-run-resize-journal.md) | Assigned-run resize journals the provider lifecycle; startup replays only durable root targets and retains pending backing |
| [0081](0081-registry-publication-test-boundary.md) | Registry publication owns its work through terminal completion |
| [0082](0082-registry-backup-observations.md) | Fixed process-local registry backup observations separate caller outcomes from worker ACKs and compare existing caches with observation-only durable validity |
| [0083](0083-backup-object-census.md) | Bounded read-only backup-object observations; local owner evidence, never global ownership or deletion authority |
| [0084](0084-assigned-run-physical-memory.md) | Assigned continuation physical memory admission, launch tracking and independent disk liabilities |
| [0087](0087-no-virtualization-extensions-in-guests.md) | VMX and SVM cleared from every x86_64 guest's CPUID by a custom CPU template, its digest part of the boot identity; KVM loaded with `nested` off |
| [0088](0088-runtime-classes.md) | Runtime classes: a host declares kernels and a machine names one; the `nested` class boots without ADR 0087's template and has `/dev/kvm`, takes no memory snapshot, and is placed on hosts that serve it |
| [0089](0089-native-suites-in-ci.md) | Native e2e and fleet-smoke on disposable hosted KVM runners, checked runtime installation, exact source identities and retained suite evidence |
| [0090](0090-app-console-ownership.md) | The app owns the console it writes to: the init hands it to the app user before dropping privileges, mode kept 0600 |
| [0091](0091-exec-retries-before-the-request-only.md) | A guest call is retried before its request is written, never after: a reset afterwards is Closed (409) |
| [0092](0092-filesystem-consistent-copies.md) | Filesystem-consistent copies: guest sync and connection-held freeze; sync before sealing |
| [0093](0093-quiet-boot-and-fast-readiness.md) | The kernel boots `quiet` (errors and panics on the console, the ring buffer keeps the rest, `loglevel=7` in `kernel_args` undoes it) and `wait_ready` polls every 5 ms for 5 s, then every 100 ms, with the same deadline and error; a guest-side ready signal rejected |
| [0094](0094-alerts-fire-and-resolve-in-ci.md) | The alerts fire and resolve in native CI: real causes, a local webhook, the production rule file |
| [0095](0095-qualification-batch.md) | The qualification batch in native CI: kills mid-operation, isolation with reasons and controls, guest and VMM OOM, exact physical admission, a full pool; what needs real hardware |
| [0096](0096-vmm-memory-kill-is-reported.md) | A VMM killed over its memory ceiling is reported as `exit.vmm_oom_killed`, apart from the guest's `oom_killed`; a stopped copy stays `crash` |
| [0097](0097-a-fork-keeps-its-sources-command.md) | A disk fork runs its source's entrypoint, command, files, ports and environment unless the request sets them, as a restore does |
| [0098](0098-ci-token-permissions.md) | CI workflows grant the GitHub token only read access to repository contents |
| [0101](0101-the-inits-digest-changes-only-when-the-init-does.md) | The init's digest changes only when the init does: it reports a fixed guest version, its crates keep their own package version, `briqyard-version` holds the host binaries' release and commit; CI builds it twice to prove it |
| [0099](0099-leaf-goes-with-its-vmm.md) | A VMM's cgroup leaf is removed when its VMM is confirmed gone (the exit watcher, then a bounded 15 s pass), after the OOM evidence and the last CPU reading; `briqyard_cgroup_leaves{,_idle}` show a leak |
| [0100](0100-backup-in-flight-marker.md) | A backup is written down in the local store before its first stream; at the next start a marker with no record in the store gives its streams away, and anything doubtful stays |
| [0102](0102-wait-for-service-members-before-recovery.md) | Wait for singleton service membership before reconciliation and VMM inventory; timeout retains closed admission and actionable diagnostics |
| [0103](0103-real-workload-restore-qualification.md) | Real workload restore qualification: Postgres acknowledgements, closed files, startup bytecode, two disks, incremental chain, off-host restore and an opt-in interrupted backup |
| [0104](0104-errors-name-the-resource-not-the-address.md) | An API error names the resource, never an address; a backup's key the fleet cannot give is 409 `key_unavailable` or 503 `key_unreachable`, the detail in the log |
| [0105](0105-main-branch-ruleset.md) | A ruleset protects `main`: PR required, squash only, `check` and `CodeQL` required, nobody bypasses; a reviewer's approval stays a written rule because one account cannot approve its own PR |

| [0106](0106-serve-before-retiring-idle-leaves.md) | Keep recovery settlement synchronous; retire idle leaves after listening in bounded concurrent passes |
| [0107](0107-test-the-upgrade-from-the-previous-release.md) | Test the upgrade from the previous release |
| [0108](0108-ci-builds-once-per-cache.md) | CI builds once per cache: `native` jobs share one cache that only `main` saves, `check` drops its release build, a push to `main` keeps the release build, drafts skip `native`, a new push cancels the PR's older `ci` run |
| [0109](0109-scale-on-its-own-runner.md) | `scale` runs as an entry of the `more-suites` matrix, on its own runner; the e2e hand-over check makes 200 idle cgroups, not 5000: the count past the old 4096 cap is exercised through a restart only |
| [0110](0110-select-monitoring-suites-by-diff.md) | `alerts` and `monitoring` run on a PR only when a path they read changed (the monitoring files, the metric definitions, `native.yml`, root `Cargo.toml`/`Cargo.lock`); a dispatch and a release PR run everything, unless a dispatch names its suites with `suites_only`; a call-site change that breaks an alert is caught by the next release PR |
| [0111](0111-helpers-spawn-through-choom.md) | Host helpers (OOM score 0) spawn through `/usr/bin/choom -n 0 --`, so std uses `posix_spawn` instead of a `pre_exec` `fork` (1,224 forks, 1.9 s of 3.3 s in a 30-create burst); machine and gateway keep `pre_exec`; the class is fixed when the command is built; a missing `choom` fails the spawn |
| [0113](0113-host-plane-over-wireguard.md) | A host with no private network joins the host plane (`10.42.0.0/16`) over WireGuard: `briqyard0`, /32 per peer, own keys, peers by the operator; the port open to the peers' endpoints only, tunnel trusted like the vRack; per-host override `bootstrap.wireguard.hosts`; mixed fleets unchanged |
| [0114](0114-partial-machine-listing-on-request.md) | A machine listing may be partial when the caller sends `partial=true`: a host down, unreachable or unreadable is skipped and named in `x-briqyard-unanswered-hosts`; absence is unknown, not gone; strict by default (supersedes 0006's "never partial" for machines) |
| [0115](0115-app-and-runtime-console-views.md) | The console has two views, `GET /logs?view=app|runtime` (default `app`): each line carries its view after the timestamp (`!` for runtime; no mark = the program's, so old consoles answer as before); kernel (`printk.time=1` stamps), init (`[briqyard] `), Firecracker's stderr and its own log FIFO are runtime; Firecracker runs at Warning (the second `--` hid the flag); init unchanged |
| [0116](0116-paged-console-logs.md) | `GET /logs` pages from the tail: newest `limit` lines (default 200, clamped 1–1000), oldest first; `before`/`after` opaque cursors that cover every scanned byte (a filtered run cannot stall a client), exclusive; one request scans at most 4 MiB; a partial last line is not consumed; `since` is follow-only and `next` becomes `after` |
| [0117](0117-seed-creates-record-concurrently.md) | Seed creates record at once: `warm_lock` and `sandbox_create_lock` are `RwLock`s, seed creates hold both shared (62-72 ms per create, 51 of it 11 fsyncs, were serialized), every other holder and an unbound-pool seed create stay exclusive; a per-(namespace, request id) turn from before `replay` to the end of the record makes twins wait and replay a durable machine, lookup takes it too; write order and count unchanged |
| [0118](0118-namespaces-are-made-in-parallel.md) | Namespaces are made in parallel: `namespace_create` covers only the check, the choice of a free subnet index and its in-memory reservation; the bridge, DNS listener and durable record are outside it, under a per-namespace turn so a second create of the same namespace waits and uses it; a failure releases the reservation and leaves no record; delete and handover stay ordered by `namespace_lifecycle`, rename refuses a name being made |
| [0119](0119-fleet-registry-is-bounded.md) | The fleet registry forgets what nothing can ask for and writes only what changed: settled request routes and admissions go 24 h after they settled (unaccepted routes and pending seed admissions never), namespace versions with their namespace (`namespace_version_floor` keeps a version from being given twice), pruning in the heartbeat and at start; a registry lock counts changes, a save whose change an earlier write already encoded returns without encoding (group commit) |
| [0120](0120-scoped-execution-wire.md) | Strict versioned scoped execution grant/allocation/permit types and optional Ed25519 verifier; no scoped routes enabled |
| [0121](0121-loaded-configuration-identity.md) | Retain the digest of validated configuration input; check-config reports identity without opening host state |
| [0122](0122-sealed-sandbox-recipe-observation.md) | Observe one exact validated sandbox artifact under source lifecycle ownership, with config and serving incarnation identity |
| [0123](0123-warm-catalog-maintenance-admission.md) | Observe and recheck empty-warm maintenance under warm then namespace admission; retain both guards through handover |
| [0124](0124-durable-execution-admission.md) | Durable quota admission, one-shot host consumption and lifecycle-fenced synchronous dispatch; HTTP access remains unavailable |

- [0125: Assigned creation updates retain original process authority](0125-assigned-creation-updates.md)

- [0126: Stopped target acceptance receipts](0126-stopped-target-acceptance-receipts.md)

- [0127: Loaded-service memory templates](0127-service-ready-templates.md)

- [0128: One placement admission across an ordered list of regions](0128-placement-admission.md)

- [0129: Boots at once: one and a half times the threads](0129-boots-at-once-follows-the-threads.md)

- [0130: Placement spills a burst to the next allowed region when the preferred one is queueing boots](0130-placement-spills-a-burst.md)

- [0131: `/tmp` on the root disk](0131-tmp-on-the-root-disk.md)

- [0132: A new namespace goes to the host with the lowest share of memory used](0132-placement-by-memory-share.md)

- [0133: A host whose probed service is down is avoided for new namespaces](0133-avoid-conditions.md)

- [0134: Assemble the standalone bootstrap from source fragments](0134-bootstrap-source-fragments.md)

- [0138: Observe the central fleet's loaded configuration](0138-fleet-loaded-configuration-observation.md)

- [0139: Omitted create size reaches source inheritance](0139-omitted-create-size-inheritance.md)

- [0140: Qualify named clones through the native fleet](0140-native-named-clone-contract.md)

- [0141: Serve installer reads from committed snapshots](0141-installer-reads-from-committed-snapshots.md)

- [0143: Read a gateway's loaded policy back before bound machines reach it](0143-gateway-loaded-policy-readback.md)

- [0145: Private pinned transport for the protected authority](0145-protected-private-transport.md)

- [0146: Read the two prior Plan commitments from root custody](0146-root-plan-pin-reader.md)

- [0147: A closed, non-authorizing reader for native.inputs/v1](0147-native-inputs-reader.md)

- [0148: Native asset delivery v3, the suffix and typed secret acquisition](0148-native-asset-delivery-v3.md)
- [0149: Retire authority evidence by expiry and registration generation](0149-authority-journal-retirement.md)
- [0150: CPU burst, no CPU ceiling; hosts boost at the performance governor](0150-cpu-burst-and-host-performance.md)
- [0151: The churn of creates and deletes is written to the registry backup every ten minutes](0151-registry-backup-counter-throttle.md)
- [0152: The vsock handshake waits 15 s for its `OK`, and guest dispatch is bounded at 20 s](0152-vsock-handshake-wait.md)
- [0153: Volume lineages: a data disk that later machines start from](0153-volume-lineages.md)
- [0154: The kernel and microcode packages are held; changing them is an operator step](0154-hold-the-host-kernel.md)
- [0155: A host gets a 20 GB root and a pool guard at 80 %](0155-bootstrap-root-20-and-pool-guard-20.md)
- [0156: A hand-over carries the monotonic end of every retained command to the next daemon](0156-handover-fence-witness.md)
- [0157: The start does not hash the memory templates; clone reads wait for each template's bytes](0157-verify-templates-after-start.md)
- [0158: Alert when a region's committed memory passes 35 % and 60 % of its capacity](0158-region-memory-alert.md)
- [0160: Reclaim VMM page cache before its hard ceiling](0160-vmm-page-cache-reclaim-before-ceiling.md)
- [0161: Egress flow signals per machine](0161-egress-flow-signals.md)
- [0162: Retire idle-protection receipts after their effects end](0162-retire-idle-protection-receipts.md)
- [0163: Report one bounded qualification failure ID](0163-qualification-failure-id.md)
- [0164: Qualify published binaries against a full legacy receipt store](0164-qualify-published-binaries-at-full-store.md)
- [0165: Permanent fleet host retirement and receipts](0165-permanent-host-retirement.md)
- [0166: Initially withdrawn host enrollment](0166-initially-withdrawn-host-enrollment.md)
- [0167: Compare predecessor on permanent retirement](0167-compare-predecessor-on-permanent-retirement.md)
- [0168: Retire host execution evidence by expiry](0168-host-journal-retirement.md)
- [0169: A host the fleet could not reach is a suspect; forwards to it fail fast](0169-suspect-host-and-fast-failing-forwards.md)
- [0172: `host upgrade` moves the init digests of a host's configuration to the init it installs](0172-host-upgrade-migrates-init-digests.md)
- [0173: A fresh namespace on a host the fleet cannot reach can be vacated and placed again](0173-vacate-fresh-namespace-from-unreachable-host.md)
- [0174: A journal commit copies and serialises the state once](0174-lean-journal-commit.md)
- [0175: Append-only execution journals](0175-append-only-execution-journals.md)
- [0176: A disk fork of a policy-bound machine, behind its own gateway with the same rules](0176-policy-bound-disk-forks.md)
- [0177: A new policy gateway is kept running for a start grace](0177-policy-gateway-start-grace.md)
- [0178: A confirmed Invalidate retires its installation's ownership and discovery intents](0178-retire-ended-installations.md)
- [0179: A kernel that recorded an oops is a host condition](0179-kernel-fault-condition.md)
- [0180: A gateway put at a generation, and an older one is refused](0180-gateway-put-generation.md)
- [0181: A host's refusal settles its seed route](0181-refused-seed-routes-are-settled.md)
- [0182: A machine's TAP is made for the uid its Firecracker runs as](0182-taps-are-made-for-the-jailed-uid.md)
- [0183: Firecracker 1.19: the checked series on the threaded block device, `block_queues`](0183-firecracker-1-19.md)
- [0184: Hosts a new namespace takes after the others](0184-second-choice-hosts.md)
- [0185: A resumed guest gets the host's wall clock before it is served](0185-wall-clock-after-a-resume.md)
- [0186: Guests have pressure stall information](0186-guest-pressure-stall-information.md)
- [0187: Fenced move of a stopped machine between hosts](0187-fenced-move-of-a-stopped-machine.md) (proposed)
- [0188: Bound memory I/O when suspending a restored guest](0188-resuspend-memory-io.md)
- [0189: The startup barrier waits for a VMM that is exiting](0189-the-startup-barrier-waits-for-an-exiting-vmm.md)
- [0190: A create refused before any host was asked says so](0190-undispatched-capacity.md)
- [0191: A refusal the caller retries is not counted](0191-refusals-the-caller-retries.md)
- [0192: A sealed sandbox seed stops on request](0192-a-sealed-seed-stops-on-request.md)
- [0193: A host switches the execution journal log on](0193-switching-the-journal-log-on.md)
- [0194: The host binaries are built at opt-level 3](0194-host-binaries-at-opt-level-3.md)
- [0195: A right link is taken without waiting for udev's queue](0195-no-wait-for-udevs-queue.md)
- [0196: Close endpoint connections when their machine goes](0196-close-endpoint-connections-on-machine-exit.md)
- [0197: Bound concurrent DNS forwards](0197-bound-concurrent-dns-forwards.md)
- [0198: A seed create makes its two disks side by side](0198-seed-disks-side-by-side.md)
- [0199: An alert on a host's available memory](0199-alert-on-available-host-memory.md)
- [0200: Image pulls are bounded in size and time](0200-bounded-image-pulls.md)
- [0201: A pull connects to public addresses only](0201-pulls-connect-to-public-addresses.md)
- [0202: Certify a target's memory refusal](0202-certify-a-target-memory-refusal.md)
- [0203: Size multipart backups to the stream; a transfer that moves is not stalled](0203-long-backups.md)
- [0205: Every registry field has a side in the backup's ten minutes](0205-registry-backup-every-field-has-a-side.md)
- [0206: No paravirtual spinlock wake-ups in guests](0206-no-paravirtual-spinlock-wake-ups.md)
- [0207: A full host's refusal of a create the caller sends again is not counted](0207-host-refusals-the-caller-retries.md)
- [0208: A seed check asks a distant host both questions at once](0208-seeded-create-round-trips.md)
- [0209: The daemon reports the host's disk health](0209-host-disk-health.md)
- [0210: The registry backup is compressed harder, and its byte warning follows the store's limit](0210-registry-backup-bytes.md)
- [0211: Guest disks are made without ext4's orphan_file](0211-guest-disks-without-orphan-file.md)
- [0212: An alert reaches Slack when someone should act](0212-alerts-that-need-someone.md)
- [0213: Room for a nested guest's page tables under its VMM's ceiling](0213-nested-vmm-headroom.md)
- [0214: A report says which creates it counts](0214-reports-name-the-creates-they-count.md)
- [0215: Dropping the host's cache of a large machine's disks](0215-disk-cache-records.md)
- [0216: A new namespace is placed by memory and CPU](0216-placement-by-memory-and-cpu.md)
- [0217: The clock of a machine with an older init is set by a program the daemon runs](0217-clock-of-an-older-init.md)
- [0218: A large index of cached pages is dropped before any reclaim](0218-disk-cache-index.md)
