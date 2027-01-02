# briqyard architecture

briqyard runs services for AI agents in Firecracker microVMs on servers you own: any OCI image,
a durable disk, a private network per namespace, sleep when idle and wake on the next use. One
daemon per server (`briqyardd`), an orchestrator across servers (`briqyard-fleet`), a CLI
(`briqyard`) and an init that runs inside every microVM (`briqyard-init`). Rust, one workspace;
the init is a static binary (musl) because the guest has no shared libraries of ours.

Status: v0, in development. The API is not stable yet.

## One server

```
                 HTTP API (:7420)                     TCP / HTTP ingress (:30000-32767, :8080)
                        │                                          │
 ┌──────────────────────┴──────────────────────────────────────────┴─────────────────────┐
 │ briqyardd (root)                                                                        │
 │                                                                                         │
 │  machine manager ── storage (ZFS) ── network (bridge per namespace, TAP per VM, nft, DNS)  │
 │        │                                                                                │
 │  firecracker process per machine ─ serial log ─ vsock to and from briqyard-init         │
 └─────────────────────────────────────────────────────────────────────────────────────────┘
          │ bt<id> (TAP)          │ zvol root (clone of image)   │ zvol data (the volume)
    ┌─────┴──────────────────────┴──────────────────────────────┴───────┐
    │ microVM: guest kernel + briqyard-init (PID 1) → the image's command │
    └─────────────────────────────────────────────────────────────────────┘
```

### Machines

A machine is one microVM running one OCI image. `POST /v1/machines` takes the
image, command, environment, boot files, size (vCPUs, memory), an optional data volume and its
mount path, the ports the image listens on, and the sleep window. It answers 201 once the
machine is recorded, in `creating`: its name, an address, its namespace's quota and, when it starts,
the host's memory taken (ADR 0048). Then, in a task of its own, the daemon:

1. pulls the image and turns it into a root disk, once per image digest (`image` package; four
   images at once, the creates of one image sharing its build; a pull is bounded in size and
   time, and ends when no caller wants it, [ADR 0200](adr/0200-bounded-image-pulls.md));
2. clones that root disk for the machine (ZFS clone: instant, copy-on-write);
3. makes the data volume (a ZFS zvol with an ext4 filesystem), when asked;
4. gives the machine an address on its namespace's bridge and a TAP device;
5. writes a config drive (a tar archive, read raw by the init: `config.json`, the boot files);
6. starts Firecracker with the kernel, the three drives, the TAP and a vsock, and watches it.

States: `creating` → `starting` (or `created`, with `start: false`) → `running` → `stopping` →
`stopped` → (`starting` again) …
→ `destroying` → gone. A `stopped` machine keeps both disks. `stopped_reason` says why it
stopped: `user`, `idle` (went to sleep), `exit` (its process ended; `exit` says how), `host`
(the daemon stopped it: a shutdown, or a leftover of a crashed daemon; the next daemon start
boots it again unless its sleep window ran out, and it is wakeable like `idle`).
`state_changed_at` moves only with `state`; `updated_at` with every change to the machine (a
state, a setting), never with a use: `last_used_at` is kept in memory and reaches the record
with the next change or the sleeper's tick, so a busy machine does not rewrite its record on
every connection. The record on disk says what the machine is, not when it was last touched.

Host memory admission reserves the VMM hard ceiling (guest memory plus 256 MiB), while
namespace quotas and usage retain guest memory. Unresolved launches, clone mappings and
retirement keep their reservation; live policy failures retain adoption and block new
admission ([ADR 0065](adr/0065-oom-protection-and-physical-memory.md),
[ADR 0068](adr/0068-cgroup-retirement.md)). The guest's disks are cached inside that ceiling, so on a
machine of 6 GiB or more the daemon drops the host's cache of them when the kernel's records of
evicted pages grow ([ADR 0215](adr/0215-disk-cache-records.md)).

A create that fails leaves the machine in `error`, `error_reason` saying why: `pull_failed`
(the image), `create_failed` (its disks, its start refused, a restart of the daemon during a fork's or a restore's: one from an image is taken up again),
both with no disks. A boot the guest does not survive (the image's fault: no init to run, a
command the init cannot start) leaves it in `error` with the console's last lines,
`boot_failed`, and a start answers 409 `boot_failed` with the machine in the body; so does a
`/wait` on a create, whose timeout while the machine is on its way answers `not_ready`. Nothing
is tried again: the caller reads and destroys it. A start's host faults answer 500. Every transition (create, start, stop, destroy,
backup) runs in a task of its own that the request only waits on: a client that hangs up
never leaves a machine half-moved (ADR 0011). One lock per machine orders its transitions;
a start takes the host's memory and moves to `starting` in one step under the machines map's
lock, so starts that race never oversubscribe it; a destroy holds the machine's lock from the
state check to the record's removal and, when it fails, is tried again every 15 s. Every write
of a record checks, under the lock the destroy deletes it under, that the machine is still
there: a call that took the machine before its destroy and went on after it writes nothing
back. A destroy tried again that finds no disks holds the backups the store lists, not those
the record names; a store that has not listed them within 30 s fails it, for the next tick.

A PATCH of what a machine runs (`image`, `entrypoint`, `cmd`, `env`, `files`, `size`, `ports`,
`restart`; ADR 0024), checked by the same `SpecChange::check` as a create, is kept as `pending`
and applied at the next start, never to a running process: a start or wake after a stop, a
restart by the policy, or `POST /restart`. A new image is pulled and built before anything
moves (a failure is `boot_failed`, the change kept); the change goes onto the record in the
step that reserves the memory, so a new size is reserved there (`capacity` past the host);
then a new image's root disk is cloned again from its `@base` (forks of the old one promoted,
as at a destroy) and the boot reads the record. The data volume is never touched. A change to
anything a memory snapshot holds (all but `ports` and `restart`) makes that start cold.
`updated` (`pending: true`) marks the PATCH, `applied` the start. A larger `volume` (ADR 0040) is
the exception that moves at once: its zvol grows at the PATCH (the quota and the pool checked,
never smaller), the record with it, and it is `pending` until the next boot, cold, where the
init grows the ext4 filesystem online.

### Probes and restarts

A machine may have a startup, a readiness and a liveness probe (ADR 0022, `machine/probes.rs`),
Kubernetes's: `exec` through the guest's init, `tcp` and `http` from the host to the machine's
address. One task per running machine with probes, ended with its process; 32 executions at
once per host. Each probe runs on a fixed period, a slow run skipping the ticks it ran over;
while the daemon is younger than a probe's period, its first run is at a random point of one
period after its initial delay, so a start that adopts every machine does not probe them all at
once (ADR 0047). Startup runs first and gates the others; `ready` is true at `running` without a
startup or readiness probe, else when they pass; liveness failures end the process as a failure
for the restart policy. A startup failure on a run a caller asked for is a failed boot (`error`,
ADR 0011); on a run the policy started, a crash. `/wait` waits for `ready` (`?for=running`
otherwise), and so do the ingress before it proxies and a start that needs the namespace's gateway
when the gateway has probes. A start answers at `running`, a create at `creating`. A restart waits 10 s,
doubling to 5 minutes, reset by a run of 10 minutes; `restarting_at` says when, and the third
in a row is a `crash_loop` event. Probes are not use: they never keep a machine awake.

### Disks

Every disk is a ZFS zvol in one pool (`byard` by default; on a real host a mirror of the free
space of its two NVMe disks, the OS on a small RAID 1 beside it, ADR 0028), encrypted from its
creation with the host's key (ADR 0026), and everything the daemon writes about a machine is
on it:

| Dataset | What |
|---|---|
| `byard/images/<digest>` | A root disk built from an image, with a `@base` snapshot |
| `byard/m/<id>/root` | The machine's root disk, a clone of `@base` |
| `byard/m/<id>/data` | The machine's data volume, when it has one |
| `byard/m/<id>/root.<n>`, `data.<n>` | A disk a restore retired, while a newer snapshot or a fork needs it |
| `byard/jail` | A filesystem mounted at `jail_dir`: the chroots and the memory snapshots |
| `byard/images` | A filesystem mounted at `<data_dir>/images`: the images' metadata and extraction scratch |
| `byard/state`, `byard/run` | Filesystems mounted at `<data_dir>/state` (records, events, usage) and `<data_dir>/run` (config drives, consoles) |

After a reboot the pool's key is not loaded: the daemon loads it (`zfs load-key`, the key on
stdin) before it reads or mounts anything, from `storage.key`: the fleet, which keeps one key
per host in its registry and serves it to that host alone, or a file on a single host. Until it
has the key the daemon serves nothing and says why in its log. A dataset is never mounted
over files. Hosts run without swap, and a Firecracker never dumps core.

A disk's device is `/dev/zdN`, never udev's link: ZFS renames and removes devices after `zfs`
returned and udev can drop the event that moves a link, so the daemon takes the device the link
names only once `zvol_id` says it is that disk, and sends a change event for a device whose link
is wrong. It takes a right link as soon as it is there, without waiting for udev's queue to
empty (ADR 0195). A rename waits for the kernel to rename the device, then for its link (ADR 0046).

The root disk outlives restarts and stops. Boot files are rewritten at every cold
start from the config drive, so an edit inside the machine lasts until then. The data volume is
attached with Firecracker's `Writeback` cache mode, so a guest `fsync` reaches the host's disk:
a database on it is as safe as the host's drive. Both disks the guest writes take its discards,
and both are mounted with `discard` (the root by the kernel, the volume by the init): what a guest
deletes goes back to the pool, unless a snapshot still holds it (ADR 0037). A fork is a clone of a snapshot of both disks,
taken with the running guest’s filesystems frozen; both disks share one ZFS snapshot command.
A disk fork runs what its source ran: the request's `entrypoint`, `cmd` and `ports` win,
and left out they are the source's (its `files` are not: the copied disk has them); `env` is the source's under the request's own variables, as in
a restore (ADR 0097). A memory fork (a named snapshot, a seed, a warm slot) takes no overrides.
The fork reports achieved consistency and any fallback reason (ADR 0092). That snapshot (`@fork-<id>`
on the source) pins every block the source has since rewritten, so it goes with the last machine
cloned from it.

### Snapshots and restore

`POST /machines/{id}/snapshots` snapshots both disks in one `zfs snapshot` (ADR 0031); the record
lists it, with an optional name (`before-migration`) that finds it again. `POST
.../snapshots/{snap}/restore` takes the disks back to it: under the machine's backup turn and
lock, a running machine is stopped, then each disk is swapped for a clone of its snapshot
(`clone`, the disk renamed aside to `<disk>.<n>`, the clone renamed into place, `promote` until
its origin is outside the machine), and the machine boots again; any other stays as it is. The
disk in use owns its whole history, so the next backup's base (its newest `bk-*`) is always an
ancestor of what it holds. The disk it replaced is retired: it keeps the snapshots newer than the
one restored and whatever clones them (a fork), and `tidy` (after a restore, a deletion, a fork's
destroy, a new root disk, the daemon's start) removes it once neither is left, with any snapshot
nothing names or clones. `memory: true` also keeps a running machine's memory (paused, written by
Firecracker, the disks flushed and snapshotted, resumed, then the files synced, ADR 0037): a restore of it resumes the processes
where they were, while the machine's spec is the one it was taken with. A restore writes its
intent first; one cut short is finished by the next restore, start or daemon start. A new image's
root disk (ADR 0024) is the same swap, from the image's `@base`.

Each disk the guest writes (the root disk and the volume) has Firecracker's rate limiter
(ADR 0030): MB a second and requests a second, by default a rate per vCPU of the machine's size
(`disk_limits` in the config), a machine's own `disk_limits` over it; a burst of `burst_sec` at
those rates once per start. Given at boot, set again after a resume (the snapshot holds the old
run's), changed on a running machine by `PATCH /drives` at once. Firecracker's metrics come
through a pipe in the jail, a line a minute: disk bytes and throttled requests per machine on
`/metrics`. CPU is shared by the jail's cgroup: `cpu.weight` 100 per vCPU and no `cpu.max`, so a
machine uses idle CPU above its size and a host short of CPU shares it by size (ADR 0150).

The root disk is not mounted by the host, ever: the host writes nothing into guest filesystems.
Image extraction happens once per image into a directory the host controls: layers in manifest
order, whiteouts applied, every path resolved inside the directory by the kernel (`openat2` with
`RESOLVE_IN_ROOT` from the directory held open, then `*at` writes, ADR 0039: a symlink in a layer
never leads outside, and the last component is never followed, so a rewritten link replaces the
link rather than its target), devices skipped; then `mkfs.ext4 -d` builds the disk. Guest disks have no `orphan_file`
([ADR 0211](adr/0211-guest-disks-without-orphan-file.md)).

A tag is resolved by its registry (a `HEAD`, remembered 10 minutes, ADR 0009); the content is
then pulled by that digest, from the registry's mirror first when `registry_mirrors` names one
(Zot, one per region, ADR 0036) and from the registry when the mirror fails. Every manifest and
blob is checked against its digest, so a mirror can fail a pull, never change what it runs.
A pull connects to public addresses, and to the configured mirrors and registries, only
([ADR 0201](adr/0201-pulls-connect-to-public-addresses.md)).

### Network

One Linux bridge per namespace (`by<n>`), one /24 from `10.64.0.0/10` per namespace, the host as
gateway (`.1`), one TAP per machine (`bt` + the machine id's 12 hex digits). nftables, two tables
rendered at start (`nft list table inet briqyard`, `nft list table bridge briqyard`, ADR 0012):
the forward chain drops by default and accepts only a namespace's way to the internet through the
egress interface, never to a private network, another namespace or in IPv6; the input chain lets a
namespace reach its gateway's DNS and ping and nothing else of the host, and lets only
`ingress.allowed_clients` reach the API, the HTTP ingress and the TCP endpoints; a `bridge`
family chain pins every TAP to its machine's address and MAC (IPv4 and ARP), so a guest that changes its
identity sends nothing. A start atomically admits its pins, namespace membership and policy; a stop
revokes them. A namespace changes no rule.
The daemon answers DNS on every gateway: `<alias>.internal` follows the machine's alias (what a sibling's
env holds), `<id>.vm.internal` is that exact machine; everything else is forwarded upstream.
Packets are decoded and encoded by `hickory-proto` (ADR 0033); one that does not parse is dropped.
Forwards in flight are bounded: 128 a machine, 256 a gateway, 1024 a host. A query above a bound
is dropped and counted (`briqyard_dns_forwards_dropped_total`); the guest's resolver asks again
(ADR 0197).
The guest configures its interface from the config drive (`briqyard-init`), so the guest kernel
needs no `ip=` support.

A machine changes namespace only through `POST /v1/machines/{id}/move` (ADR 0056): alone in its
namespace and into a new one, the namespace is renamed (same bridge, same address, no restart);
into one that exists, the machine is stopped, takes an address of that network and starts again;
through the fleet, into a namespace pinned to another host, it is refused (not supported yet).
A fork may name another namespace of its source's host.

Each machine has an egress policy (`egress` on create and PATCH, ADR 0015): `open` (the
default), `none` (its namespace, no internet: `egress_none` in the inet forward chain, which drops
both what it sends out and what flows it opened earlier would bring back) or
`via: <machine>` (only that sibling, any port, and the gateway's DNS: `via_sources` and
`via_allowed` in the bridge chain, IP and ARP, after source pins). `egress.siblings: true`, valid
only with `via`, also admits current pinned members of that exact namespace (ADR 0064). False or
absent stays strict. TAP-to-TAP forward checks apply both peers' policies on every packet, so
opt-out also revokes established reverse traffic; host-origin ingress retains its existing path.
The selected gateway's TAP identity prevents an address replacement inheriting that permission.
Namespace peers can proxy for each other: membership is a trust boundary. Under `via` and `none`
the resolver answers internal names only, NXDOMAIN for the rest. An `open` machine's policy is its
limits on internet traffic (`limits`, ADR 0018: blocked ports, new connections a minute, Mbit/s;
the host's `egress_limits` under the machine's own): `blocked_ports` (address . port, TCP reset,
UDP unreachable), and a named `limit` per rate found through `conn_limits` and
`bandwidth_limits`, in the inet forward chain before the reply accept and the internet counters;
three counter sets count what they drop. The policy is set at every start
in the same transaction as its pins and membership, taken out with them, swapped live on a running machine in one transaction, and rendered from
the running records at daemon start.

A namespace may have a gateway (ADR 0016): `PUT /v1/namespaces/{id}/gateway` (an image, its command,
env and boot files, a port) makes a machine of the daemon (`role: gateway` on its record) on the namespace's bridge, named `gateway.internal`, absent
from the namespace's listing and counts, destroyed with the namespace. `via: gateway` names it. A
start of such a machine (a wake too) first starts the gateway and waits for its port, under the
namespace's lock, held until the machine is `starting`; the sleeper stops the gateway once no such
machine runs or starts, a policy gateway not within 30 s of its run's first verified readback (ADR 0177). A gateway that does not come up fails that start with `boot_failed`,
the machine unmoved, the gateway's reason and console in its `error`. Its program is restarted
whenever it ends on its own (`restart: always`), and a daemon start that adopts a machine
needing it starts it again. The PUT's `start` runs it before anything needs it (a program that
makes its CA on first boot). The machine routes read it (GET, logs, stats) and refuse the rest
with 409 `gateway`: one resolver, `own_entry`, for every call that changes or runs something.

No machine has a public address. Something outside reaches a port through the ingress, which is
how sleep works: a connection to a sleeping machine's endpoint starts it, waits for the port and
then proxies. Two kinds of endpoints: a TCP port on the host (Postgres, Redis), and an HTTP host
name on the shared HTTP port (`<endpoint>.<domain>`), both allocated by the API. The HTTP
port reads the first request head with `httparse` and routes by its one `Host` (ADR 0033).
A machine that leaves the network (a stop, a sleep, a move to another address, a destroy)
has its endpoint connections closed before that answers (ADR 0196).

### Inside the microVM

`briqyard-init` is PID 1. It mounts `/proc`, `/sys`, `/dev` (plus `/dev/fd` and friends, which
bash's `<(...)` needs), reads the config drive (`/dev/vdb`, a tar stream), mounts the data
volume (`/dev/vdc`) at its mount path (a fresh one gets the image directory's owner and content
and loses `lost+found`, so a database accepts it; a grown one's filesystem is grown to the disk,
`EXT4_IOC_RESIZE_FS`), writes the boot files, sets the hostname,
`/etc/hosts` and `/etc/resolv.conf`, configures `eth0` over netlink, then runs the image's
entrypoint and command with its environment and user. It listens on vsock port 7421 for the
host: `exec` (a command with stdin, streamed stdout and stderr, exit code, timeout; on a
terminal of its own with `tty`, its input as frames after the request, the host's close ending
it, ADR 0029), `put` and
`get` (JSON files), `put_stream` and `get_stream` (framed handshake then raw file bytes, ADR 0061), `ping`, `shutdown`. PID 1 inherits every orphan on the system; the init reaps
them with `waitid(WNOWAIT)` and leaves alone the children it waits for itself, so a command's
exit status is never stolen. When the main process exits, the init connects out to the host
(vsock port 7422, which Firecracker brings to the daemon as `<vsock socket>_7422`), sends one
`ExitReport` frame (code, oom, requested; with a program it could not start, its reason), waits for the daemon's close, and resets the machine,
which ends Firecracker; the daemon settles the machine from the report and applies the restart
policy (ADR 0004). The `[briqyard] exit …` line on the serial console is a trace for a person;
nothing reads it, so nothing a guest prints can set its exit. A VMM that ends without a report
reads as code 255. When its cgroup also recorded an OOM group kill during the run, the exit
carries `vmm_oom_killed: true` (the host's evidence) and the event says "killed: VMM over its
memory ceiling"; `oom_killed` stays the guest's own word (ADR 0096).

### Backups

A backup is a ZFS snapshot of each disk streamed to an object store (`briqyard-objstore` on
Apache Arrow's `object_store`: S3 or a directory, ADR 0034), incremental after the first; the
record beside it holds the machine's spec, so a restore is a create that receives the chain of
streams into fresh datasets on any host that reaches the store. Local snapshots stay only as the base of the next incremental send.

A machine's `backup: {every, keep}` is run by the daemon (ADR 0023, `machine/backups.rs`):
the tick starts each due backup detached, through a semaphore (`backup.at_once`), and every
backup or deletion of a machine's backups takes the machine's turn, so one runs at a time. A
backup is whole every `keep`-th, else from the last one's snapshot when that backup is in the
store; after it, retention deletes whole chains: whatever is neither among the newest `keep`
nor a base of one. A destroy hands the backups and the turn to a holder (`state/holders/`),
which lists them, meters them into the machine's usage buckets, and deletes them
`keep_destroyed_days` later.

### Usage

The daemon measures what each machine uses, per UTC hour, and never prices it (ADR 0017,
`usage.rs`). Each machine has a meter: time in its state is accrued at every state change and
every tick, split at the hour (running is `starting` to `stopping`; suspended is stopped with a
memory snapshot); the tick (15 s) adds what its counters grew by, a smaller value counting as
a counter begun again. The sources: the cgroup's `cpu.stat`; one `zfs list` of the pool for
allocated sizes, used bytes and snapshots, plus the memory snapshot files; the record's
`backup_bytes`, what its backups in the store take, set at each backup and deletion (a
destroyed machine's holder carries it on); two counter sets in the inet table (`internet_out`,
`internet_in`, an element per machine address for the machine's life, matched in the forward
chain on the egress interface); and the ingress proxy, which adds the bytes it passes as they
pass. The open hours live in memory, written to `state/usage/<hour>.json` once a minute and at
the hour's close; a closed hour is never written again (what a late meter brings for it lands
in the open hour), and a destroyed machine's buckets stay. `GET /v1/usage` answers a range of
at most 31 days; the fleet asks every host and fails whole.

### Events and versions

Each host keeps one event log (ADR 0019, `events/`): a JSON line per event in
`state/events/<hour>.ndjson`, appended and synced under the log's lock, then sent to watchers.
`seq` counts one more per event and never goes back: at start it goes on from the larger of the
log's last line and every record's version. A state change says what happened through
`Entry::set_state`, whose closure returns the event; the other facts (a create, a restart, a
PATCH, a backup, a destroy, the gateway serving or put to sleep, an image pull, the daemon's
start, an adoption) are logged where they happen. The seq of the last event about a machine is
its `version`; `PATCH`, `DELETE`, `start`, `stop`, `wake` and `restart` take `If-Match` and answer 409
`conflict` with the machine when it moved. `GET /v1/events` reads from a cursor (`since`, 410
`gone` when it is pruned or past the log); `watch=true` subscribes, sends the backlog, then each
new event as NDJSON with a bookmark (`{"bookmark": seq}`, the last seq it looked at) every 30 s
of quiet, and closes a watcher that falls 1,024 events behind. Repeats of `session_opened`,
`quota_exceeded`, `ready` and `not_ready` within 10 minutes of their line are folded (ADR 0047):
the log keeps the first and, at the window's end (the tick, the next one, any other line about
the machine, the shutdown), one line with `count` and `first_at`; a folded flip still takes a
seq, its machine's version, with no line. Retention is `events_keep_days` and 100,000 lines. The fleet sends a namespace's or a machine's
read to its host and merges a read of every host, never partial, with a cursor per host. `reason=` (a
comma list of the closed list's reasons) keeps those events; `host=` on the fleet reads one host's
events on its own cursor (a daemon refuses `host=`: 400). The log has an identity (ADR 0161): `state/events/log_id`, random, made with the log
and gone with it. A line that could not be written is announced to no one, but its seq is spent (what changed still moves its version, and a start reads the machines' versions to go on from them), and a cursor a read hands out is never past the last line on disk, so a seq given out again after a restart is above every cursor a reader holds. That ceiling moves only when a line is committed to disk, whatever happens to a machine's version: a folded flip takes a seq and no line, and leaves it where it is. Every events answer carries it in `x-briqyard-log` (a fleet-wide one names each
host's, `<host>:<log>,…`): a seq goes up within one identity, and a reader that sees another starts again.

### Metrics and conditions

The tick's measure is also what the host shows (ADR 0021): each machine's meter keeps its
counters' totals since the daemon started, the cgroup's memory and the last two readings, and
`/metrics` formats them with each machine's `machine`, `namespace`, `name` and `role` labels, so a
scrape probes nothing. `GET /v1/top` takes CPU percent and network rates from the last two
readings, 15 s apart. After the measure the tick reads the pool once and decides the host's
conditions (`conditions.rs`): `memory_pressure`, committed memory over `memory_pct` of
capacity; `disk_pressure`, the pool's free space under `disk_free_pct`. A task of its own
decides `storage_stalled` every 15 s, a `zfs` command running for over a minute (ADR 0046), a
`send` or `receive` only when its pipe has not moved for that long (ADR 0203):
the tick would wait on the same pool. The same task reads the kernel's taint flags and decides
`kernel_fault`: an oops, a machine check or a bad page since boot, true until the host reboots (ADR 0179). A task per `conditions.probes` entry asks a local URL on its interval and sets a condition with the effect `avoid`: placement prefers another host for a new namespace, without refusing one (ADR 0133). A change is a
`host_condition` event; `/v1/status` and the heartbeat carry them. Under disk pressure the tick
removes unused images (no clone, no record naming them), oldest first, counting what each took
as freed, until the pool is back over the threshold. The console is written by the daemon's
`console::Writer`, line by line under one lock, each line flushed, and rotated past
`console_max_mb` to `console.<offset>.log`, named after where it starts: a `/logs` cursor is an
(opaque) offset in the whole console and reads across both files; a page is the newest lines
by default, read backward from the end in 64 KiB windows, at most 4 MiB per request (ADR 0116). Each line carries its view after the timestamp (`!` for the runtime's: kernel, init, Firecracker; no mark is the program's, so an older console is all program output), and `?view=app|runtime` serves one (ADR 0115). `?follow=true` keeps the read open
(ADR 0025): the follower waits on the console's notifier (`console::grown`, one per run dir,
woken by the writer after each line), reads from its cursor, and ends at the machine's
`destroyed` event or the daemon's shutdown, with `{}` every 30 s meanwhile.

An exec session (`GET /v1/machines/{id}/exec` upgraded to a WebSocket, ADR 0029) is the same
guest connection as a JSON exec, kept open: the client's messages (a channel byte, as
Kubernetes') become the init's `stdin`, `resize` and `close_stdin` frames, its `stdout`,
`stderr` and `exit` become messages (`session.rs`). With `tty` the init runs the command on a
pseudo-terminal of its own as the leader of a new session. The host's close ends any exec's
command (SIGKILL to its group; SIGHUP first on a terminal); the daemon pings the client every
30 s and drops one silent for 90 s. A machine with a session open is in use and does not sleep.

Files stream through `GET/PUT /v1/machines/{id}/files/content` (ADR 0061), through the
fleet too. A PUT accepts known or unknown length, counts bounded binary chunks, and commits with
an atomic guest-side rename only after the body completes, returning its size and SHA-256. Directory descriptors refuse symlink traversal; a GET
reads only a regular file. Transfers hold machine use, have size, concurrency and time
bounds, and buffer fixed chunks. The CLI's file commands use this path; JSON `/files`
remains available to existing clients.

### Labels and quotas

A machine's `metadata` is its labels: `GET /v1/machines?label=k=v&label=k` keeps the machines
every selector matches (`api::Label`, equality and existence, ADR 0025). A namespace's quota
(`NamespaceRec.quota`, `PUT /v1/namespaces/{id}/quota`) limits its machines and the volumes' sizes,
checked in `add_machine` under the map's lock (a create, a fork, a restore, the gateway) and in
`grow_volume` (a volume's growth, ADR 0040), and
its machines' memory and vCPUs, checked in `reserve` with the host's own memory, so two starts
cannot pass it together. A refusal is 403 `quota` and a `quota_exceeded` event.

A quota has a `version` (`NamespaceRec.quota_version`, ADR 0161): every write moves it (never to 0), and a namespace made
again starts at a random odd one, as a record from before versions is given at load, so a version read before a delete never matches the new namespace. The one conditional write is `PUT /v1/namespaces/{id}/quota/at/{version}`: it compares the version, writes the record and answers the new version in one step under
`quota_writes`, inside the admission guard a namespace delete takes for writing; a write that waited its turn, its client gone, is judged when it runs; a namespace rename (a move) takes the same lock, so a write racing it is judged before or after it. The lock is the host's, not a namespace's: a rename holds it across its meter, its records and the wait for the machine to be stopped, so a quota write queues behind any namespace move. A moved version is 409 `conflict` with the quota as it is; a namespace that does not exist is 404 and is not made. Version 0 is never one: 400. The plain `PUT /v1/namespaces/{id}/quota` is the unconditional write (and the only way to hold a namespace that does not exist yet); it reads no condition, and an `If-Match` on it is 400 `invalid`. The fleet serves the route of a version at its own ingress, and writes to the host by the same route. A conditional write to a namespace with no host is 404 before any placement, and one to a host whose status lacks `quota_version_v1` is 409 `capability_unsupported`, never forwarded. A status is read before the write and a server can change in between (a hand-over rolled back), so the version is in the path: a server without the route answers an unknown route (a 404 or 405 whose body is empty or not declared as JSON) and writes nothing, which the CLI reports as `capability_unsupported`, with no fallback to the plain route. A 404 or 405 that says JSON and is not an API error is no word on the route: 502 `host_unreachable` (the CLI: an error to retry), never `capability_unsupported`. A redirect is never followed (the CLI and the fleet): 502 or a retryable error.
A revision is published in memory before its directory sync: if that sync fails the write is 503 `quota_unsynced`, and a read, a write and the 409 of that namespace
answer the same (retry) until a later sync succeeds, so a version a reader sees is one a crash cannot take back. A read, and the quota a 409 carries, are taken under `quota_writes` too: the writer holds it from its record's rename through its sync and the marking of an unsynced one, so no read lands between the revision's publication and the outcome of its sync (a read can wait behind a namespace move, as a write does). At startup the namespaces' directory is synced once before the API serves; if that fails, every namespace answers 503 until a sync works. A namespace's delete clears its unsynced mark (not the rename fence below), so the one made again after it is not held to the old one's sync. This fence is the exact rule: when a namespace rename could not write all its records (the destination's, the machine's and its endpoints', the source's removal), both names are held in a set that no sync clears, and every read and every quota write of either answers 503 `quota_unsynced` until the daemon restarts; the restart keeps the one name a machine names (`drop_renamed_leftovers`) and its quota as it was on disk, so no hold acknowledged before it is lost, and none is acknowledged meanwhile. A name in the fence is neither made again (a create, a gateway put or a move into it) nor deleted: 503 `quota_unsynced`, since a fresh record would replace the one on disk that may hold the quota. Only a restart clears the fence. A later successful directory sync is taken as proof that earlier revisions are durable, which holds on filesystems that abort on a failed journal commit. A successful rename carries the quota and its version to the new name; deleting the namespace removes its quota. Unpinning changes fleet placement only: it neither deletes the host's quota nor clears an unresolved rename.
A start reads the quota under the machines' lock, as it takes its memory, and a quota write is answered only after it has taken that lock: a hold (`memory_mb: 0`) acknowledged is seen by every start that has not yet taken its memory. A warm claim, which turns a paused slot into a running machine, is admitted against the quota as it is then, in the section that writes its receipt (as a create that starts, a start of a creating machine and a move's admission read it under that lock too): under a hold it is refused (403 `quota`), the slot stays paused, and what runs is left running.

### Sleep

Use is an exec or an exec session for as long as it runs (ADR 0029), an ingress connection
until it reaches the program (through a wake, readiness and the port's opening, ADR 0053), or
an explicit `POST /machines/{id}/touch`. An open connection after that is not use. After the
machine's `sleep` window with no use, the daemon stops it (`stopped_reason: idle`; idle machines
are stopped together, a few at a time, never one after another). A start, an
ingress connection or an exec on an idle machine wakes it; one that arrives while the machine is
being stopped waits for the stop, then starts it. `sleep: "never"` keeps it on. `PATCH
/machines/{id} {"sleep": "3h"}` changes the window in any state, without a restart.

A stop can keep a memory snapshot instead (`POST /machines/{id}/stop {"suspend": true}`, or
`suspend_on_sleep: true` for the sleeper): the machine is paused, Firecracker writes its memory
and state into its jail (on the pool), and the next start loads them into a fresh Firecracker and
resumes, in about a quarter of a second under nested virtualization, without a boot: processes,
connections and uptime carry on, and the init sets the wall clock to the host's before the machine
counts as running (ADR 0185; for an older init the daemon runs a small program that does it, ADR 0217). The snapshot is used once; if it cannot be loaded, or was taken
under another Firecracker or host kernel (the machine's `vmm_version`), or with another CPU template (the boot identity's `cpu_config`), the start is a cold boot. One exception: a machine suspended with the template of the release before resumes, and keeps that template until it boots cold (ADR 0206).

Every x86_64 cold boot sends Firecracker a CPU template that clears VMX and SVM from the guest's CPUID (ADR 0087), except in a `nested` class: no other guest runs a hypervisor. It always clears `KVM_FEATURE_PV_UNHALT`, so a vCPU waiting for a spinlock spins instead of halting (ADR 0206).

Every cold boot passes `psi=1`, so a program in the guest reads how long tasks wait for memory, CPU and disk in `/proc/pressure`, unless the host's `kernel_args` has `psi=0` (ADR 0186).

A host can serve **runtime classes** (ADR 0088): named kernels in its configuration, one per `runtime_classes` entry. A machine names its class when it is created (`runtime_class`, absent: `default`, the host's `kernel`) and keeps it for life; a fork, a restore and a backup carry their source's. A class has a kernel, optionally a modules image (attached read-only as the last drive and mounted at `/lib/modules/<release>`), and `nested`. A `nested` class boots with a template that keeps VMX and SVM, so its machines see `/dev/kvm`; Firecracker saves no nested-virtualization state, so such a machine takes no memory snapshot: a stop that asks to suspend is a plain stop (`suspend: refused (runtime class nested)`), a memory snapshot or memory fork is 409 `bad_state`, and it is never a warm slot or a seed. The boot identity is per class. Each host lists its classes in its status and heartbeat; the fleet places a new namespace naming a class only on a host that serves it, refuses a namespace pinned to one that does not (400), and puts a `default` namespace on a host without `nested` when one has room.

### Versions and upgrades

Every binary says its version, the release and the commit (`0.1.0+fdad892eeefa`, ADR 0027):
`/v1/status`, the heartbeat, `host ls`; the init says its guest version in its `pong` (ADR
0101: a release at or after every gate the daemon checks, fixed so the init's bytes do not follow the release), kept as
the machine's `init_version`. The wire between versions is additive: a field added has a default, nothing is
renamed or removed, unknown fields and values are ignored. The daemon's stop (SIGTERM) suspends
every running machine, and its next start boots each one again; SIGUSR2 hands them over instead,
once every transition under way has ended:
the daemon exits and leaves them running, and the next one adopts them. `host upgrade` through
the fleet (`upgrade.rs`) prepares verified artifacts while the host retains its state, then
marks it `upgrading` and activates those local bytes through the same bootstrap (ADR 0135;
custom scripts retain their single invocation after withdrawal), waits for a heartbeat from a new start of the
installed version that stopped no machine, and puts the host back (or keeps it draining
with `stay_draining`, gated by `prepared_upgrade_v1`, ADR 0136); the fleet is upgraded first.

## Several servers

`briqyard-fleet` offers the same machine API as a daemon and forwards each request to the host
that runs the machine. It places each namespace on one host: a namespace's machines share a host, so
its private network needs no overlay. Placement picks, among ready hosts under the fill
ceiling, with no condition true and of the create's `region` when it names one, the one with the
lowest share of memory used (ties by most free MB, then host id; ADR 0132), those in
`placement.second_choice_hosts` after the others (ADR 0184), or, with `placement.balance_cpu`,
the best score of free memory and idle CPU (ADR 0216); a fork lands where its source is, and a namespace's host or a fork's source's
with a condition true answers 503 `capacity` before it is asked. A create's `capacity` refused before any host was
asked says `dispatched: false` (ADR 0190). A namespace's region is its host's:
a create naming another answers 400 (ADR 0025). What a placement
puts on a host is held there (counted as used) until a report of the host counts it, so a burst
of creates spreads; a create the host refuses gives its hold back at once, and a destroy's
answer waits for the host's figures, so the room it freed is there for the next create (ADR
0044); a host that answers `capacity` for a namespace's first machine loses the pin, so the
retry is placed afresh. A namespace's gateway goes to the namespace's host (`GET /v1/namespaces/{id}`
and `/gateway` are forwarded there); a PUT for a namespace with no host places it as a first machine
would, the gateway's size as the need, in `?region=`; a quota PUT does the same with no need.
A logs follow is streamed through as an events watch is; an exec session's WebSocket is
relayed as bytes once the host answered its upgrade (ADR 0029). `POST /v1/namespaces/{id}/unpin` releases a namespace by hand (ADR 0013).

Hosts report their capacity and namespaces (`POST /v1/hosts/register`, every 15 s, from the
daemon's `fleet:` configuration) or are listed in the fleet's configuration and polled. A host
has one credential, its own API token: the fleet forwards with it and the host's heartbeat
presents it, and a heartbeat is taken only for the host record that expects that token at that
address (the record of a `host add`, or a `hosts:` entry); any other is refused. A host silent for
a minute is `down`: its machines' calls answer 503 `host_down` until it is back, and a listing
of machines or endpoints is never partial (a namespace's listing asks its host alone; a host that
is down or does not answer fails the listing), since a control plane reads a machine missing
from a listing as gone. `POST /v1/hosts/{id}/drain` stops placing on a host (`draining`),
`undrain` resumes it; a host `upgrading` or `retiring` takes nothing new either. The registry
(hosts, namespace → host, machine → host, endpoint → host) is one JSON file, written one write at
a time, each with the registry as it is when its turn comes; a write that fails before a host is
asked fails the request, one after the host acted is logged and the host's answer stands (ADR
0043). A destroyed machine's backups are reached on the host that holds them, wherever its
namespace is now (ADR 0045). It is written to the object store once a minute when it
changed, encrypted with age to a key kept off the fleet's host, and before any pool key is
served; `briqyard-fleet restore` brings it back (ADR 0032).

The fleet buys no server (ADR 0042). As Kubernetes's scheduler does for the Cluster
Autoscaler, placement counts each create it refuses for want of room by what ran out (`memory`,
`disk`, `pressure`) and region, and the fleet's `/metrics` and `/v1/status` show each region's
free room and largest slot (`signals.rs`); a scaler outside reads them, buys a server and adds
it. `POST /v1/hosts/{id}/retire` makes a host `retiring` and forgets it once empty; the server
is the operator's to give back. Permanent retirement uses `POST /v1/hosts/{id}/retirement`
instead: one registry write removes an already empty host and records a non-reusable ID.
`GET` on that route reads the committed receipt (ADR 0165). The separate initially
withdrawn add commits a placement guard with the first host record. Readmission compares
the caller's operation ID with the registry; qualification remains external (ADR 0166).

A server becomes a host in three steps: it is added (`POST /v1/hosts`, `briqyard host add`, its
SSH and API addresses), the fleet runs `hack/bootstrap-host.sh` on it over SSH (the script on
stdin, the fleet's URL and a fresh API token in the environment, the fleet's `bootstrap:`
settings) until it succeeds, and the host turns `ready` on its first heartbeat, taken for the
record made at the add. A host's API may live on a private network (OVH's vRack, the fleet's `private_network`) while SSH
reaches its public address: the script binds the API and the endpoints to the private address
and closes the public interface to all but SSH (ADR 0028). The fleet is given no SSH host key with the server:
the key seen at the first successful bootstrap is pinned in `<state_dir>/known_hosts`, its
fingerprint in the host's note, and later connects are strict against it. An upgrade runs the
same script over the same connection with another release (ADR 0027).
A server the fleet cannot reach joins on its own instead (ADR 0059): `host token create` mints a token that joins servers until it expires or is revoked (the registry keeps a hash), the server runs `install.sh` from the fleet, `POST /v1/hosts/join` records it `joining` and answers the settings the SSH path sends, and the same script installs it; its first heartbeat pins its certificate.

The control path is TLS (ADR 0020). Each daemon makes a self-signed certificate once and
serves its API with it on any non-loopback address; the fleet trusts that certificate by its
SHA-256 alone, pinned in the host record: read by the bootstrap over the pinned SSH connection,
or written in `hosts:` by the operator. Every forwarded call verifies the pin; a heartbeat
reporting another fingerprint, or reporting one for a host with none pinned, is refused. The
CLI pins a daemon the same way (`--tls-fingerprint`, the same verifier in `briqyard-api`). The
ingress and TCP endpoints are not covered by TLS: they ride the private network (ADR 0028; across networks, `MESH.md`).

A WireGuard mesh between hosts, so a namespace can span several, is the next step after that: `MESH.md` is its design.

## Security

Every machine is a KVM virtual machine: its own kernel, its own memory, three virtio devices and
a vsock. With `jailer` configured (every deployment; only development runs without it), the
daemon launches Firecracker through Firecracker's jailer: a chroot per machine under `jail_dir`
holding only the kernel, the config drive, the machine's block device nodes and its sockets; a
uid and gid of its own (`jail_uid_base` plus its place in the namespace's network, so no two
machines share one); a new pid namespace; a cgroup v2 of its own; and Firecracker's seccomp
filters. The daemon never mounts a guest filesystem. Guests reach only their namespace's bridge,
the gateway's DNS, and the internet through NAT; nothing reaches a guest but the ingress.
Secrets reach the guest on its config drive and never through the API's responses. At rest
everything of a machine (disks, records, config drives, consoles, memory snapshots) is on the
encrypted pool: a disk or a server that leaves our hands is unreadable once the fleet forgets
the host (ADR 0026).

The daemon runs as root (ZFS, TAP devices, nftables, mknod in the jails). Its API and its
endpoints listen on loopback unless told otherwise; on an address the internet could reach it
refuses to start until `ingress.allowed_clients` says who may connect (ADR 0012). Off
loopback the API is TLS with the host's own certificate (ADR 0020). Every id a caller sends (a namespace, a machine id
in a path) is checked (`a-z`, `0-9`, `_`, `-`, 64 at most) before it names a file or an object.
A pid in a record is signalled only when `/proc` shows it is the Firecracker of that machine:
after a reboot, the number is someone else's. What it writes is its own: umask `077`,
`data_dir` and everything under it `0700`, records and config drives `0600`, the drive's copy
in the jail `0400` for the jail's user, so no other local uid (another machine's Firecracker
included) reads a namespace's secrets (ADR 0014). A state key is a file name: `Store::path`
refuses a key that would leave its directory, behind the API's own validation of ids.

An ordinary stopped machine can record a nonce-bound cold target through
`POST /v1/machines/:id/stopped-update` with mandatory `If-Match`, image and full env.
The daemon checks native exit under the transition lock and atomically persists the
pending target, current suspend invalidation and a receipt. Recover uncertain HTTP
responses by exact nonce GET on `/v1/machines/:id/stopped-update/:nonce`; a later
version or changed namespace, host or host boot invalidates it (ADR 0126).
